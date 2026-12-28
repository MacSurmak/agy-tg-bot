"""Ref-counted AsyncSSH connection pool with ProxyJump hop protection and error typing.

Responsibility:
    Provides the single uniform SSH transport across all equal hosts (`hosts`
    table), eliminating CLI `ssh` subprocesses, ControlMaster socket collisions,
    and misleading onboarding errors on transient network failures.

Invariants:
    - Zero special-case host types (`ct:<id>`, `pct`, `slurm`).
    - Every hop in a `ProxyJump` chain is ref-counted so a bastion connection
      is never evicted while downstream tunnels depend on it.
    - Every connection error is classified deterministically into `SshErrorKind`
      so network timeouts/reboots are never confused with authentication failures.
    - Zero global mutable state; all pool state is owned by the `AsyncSshPool` instance.

Dependencies:
    asyncio, contextlib, dataclasses, enum, socket, time, typing, asyncssh.
"""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Protocol

import asyncssh

__all__: Final[tuple[str, ...]] = (
    "AsyncSshPool",
    "SshConnectionHandle",
    "SshEndpoint",
    "SshErrorKind",
    "SshTransportError",
)


class SshErrorKind(StrEnum):
    """Explicit failure categories replacing generic onboarding error messages."""

    TIMEOUT = "timeout"
    DNS_FAILURE = "dns_failure"
    CONNECTION_REFUSED = "connection_refused"
    AUTH_FAILED = "auth_failed"
    HOST_UNREACHABLE = "host_unreachable"
    TRANSPORT_CLOSED = "transport_closed"


class SshTransportError(RuntimeError):
    """Structured SSH transport error carrying host alias and failure kind."""

    def __init__(self, *, host_alias: str, kind: SshErrorKind, detail: str) -> None:
        """Initializes error with host alias, deterministic kind, and message."""
        self.host_alias = host_alias
        self.kind = kind
        self.detail = detail
        super().__init__(f"[{host_alias}] SSH {kind.value}: {detail}")


@dataclass(frozen=True, slots=True)
class SshEndpoint:
    """Resolved connection parameters for one hop in an SSH chain."""

    alias: str
    hostname: str
    port: int
    username: str
    private_key_path: str
    passphrase: str | None = None


class SshConnectionHandle(Protocol):
    """Minimal structural contract satisfied by `asyncssh.SSHClientConnection`."""

    def is_closed(self) -> bool:
        """Returns True if the underlying SSH transport is closed."""

    def close(self) -> None:
        """Initiates graceful connection close."""

    async def wait_closed(self) -> None:
        """Waits until the connection transport finishes closing."""


type ConnectFn = Callable[
    [SshEndpoint, SshConnectionHandle | None, float],
    Awaitable[SshConnectionHandle],
]


class _PoolEntry:
    """Mutable pool entry owned strictly by `AsyncSshPool`."""

    __slots__ = ("connection", "last_used_mono", "parent_alias", "ref_count")

    def __init__(
        self,
        *,
        connection: SshConnectionHandle,
        parent_alias: str | None,
        now_mono: float,
    ) -> None:
        self.connection = connection
        self.parent_alias = parent_alias
        self.ref_count: int = 0
        self.last_used_mono: float = now_mono


def _classify_ssh_exception(
    *,
    host_alias: str,
    exc: BaseException,
) -> SshTransportError:
    """Maps low-level `asyncssh` and OS errors to deterministic `SshErrorKind`."""
    if isinstance(exc, TimeoutError):
        return SshTransportError(
            host_alias=host_alias,
            kind=SshErrorKind.TIMEOUT,
            detail="Connection timed out (host may be rebooting or unreachable)",
        )
    if isinstance(exc, asyncssh.PermissionDenied):
        return SshTransportError(
            host_alias=host_alias,
            kind=SshErrorKind.AUTH_FAILED,
            detail=str(exc) or "Public-key authentication rejected",
        )
    if isinstance(exc, socket.gaierror):
        return SshTransportError(
            host_alias=host_alias,
            kind=SshErrorKind.DNS_FAILURE,
            detail=f"Hostname resolution failed: {exc}",
        )
    if isinstance(exc, ConnectionRefusedError):
        return SshTransportError(
            host_alias=host_alias,
            kind=SshErrorKind.CONNECTION_REFUSED,
            detail="TCP port refused connection (sshd may be down)",
        )
    if isinstance(exc, asyncssh.DisconnectError | asyncssh.ConnectionLost):
        return SshTransportError(
            host_alias=host_alias,
            kind=SshErrorKind.TRANSPORT_CLOSED,
            detail=str(exc) or "SSH transport disconnected",
        )
    return SshTransportError(
        host_alias=host_alias,
        kind=SshErrorKind.HOST_UNREACHABLE,
        detail=str(exc) or type(exc).__name__,
    )


async def _default_connect(
    endpoint: SshEndpoint,
    tunnel: SshConnectionHandle | None,
    connect_timeout_sec: float,
) -> SshConnectionHandle:
    """Opens a real `asyncssh.SSHClientConnection` with non-interactive settings."""
    ssh_tunnel: asyncssh.SSHClientConnection | None = None
    if tunnel is not None:
        if not isinstance(tunnel, asyncssh.SSHClientConnection):
            msg = f"Expected asyncssh.SSHClientConnection for tunnel, got {type(tunnel).__name__}"
            raise TypeError(msg)
        ssh_tunnel = tunnel

    conn: asyncssh.SSHClientConnection = await asyncio.wait_for(
        asyncssh.connect(
            host=endpoint.hostname,
            port=endpoint.port,
            username=endpoint.username,
            client_keys=[endpoint.private_key_path],
            passphrase=endpoint.passphrase,
            known_hosts=None,
            tunnel=ssh_tunnel,
            keepalive_interval=30,
            keepalive_count_max=3,
        ),
        timeout=connect_timeout_sec,
    )
    return conn


class AsyncSshPool:
    """Ref-counted async SSH pool with ProxyJump chaining and idle TTL eviction."""

    def __init__(
        self,
        *,
        idle_ttl_sec: float = 300.0,
        connect_timeout_sec: float = 10.0,
        connect_fn: ConnectFn | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initializes the pool with idle TTL and connect timeout."""
        if idle_ttl_sec <= 0.0:
            msg = "idle_ttl_sec must be positive"
            raise ValueError(msg)
        if connect_timeout_sec <= 0.0:
            msg = "connect_timeout_sec must be positive"
            raise ValueError(msg)
        self._idle_ttl_sec = idle_ttl_sec
        self._connect_timeout_sec = connect_timeout_sec
        self._connect_fn: ConnectFn = _default_connect if connect_fn is None else connect_fn
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._entries: dict[str, _PoolEntry] = {}
        self._lock = asyncio.Lock()

    async def _ensure_hop(
        self,
        endpoint: SshEndpoint,
        *,
        parent_alias: str | None,
        parent_conn: SshConnectionHandle | None,
    ) -> _PoolEntry:
        """Returns a live pool entry for `endpoint`, opening it on demand."""
        existing = self._entries.get(endpoint.alias)
        if existing is not None and not existing.connection.is_closed():
            existing.last_used_mono = self._clock()
            return existing

        if existing is not None:
            self._entries.pop(endpoint.alias, None)

        try:
            conn = await self._connect_fn(endpoint, parent_conn, self._connect_timeout_sec)
        except (TimeoutError, OSError, asyncssh.Error) as exc:
            raise _classify_ssh_exception(host_alias=endpoint.alias, exc=exc) from exc

        entry = _PoolEntry(
            connection=conn,
            parent_alias=parent_alias,
            now_mono=self._clock(),
        )
        self._entries[endpoint.alias] = entry
        return entry

    def _release_aliases(self, acquired_aliases: list[str]) -> None:
        """Decrements ref counts for all hops acquired during a lease."""
        now = self._clock()
        for alias in reversed(acquired_aliases):
            entry = self._entries.get(alias)
            if entry is not None:
                entry.ref_count = max(0, entry.ref_count - 1)
                entry.last_used_mono = now

    @asynccontextmanager
    async def acquire(
        self,
        hop_chain: tuple[SshEndpoint, ...],
    ) -> AsyncGenerator[SshConnectionHandle]:
        """Leases a live SSH connection for the target hop, protecting parent jumps."""
        if not hop_chain:
            msg = "hop_chain must contain at least one SshEndpoint"
            raise ValueError(msg)

        acquired_aliases: list[str] = []
        acquired_ok = False
        parent_conn: SshConnectionHandle | None = None
        async with self._lock:
            parent_alias: str | None = None
            try:
                for endpoint in hop_chain:
                    entry = await self._ensure_hop(
                        endpoint,
                        parent_alias=parent_alias,
                        parent_conn=parent_conn,
                    )
                    entry.ref_count += 1
                    acquired_aliases.append(endpoint.alias)
                    parent_alias = endpoint.alias
                    parent_conn = entry.connection
                acquired_ok = True
            finally:
                if not acquired_ok:
                    self._release_aliases(acquired_aliases)

        if parent_conn is None:
            msg = "Internal error: hop_chain produced no connection"
            raise RuntimeError(msg)
        try:
            yield parent_conn
        finally:
            async with self._lock:
                self._release_aliases(acquired_aliases)

    async def evict_idle(self) -> int:
        """Closes idle leaf connections exceeding `idle_ttl_sec` (never active jumps)."""
        to_close: list[SshConnectionHandle] = []
        async with self._lock:
            now = self._clock()
            active_parents: set[str] = {
                entry.parent_alias
                for entry in self._entries.values()
                if entry.parent_alias is not None
            }
            evict_aliases = [
                alias
                for alias, entry in self._entries.items()
                if entry.ref_count == 0
                and alias not in active_parents
                and (now - entry.last_used_mono) >= self._idle_ttl_sec
            ]
            for alias in evict_aliases:
                entry = self._entries.pop(alias)
                to_close.append(entry.connection)

        for conn in to_close:
            conn.close()
            await conn.wait_closed()
        return len(to_close)

    async def close_all(self) -> None:
        """Gracefully closes every pooled SSH connection on shutdown."""
        async with self._lock:
            conns = [entry.connection for entry in self._entries.values()]
            self._entries.clear()
        for conn in conns:
            conn.close()
            await conn.wait_closed()

    def active_aliases(self) -> tuple[str, ...]:
        """Returns sorted aliases of currently pooled connections."""
        return tuple(sorted(self._entries.keys()))
