"""Multi-host, topic-wide, and global sudo authorization gate with bidi protection.

Responsibility:
    Enforces owner authorization for `sudo=True` operations across multi-host
    homelab workflows without button spam while keeping an instant kill switch:
    - `ALLOW_ONCE`: authorizes only the current command.
    - `ALLOW_HOST`: authorizes `(topic_id, host_alias)` for `host_ttl_sec` (default 1h).
    - `ALLOW_TOPIC_ALL`: authorizes ALL hosts within `topic_id` until revoked
      (ideal when a single topic deploys across 3-5 hosts over a long session).
    - `ALLOW_GLOBAL`: enables owner-wide auto-allow across all topics/hosts
      until revoked via `/sudo off`.
    - `SudoPolicy.ASK_ALWAYS`: hard per-host safety override that ALWAYS prompts
      the owner even when topic-wide or global auto-allow is active.
    - Sanitizes invisible Unicode/bidi control characters before display.

Invariants:
    - Zero command regexes, zero allowlists/denylists (`tarides/sudo-proxy` G1).
    - Every interactive prompt receives a unique UUID and strict expiry window.
    - Zero `Any`/`object`, all DTOs `frozen=True`.

Dependencies:
    dataclasses, time, unicodedata, uuid, collections.abc, typing,
    bot_core.domain.ops_enums, bot_core.domain.ops_ports.
"""

from __future__ import annotations

import time
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from bot_core.domain.ops_enums import SudoApprovalDecision, SudoPolicy
from bot_core.domain.ops_ports import SudoApprovalRequest, SudoApproverPort

__all__: Final[tuple[str, ...]] = (
    "SudoDeniedError",
    "SudoGate",
    "SudoGrantSnapshot",
    "sanitize_display_command",
)


class SudoDeniedError(PermissionError):
    """Raised when the owner denies or lets a sudo approval request expire."""


@dataclass(frozen=True, slots=True)
class SudoGrantSnapshot:
    """Immutable view of active sudo grants for a topic and globally."""

    global_allow: bool
    topic_all_hosts: bool
    active_host_aliases: tuple[str, ...]


def sanitize_display_command(command: str) -> str:
    """Escapes invisible Unicode format/bidi and control chars for safe review."""
    out: list[str] = []
    for ch in command:
        if ch in ("\n", "\t"):
            out.append(ch)
            continue
        category = unicodedata.category(ch)
        if category in ("Cf", "Cc", "Cs"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


class SudoGate:
    """Enforces host sudo policy with per-host TTL, topic-wide all-hosts, and global grants."""

    def __init__(
        self,
        *,
        approver: SudoApproverPort,
        ttl_sec: float = 3600.0,
        approval_wait_sec: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initializes the gate with an approval UI adapter and per-host TTL."""
        if ttl_sec <= 0.0:
            msg = "ttl_sec must be positive"
            raise ValueError(msg)
        if approval_wait_sec <= 0:
            msg = "approval_wait_sec must be positive"
            raise ValueError(msg)
        self._approver = approver
        self._ttl_sec = ttl_sec
        self._approval_wait_sec = approval_wait_sec
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._host_grants: dict[tuple[int, str], float] = {}
        self._topic_all_grants: set[int] = set()
        self._global_allow: bool = False

    def _prune_expired(self) -> None:
        """Removes expired per-host TTL grants."""
        now = self._clock()
        expired = [k for k, exp in self._host_grants.items() if now >= exp]
        for key in expired:
            self._host_grants.pop(key, None)

    def has_active_grant(self, *, topic_id: int, host_alias: str) -> bool:
        """Returns True if global, topic-wide, or unexpired per-host grant covers `(topic_id, host_alias)`."""
        if self._global_allow or topic_id in self._topic_all_grants:
            return True
        key = (topic_id, host_alias)
        expires_at = self._host_grants.get(key)
        if expires_at is None:
            return False
        if self._clock() >= expires_at:
            self._host_grants.pop(key, None)
            return False
        return True

    def grant_topic_all(self, *, topic_id: int) -> None:
        """Grants sudo across ALL hosts (`ASK_WITH_TTL`) in `topic_id` until revoked."""
        self._topic_all_grants.add(topic_id)

    def set_global_allow(self, *, enabled: bool) -> None:
        """Toggles owner-wide auto-allow across all topics and `ASK_WITH_TTL` hosts."""
        self._global_allow = enabled

    def describe_grants(self, *, topic_id: int) -> SudoGrantSnapshot:
        """Returns an immutable snapshot of active sudo grants for `topic_id`."""
        self._prune_expired()
        hosts = tuple(
            sorted(alias for tid, alias in self._host_grants if tid == topic_id),
        )
        return SudoGrantSnapshot(
            global_allow=self._global_allow,
            topic_all_hosts=topic_id in self._topic_all_grants,
            active_host_aliases=hosts,
        )

    def revoke(
        self,
        *,
        topic_id: int,
        host_alias: str | None = None,
        include_global: bool = False,
    ) -> int:
        """Revokes sudo grants for a single host, an entire topic, or globally."""
        removed = 0
        if host_alias is not None:
            if self._host_grants.pop((topic_id, host_alias), None) is not None:
                removed += 1
            return removed

        if topic_id in self._topic_all_grants:
            self._topic_all_grants.discard(topic_id)
            removed += 1
        keys = [key for key in self._host_grants if key[0] == topic_id]
        for key in keys:
            self._host_grants.pop(key, None)
            removed += 1
        if include_global and self._global_allow:
            self._global_allow = False
            removed += 1
        return removed

    async def authorize(
        self,
        *,
        topic_id: int,
        host_alias: str,
        command: str,
        policy: SudoPolicy,
    ) -> None:
        """Ensures owner authorization for a `sudo=True` operation or raises SudoDeniedError."""
        if policy is SudoPolicy.ASK_WITH_TTL and self.has_active_grant(
            topic_id=topic_id,
            host_alias=host_alias,
        ):
            return

        request = SudoApprovalRequest(
            request_id=uuid.uuid4().hex,
            topic_id=topic_id,
            host_alias=host_alias,
            command=sanitize_display_command(command),
            ttl_sec=self._approval_wait_sec,
        )
        decision = await self._approver.request_approval(request)
        if decision is SudoApprovalDecision.ALLOW_ONCE:
            return
        if decision is SudoApprovalDecision.ALLOW_HOST:
            self._host_grants[(topic_id, host_alias)] = self._clock() + self._ttl_sec
            return
        if decision is SudoApprovalDecision.ALLOW_TOPIC_ALL:
            self._topic_all_grants.add(topic_id)
            return
        if decision is SudoApprovalDecision.ALLOW_GLOBAL:
            self._global_allow = True
            return

        reason = "expired" if decision is SudoApprovalDecision.EXPIRED else "denied by owner"
        msg = f"sudo on '{host_alias}' {reason}"
        raise SudoDeniedError(msg)
