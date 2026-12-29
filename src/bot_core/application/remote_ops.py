"""Uniform SSH/SFTP remote executor with Sync->Auto-Async promotion and background jobs.

Responsibility:
    Implements the 5 equal-host operational primitives (`exec`, `read_file`,
    `edit_file`, `write_file`, `task_manage`) across all homelab hosts:
    - Resolves `ProxyJump` chains from PostgreSQL via `HostRepository`.
    - Enforces `SudoGate` authorization before any `sudo=True` operation.
    - Wraps shell commands in non-interactive `bash -c` (`remote_ops_helpers`).
    - Promotes long-running commands to the in-memory background job registry
      after `timeout_sec` without killing them, spilling full output to disk.
    - Performs SFTP-first file reads/edits/writes with local exact-match diffing.
    - Redacts all secrets through `SecretRedactorPort` before returning data.

Invariants:
    - Zero host-type transport branches (strict host equality).
    - Zero `Any`/`object`; uses typed callable adapters (`RemoteTransport`).
    - Never holds DB sessions open while SSH commands or SFTP transfers run.
    - All output returned to the agent is redacted and deterministically capped.

Dependencies:
    asyncio, dataclasses, datetime, difflib, pathlib, shlex, time, uuid,
    collections.abc, typing, asyncssh, sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import difflib
import shlex
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import asyncssh
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.remote_ops_helpers import (
    apply_exact_edit,
    build_remote_bash_command,
    cap_output,
    slice_lines,
)
from bot_core.application.sudo_cache import SudoGate
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.ops_enums import JobStatus, SudoPolicy
from bot_core.domain.ops_models import Host, SshIdentity
from bot_core.domain.ops_ports import (
    BackgroundJobInfo,
    ExecRequest,
    ExecResult,
    FileEditResult,
    FileReadResult,
    SecretRedactorPort,
)
from bot_core.infrastructure.db.repos.ops_repos import HostRepository
from bot_core.infrastructure.ssh.asyncssh_pool import AsyncSshPool, SshEndpoint

__all__: Final[tuple[str, ...]] = (
    "OpsRemoteExecutor",
    "RemoteProcessHandle",
    "RemoteTransport",
    "build_asyncssh_transport",
)

_PREVIEW_MAX_LEN: Final[int] = 120
_TAIL_READ_BYTES: Final[int] = 65_536
_SUDO_DENIED_EXIT: Final[int] = 126
_DEFAULT_READ_MAX_LINES: Final[int] = 500
_KILL_WAIT_SEC: Final[float] = 2.0


@dataclass(frozen=True, slots=True)
class RemoteProcessHandle:
    """Typed handle to a running remote process with stdout/stderr readers and kill."""

    read_stdout: Callable[[int], Awaitable[bytes]]
    read_stderr: Callable[[int], Awaitable[bytes]]
    wait_exit: Callable[[], Awaitable[int]]
    terminate: Callable[[], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class RemoteTransport:
    """Injectable SSH/SFTP transport operations used by `OpsRemoteExecutor`."""

    start_process: Callable[
        [tuple[SshEndpoint, ...], str, bytes | None],
        Awaitable[RemoteProcessHandle],
    ]
    sftp_read_bytes: Callable[[tuple[SshEndpoint, ...], str], Awaitable[bytes]]
    sftp_write_bytes: Callable[
        [tuple[SshEndpoint, ...], str, bytes, int | None],
        Awaitable[None],
    ]


@dataclass(frozen=True, slots=True)
class _ResolvedTarget:
    """Short-lived DB lookup snapshot for a host jump chain and sudo credentials."""

    endpoints: tuple[SshEndpoint, ...]
    sudo_policy: SudoPolicy
    sudo_password: str | None


class _BackgroundJobState:
    """Mutable runtime state for a background remote process owned by `OpsRemoteExecutor`."""

    __slots__ = (
        "command_preview",
        "drain_task",
        "exit_code",
        "finished_at",
        "handle",
        "host_alias",
        "job_id",
        "log_path",
        "started_at",
        "status",
        "stderr_chunks",
        "stdout_chunks",
        "topic_id",
    )

    def __init__(
        self,
        *,
        job_id: str,
        host_alias: str,
        topic_id: int,
        command_preview: str,
        log_path: Path,
        handle: RemoteProcessHandle,
    ) -> None:
        self.job_id = job_id
        self.host_alias = host_alias
        self.topic_id = topic_id
        self.command_preview = command_preview
        self.log_path = log_path
        self.handle = handle
        self.started_at: datetime = datetime.now(tz=UTC)
        self.finished_at: datetime | None = None
        self.exit_code: int | None = None
        self.status: JobStatus = JobStatus.RUNNING
        self.stdout_chunks: list[bytes] = []
        self.stderr_chunks: list[bytes] = []
        self.drain_task: asyncio.Task[None] | None = None


def _decrypt_optional(
    encrypted: str | None,
    decrypt_fn: Callable[[str], str] | None,
) -> str | None:
    """Decrypts an optional vault ciphertext using `decrypt_fn`."""
    if encrypted is None:
        return None
    if decrypt_fn is None:
        msg = "Encrypted credential present but no vault decryptor is configured"
        raise RuntimeError(msg)
    return decrypt_fn(encrypted)


def _host_to_endpoint(
    host: Host,
    identity: SshIdentity,
    *,
    decrypt_fn: Callable[[str], str] | None,
) -> SshEndpoint:
    """Converts a 3NF `Host` + `SshIdentity` pair to an `SshEndpoint`."""
    passphrase = _decrypt_optional(identity.passphrase_enc, decrypt_fn)
    return SshEndpoint(
        alias=host.alias,
        hostname=host.hostname,
        port=host.port,
        username=host.username,
        private_key_path=identity.private_key_path,
        passphrase=passphrase,
    )


def _tail_log_file(log_path: Path, *, tail_lines: int) -> str:
    """Reads the last `tail_lines` lines from `log_path` safely."""
    if not log_path.exists():
        return ""
    raw = log_path.read_bytes()
    if len(raw) > _TAIL_READ_BYTES:
        raw = raw[-_TAIL_READ_BYTES:]
    lines = raw.decode("utf-8", errors="replace").splitlines()
    return "\n".join(lines[-max(1, tail_lines) :])


def _make_unified_diff(*, original: str, updated: str, path: str) -> str:
    """Builds a standard unified diff between `original` and `updated`."""
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        updated.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
        n=3,
    )
    return "".join(diff_lines)


class _OnceFlag:
    """Mutable single-use boolean guard avoiding `nonlocal` in async closures."""

    __slots__ = ("done",)

    def __init__(self) -> None:
        self.done: bool = False


async def _asyncssh_start_process(
    pool: AsyncSshPool,
    chain: tuple[SshEndpoint, ...],
    remote_cmd: str,
    stdin_data: bytes | None,
) -> RemoteProcessHandle:
    """Starts a non-interactive SSH process over `pool` and wraps it in `RemoteProcessHandle`."""
    lease_cm = pool.acquire(chain)
    conn = await lease_cm.__aenter__()
    if not isinstance(conn, asyncssh.SSHClientConnection):
        await lease_cm.__aexit__(None, None, None)
        msg = "AsyncSshPool returned a non-asyncssh connection handle"
        raise TypeError(msg)
    proc: asyncssh.SSHClientProcess[str] = await conn.create_process(
        remote_cmd,
        encoding="utf-8",
        errors="replace",
    )
    if stdin_data is not None:
        proc.stdin.write(stdin_data.decode("utf-8", errors="replace"))
    proc.stdin.write_eof()

    released = _OnceFlag()

    async def _release_once() -> None:
        if not released.done:
            released.done = True
            await lease_cm.__aexit__(None, None, None)

    async def _read_stdout(size: int) -> bytes:
        chunk: str = await proc.stdout.read(size)
        return chunk.encode("utf-8") if chunk else b""

    async def _read_stderr(size: int) -> bytes:
        chunk: str = await proc.stderr.read(size)
        return chunk.encode("utf-8") if chunk else b""

    async def _wait_exit() -> int:
        try:
            await proc.wait_closed()
            code = proc.exit_status
            return -1 if code is None else int(code)
        finally:
            await _release_once()

    async def _terminate() -> None:
        try:
            proc.terminate()
            try:
                await asyncio.wait_for(proc.wait_closed(), timeout=_KILL_WAIT_SEC)
            except TimeoutError:
                proc.kill()
        finally:
            await _release_once()

    return RemoteProcessHandle(
        read_stdout=_read_stdout,
        read_stderr=_read_stderr,
        wait_exit=_wait_exit,
        terminate=_terminate,
    )


async def _asyncssh_sftp_read(
    pool: AsyncSshPool,
    chain: tuple[SshEndpoint, ...],
    path: str,
) -> bytes:
    """Reads all bytes from `path` over SFTP using a pooled SSH connection."""
    async with pool.acquire(chain) as conn:
        if not isinstance(conn, asyncssh.SSHClientConnection):
            msg = "AsyncSshPool returned a non-asyncssh connection handle"
            raise TypeError(msg)
        async with conn.start_sftp_client() as sftp, sftp.open(path, "r", encoding="utf-8") as handle:
            text: str = await handle.read()
            return text.encode("utf-8")


async def _asyncssh_sftp_write(
    pool: AsyncSshPool,
    chain: tuple[SshEndpoint, ...],
    path: str,
    data: bytes,
    mode: int | None,
) -> None:
    """Atomically writes `data` to `path` via temp file + POSIX rename over SFTP."""
    tmp_path = f"{path}.agy-tmp-{uuid.uuid4().hex[:8]}"
    async with pool.acquire(chain) as conn:
        if not isinstance(conn, asyncssh.SSHClientConnection):
            msg = "AsyncSshPool returned a non-asyncssh connection handle"
            raise TypeError(msg)
        async with conn.start_sftp_client() as sftp:
            async with sftp.open(tmp_path, "w", encoding="utf-8") as handle:
                await handle.write(data.decode("utf-8", errors="replace"))
            if mode is not None:
                await sftp.chmod(tmp_path, mode)
            await sftp.posix_rename(tmp_path, path)


def build_asyncssh_transport(pool: AsyncSshPool) -> RemoteTransport:
    """Creates a production `RemoteTransport` backed by `AsyncSshPool` and `asyncssh`."""

    async def _start(
        chain: tuple[SshEndpoint, ...],
        remote_cmd: str,
        stdin_data: bytes | None,
    ) -> RemoteProcessHandle:
        return await _asyncssh_start_process(pool, chain, remote_cmd, stdin_data)

    async def _read(chain: tuple[SshEndpoint, ...], path: str) -> bytes:
        return await _asyncssh_sftp_read(pool, chain, path)

    async def _write(
        chain: tuple[SshEndpoint, ...],
        path: str,
        data: bytes,
        mode: int | None,
    ) -> None:
        await _asyncssh_sftp_write(pool, chain, path, data, mode)

    return RemoteTransport(
        start_process=_start,
        sftp_read_bytes=_read,
        sftp_write_bytes=_write,
    )


class OpsRemoteExecutor:
    """Executes remote commands and SFTP file ops with Sync->Auto-Async promotion."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        transport: RemoteTransport,
        sudo_gate: SudoGate,
        redactor: SecretRedactorPort,
        settings: OpsSettings,
        log_dir: Path,
        decrypt_fn: Callable[[str], str] | None = None,
    ) -> None:
        """Initializes the remote executor with DB session factory, transport, and gates."""
        self._session_factory = session_factory
        self._transport = transport
        self._sudo_gate = sudo_gate
        self._redactor = redactor
        self._settings = settings
        self._log_dir = log_dir
        self._decrypt_fn = decrypt_fn
        self._jobs: dict[str, _BackgroundJobState] = {}

    async def _resolve_target(self, host_alias: str) -> _ResolvedTarget:
        """Loads jump chain and sudo metadata from PostgreSQL in a short-lived session."""
        async with self._session_factory() as session:
            repo = HostRepository(session)
            chain = await repo.resolve_jump_chain(host_alias)
            endpoints_list: list[SshEndpoint] = []
            target_identity: SshIdentity | None = None
            for hop in chain:
                identity = await repo.get_identity_by_id(hop.identity_id)
                if identity is None:
                    msg = f"SSH identity id={hop.identity_id} for host '{hop.alias}' not found"
                    raise KeyError(msg)
                target_identity = identity
                endpoints_list.append(
                    _host_to_endpoint(hop, identity, decrypt_fn=self._decrypt_fn),
                )
            target = chain[-1]
            sudo_password = _decrypt_optional(
                HostRepository.resolve_sudo_password_enc(target, target_identity),
                self._decrypt_fn,
            )
            return _ResolvedTarget(
                endpoints=tuple(endpoints_list),
                sudo_policy=SudoPolicy(target.sudo_policy),
                sudo_password=sudo_password,
            )

    def _build_stdin_bytes(
        self,
        *,
        sudo: bool,
        sudo_password: str | None,
        script_stdin: str | None,
    ) -> bytes | None:
        """Prepends sudo password line to optional script stdin for `sudo -S -p ''`."""
        parts: list[bytes] = []
        if sudo and sudo_password is not None:
            parts.append(f"{sudo_password}\n".encode())
        if script_stdin is not None:
            parts.append(script_stdin.encode("utf-8"))
        if not parts:
            return None
        return b"".join(parts)

    async def _drain_job(self, job: _BackgroundJobState) -> None:
        """Drains stdout and stderr into memory buffers and full log file until exit."""
        self._log_dir.mkdir(parents=True, exist_ok=True)
        with job.log_path.open("wb") as log_file:
            async def _pump(
                reader: Callable[[int], Awaitable[bytes]],
                sink: list[bytes],
            ) -> None:
                while True:
                    chunk = await reader(4096)
                    if not chunk:
                        break
                    sink.append(chunk)
                    log_file.write(chunk)
                    log_file.flush()

            try:
                await asyncio.gather(
                    _pump(job.handle.read_stdout, job.stdout_chunks),
                    _pump(job.handle.read_stderr, job.stderr_chunks),
                )
                code = await job.handle.wait_exit()
                job.exit_code = code
                if job.status is JobStatus.RUNNING:
                    job.status = JobStatus.COMPLETED if code == 0 else JobStatus.FAILED
            except asyncio.CancelledError:
                job.status = JobStatus.KILLED
                raise
            finally:
                job.finished_at = datetime.now(tz=UTC)

    async def exec_command(self, request: ExecRequest) -> ExecResult:
        """Runs a remote command; promotes to background if it exceeds `timeout_sec`."""
        started_mono = time.monotonic()
        target = await self._resolve_target(request.host_alias)

        if request.sudo:
            await self._sudo_gate.authorize(
                topic_id=request.topic_id,
                host_alias=request.host_alias,
                command=request.command,
                policy=target.sudo_policy,
            )

        timeout_sec = min(
            max(1, request.timeout_sec),
            self._settings.max_exec_timeout_sec,
        )
        remote_cmd = build_remote_bash_command(
            command=request.command,
            cwd=request.cwd,
            sudo=request.sudo,
        )
        stdin_bytes = self._build_stdin_bytes(
            sudo=request.sudo,
            sudo_password=target.sudo_password,
            script_stdin=request.script_stdin,
        )
        handle = await self._transport.start_process(
            target.endpoints,
            remote_cmd,
            stdin_bytes,
        )

        job_id = uuid.uuid4().hex[:12]
        log_path = self._log_dir / f"job_{job_id}.log"
        preview = request.command.strip().replace("\n", " ")[:_PREVIEW_MAX_LEN]
        job = _BackgroundJobState(
            job_id=job_id,
            host_alias=request.host_alias,
            topic_id=request.topic_id,
            command_preview=preview,
            log_path=log_path,
            handle=handle,
        )
        job.drain_task = asyncio.create_task(self._drain_job(job))

        done, _pending = await asyncio.wait({job.drain_task}, timeout=float(timeout_sec))
        duration = round(time.monotonic() - started_mono, 3)

        raw_stdout = b"".join(job.stdout_chunks).decode("utf-8", errors="replace")
        raw_stderr = b"".join(job.stderr_chunks).decode("utf-8", errors="replace")
        clean_stdout = self._redactor.redact(raw_stdout)
        clean_stderr = self._redactor.redact(raw_stderr)
        capped_stdout, out_trunc, out_bytes = cap_output(
            clean_stdout,
            max_bytes=self._settings.max_output_bytes,
        )
        capped_stderr, err_trunc, err_bytes = cap_output(
            clean_stderr,
            max_bytes=self._settings.max_output_bytes,
        )
        truncated = out_trunc or err_trunc

        if not done:
            self._jobs[job_id] = job
            return ExecResult(
                host_alias=request.host_alias,
                exit_code=None,
                stdout=capped_stdout,
                stderr=capped_stderr,
                duration_sec=duration,
                truncated=truncated,
                total_output_bytes=out_bytes + err_bytes,
                background_job_id=job_id,
                full_log_path=str(log_path),
            )

        await job.drain_task
        return ExecResult(
            host_alias=request.host_alias,
            exit_code=job.exit_code,
            stdout=capped_stdout,
            stderr=capped_stderr,
            duration_sec=duration,
            truncated=truncated,
            total_output_bytes=out_bytes + err_bytes,
            background_job_id=None,
            full_log_path=str(log_path) if truncated else None,
        )

    async def _sudo_read_bytes(
        self,
        *,
        target: _ResolvedTarget,
        host_alias: str,
        path: str,
        topic_id: int,
    ) -> bytes:
        """Reads a root-owned file via `sudo -S -p '' cat -- <path>`."""
        await self._sudo_gate.authorize(
            topic_id=topic_id,
            host_alias=host_alias,
            command=f"cat -- {shlex.quote(path)}",
            policy=target.sudo_policy,
        )
        remote_cmd = build_remote_bash_command(
            command=f"cat -- {shlex.quote(path)}",
            sudo=True,
        )
        stdin_bytes = self._build_stdin_bytes(
            sudo=True,
            sudo_password=target.sudo_password,
            script_stdin=None,
        )
        handle = await self._transport.start_process(target.endpoints, remote_cmd, stdin_bytes)
        chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        while True:
            chunk = await handle.read_stdout(8192)
            if not chunk:
                break
            chunks.append(chunk)
        while True:
            err_chunk = await handle.read_stderr(4096)
            if not err_chunk:
                break
            err_chunks.append(err_chunk)
        code = await handle.wait_exit()
        if code != 0:
            err_text = self._redactor.redact(
                b"".join(err_chunks).decode("utf-8", errors="replace"),
            )
            msg = f"sudo read '{path}' on '{host_alias}' failed (exit {code}): {err_text}"
            raise RuntimeError(msg)
        return b"".join(chunks)

    async def _sudo_write_bytes(
        self,
        *,
        target: _ResolvedTarget,
        host_alias: str,
        path: str,
        data: bytes,
        mode: int | None,
        topic_id: int,
    ) -> None:
        """Writes a root-owned file atomically via `sudo -S -p '' tee` and `mv`."""
        tmp_path = f"{path}.agy-tmp-{uuid.uuid4().hex[:8]}"
        chmod_part = f" && chmod {oct(mode)[2:]} -- {shlex.quote(tmp_path)}" if mode is not None else ""
        shell_cmd = (
            f"cat > {shlex.quote(tmp_path)}{chmod_part} "
            f"&& mv -f -- {shlex.quote(tmp_path)} {shlex.quote(path)}"
        )
        await self._sudo_gate.authorize(
            topic_id=topic_id,
            host_alias=host_alias,
            command=shell_cmd,
            policy=target.sudo_policy,
        )
        remote_cmd = build_remote_bash_command(command=shell_cmd, sudo=True)
        prefix = f"{target.sudo_password}\n".encode() if target.sudo_password is not None else b""
        handle = await self._transport.start_process(
            target.endpoints,
            remote_cmd,
            prefix + data,
        )
        err_chunks: list[bytes] = []
        while True:
            err_chunk = await handle.read_stderr(4096)
            if not err_chunk:
                break
            err_chunks.append(err_chunk)
        code = await handle.wait_exit()
        if code != 0:
            err_text = self._redactor.redact(
                b"".join(err_chunks).decode("utf-8", errors="replace"),
            )
            msg = f"sudo write '{path}' on '{host_alias}' failed (exit {code}): {err_text}"
            raise RuntimeError(msg)

    async def read_file(
        self,
        *,
        host_alias: str,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        sudo: bool = False,
        topic_id: int = 0,
    ) -> FileReadResult:
        """Reads a remote file via SFTP (or `sudo cat`) with line slicing and redaction."""
        target = await self._resolve_target(host_alias)
        if sudo:
            raw = await self._sudo_read_bytes(
                target=target,
                host_alias=host_alias,
                path=path,
                topic_id=topic_id,
            )
        else:
            raw = await self._transport.sftp_read_bytes(target.endpoints, path)

        decoded = self._redactor.redact(raw.decode("utf-8", errors="replace"))
        sliced, eff_start, eff_end, total_lines, truncated = slice_lines(
            decoded,
            start_line=start_line,
            end_line=end_line,
            max_lines=_DEFAULT_READ_MAX_LINES,
        )
        return FileReadResult(
            host_alias=host_alias,
            path=path,
            content=sliced,
            start_line=eff_start,
            end_line=eff_end,
            total_lines=total_lines,
            truncated=truncated,
        )

    async def edit_file(
        self,
        *,
        host_alias: str,
        path: str,
        old_text: str,
        new_text: str,
        sudo: bool = False,
        topic_id: int = 0,
    ) -> FileEditResult:
        """Downloads file, applies exact-match edit locally, and writes back atomically."""
        target = await self._resolve_target(host_alias)
        if sudo:
            raw = await self._sudo_read_bytes(
                target=target,
                host_alias=host_alias,
                path=path,
                topic_id=topic_id,
            )
        else:
            raw = await self._transport.sftp_read_bytes(target.endpoints, path)

        original = raw.decode("utf-8", errors="replace")
        updated, unified_diff = apply_exact_edit(
            original=original,
            old_text=old_text,
            new_text=new_text,
            path=path,
        )
        encoded = updated.encode("utf-8")
        if sudo:
            await self._sudo_write_bytes(
                target=target,
                host_alias=host_alias,
                path=path,
                data=encoded,
                mode=None,
                topic_id=topic_id,
            )
        else:
            await self._transport.sftp_write_bytes(target.endpoints, path, encoded, None)

        return FileEditResult(
            host_alias=host_alias,
            path=path,
            unified_diff=self._redactor.redact(unified_diff),
            backup_path=None,
            bytes_written=len(encoded),
        )

    async def write_file(
        self,
        *,
        host_alias: str,
        path: str,
        content: str,
        mode: int | None = None,
        sudo: bool = False,
        topic_id: int = 0,
    ) -> FileEditResult:
        """Writes a file atomically via SFTP (or `sudo`) and returns unified diff."""
        target = await self._resolve_target(host_alias)
        original = ""
        try:
            if sudo:
                prev_raw = await self._sudo_read_bytes(
                    target=target,
                    host_alias=host_alias,
                    path=path,
                    topic_id=topic_id,
                )
            else:
                prev_raw = await self._transport.sftp_read_bytes(target.endpoints, path)
            original = prev_raw.decode("utf-8", errors="replace")
        except (FileNotFoundError, OSError, RuntimeError):
            original = ""

        encoded = content.encode("utf-8")
        if sudo:
            await self._sudo_write_bytes(
                target=target,
                host_alias=host_alias,
                path=path,
                data=encoded,
                mode=mode,
                topic_id=topic_id,
            )
        else:
            await self._transport.sftp_write_bytes(target.endpoints, path, encoded, mode)

        diff = _make_unified_diff(original=original, updated=content, path=path)
        return FileEditResult(
            host_alias=host_alias,
            path=path,
            unified_diff=self._redactor.redact(diff),
            backup_path=None,
            bytes_written=len(encoded),
        )

    def _job_to_info(self, job: _BackgroundJobState, *, tail_lines: int) -> BackgroundJobInfo:
        """Converts mutable `_BackgroundJobState` to immutable `BackgroundJobInfo`."""
        tail = self._redactor.redact(_tail_log_file(job.log_path, tail_lines=tail_lines))
        return BackgroundJobInfo(
            job_id=job.job_id,
            host_alias=job.host_alias,
            topic_id=job.topic_id,
            command_preview=job.command_preview,
            status=job.status,
            started_at=job.started_at,
            finished_at=job.finished_at,
            exit_code=job.exit_code,
            output_tail=tail,
        )

    async def manage_job(
        self,
        *,
        action: str,
        topic_id: int,
        job_id: str | None = None,
        tail_lines: int = 100,
    ) -> tuple[BackgroundJobInfo, ...]:
        """Lists, inspects, tails, waits on, or kills background jobs for `topic_id`."""
        normalized = action.strip().lower()
        if normalized == "list":
            topic_jobs = [
                self._job_to_info(job, tail_lines=tail_lines)
                for job in self._jobs.values()
                if job.topic_id == topic_id
            ]
            return tuple(topic_jobs)

        if job_id is None or job_id not in self._jobs:
            msg = f"Background job not found: '{job_id}'"
            raise KeyError(msg)
        job = self._jobs[job_id]
        if job.topic_id != topic_id:
            msg = f"Background job '{job_id}' does not belong to topic {topic_id}"
            raise PermissionError(msg)

        if normalized in ("status", "tail"):
            return (self._job_to_info(job, tail_lines=tail_lines),)

        if normalized == "wait":
            if job.drain_task is not None and not job.drain_task.done():
                await asyncio.wait({job.drain_task}, timeout=float(self._settings.max_exec_timeout_sec))
            return (self._job_to_info(job, tail_lines=tail_lines),)

        if normalized == "kill":
            await job.handle.terminate()
            if job.drain_task is not None and not job.drain_task.done():
                job.drain_task.cancel()
                try:
                    await job.drain_task
                except asyncio.CancelledError:
                    job.status = JobStatus.KILLED
            job.status = JobStatus.KILLED
            return (self._job_to_info(job, tail_lines=tail_lines),)

        msg = f"Unsupported task_manage action: '{action}'"
        raise ValueError(msg)

    async def stream_command(self, host_alias: str, command: str) -> AsyncIterator[str]:
        """Streams redacted stdout lines from a continuous remote command via SSH."""
        target = await self._resolve_target(host_alias)
        wrapped = build_remote_bash_command(command=command, sudo=False)
        handle = await self._transport.start_process(target.endpoints, wrapped, None)
        buf = ""
        try:
            while True:
                chunk = await handle.read_stdout(4096)
                if not chunk:
                    break
                buf += chunk.decode("utf-8", errors="replace")
                while "\n" in buf:
                    raw_line, buf = buf.split("\n", 1)
                    yield self._redactor.redact(raw_line.rstrip("\r"))
            if buf.strip():
                yield self._redactor.redact(buf.rstrip("\r"))
        finally:
            await handle.terminate()
