"""Frozen DTOs and Protocol ports separating Application from Infrastructure.

Responsibility:
    Defines immutable value objects and structural typing contracts (`Protocol`)
    for remote SSH execution, background jobs, sudo approval, secret redaction,
    dynamic runtime settings, quota snapshots, and `agy acp` session control
    so layers stay strictly decoupled and testable.

Invariants:
    - Every DTO is `@dataclass(frozen=True, slots=True)`.
    - Zero `Any`, zero `object`, zero concrete infrastructure imports.
    - All optional parameters use keyword-only defaults.

Dependencies:
    collections.abc, dataclasses, datetime, typing, bot_core.domain.ops_enums.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Protocol

from bot_core.domain.ops_enums import (
    JobStatus,
    SudoApprovalDecision,
    TurnStatus,
)

__all__: Final[tuple[str, ...]] = (
    "AcpTurnEvent",
    "AcpUsageSnapshot",
    "AcpWorkerSnapshot",
    "AgentRunnerPort",
    "BackgroundJobInfo",
    "DynamicOpsSettings",
    "ExecRequest",
    "ExecResult",
    "FileEditResult",
    "FileReadResult",
    "QuotaGroupSnapshot",
    "RemoteExecutorPort",
    "SecretRedactorPort",
    "SudoApprovalRequest",
    "SudoApproverPort",
    "SystemSettingView",
)


@dataclass(frozen=True, slots=True)
class DynamicOpsSettings:
    """Validated runtime settings persisted in PostgreSQL `system_settings`."""

    ui_language: str
    default_model: str
    dashboard_msg_id: int | None = None


@dataclass(frozen=True, slots=True)
class SystemSettingView:
    """Read-only display row for a single entry in `system_settings`."""

    key: str
    value_raw: str
    description: str
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class QuotaGroupSnapshot:
    """Remaining quota percentage and reset timestamp for one model family."""

    group_key: str
    remaining_pct: int
    reset_at: str | None = None


@dataclass(frozen=True, slots=True)
class ExecRequest:
    """Typed parameters for remote command execution via `exec` MCP tool."""

    host_alias: str
    command: str
    topic_id: int
    script_stdin: str | None = None
    sudo: bool = False
    timeout_sec: int = 10
    cwd: str | None = None


@dataclass(frozen=True, slots=True)
class ExecResult:
    """Deterministic result of `exec`, either completed or promoted to background."""

    host_alias: str
    exit_code: int | None
    stdout: str
    stderr: str
    duration_sec: float
    truncated: bool
    total_output_bytes: int
    background_job_id: str | None = None
    full_log_path: str | None = None


@dataclass(frozen=True, slots=True)
class BackgroundJobInfo:
    """Immutable snapshot of a background remote process managed by `task_manage`."""

    job_id: str
    host_alias: str
    topic_id: int
    command_preview: str
    status: JobStatus
    started_at: datetime
    finished_at: datetime | None
    exit_code: int | None
    output_tail: str


@dataclass(frozen=True, slots=True)
class FileReadResult:
    """Result of SFTP-first `read_file` with explicit line bounds."""

    host_alias: str
    path: str
    content: str
    start_line: int
    end_line: int
    total_lines: int
    truncated: bool


@dataclass(frozen=True, slots=True)
class FileEditResult:
    """Result of local exact-match `edit_file` or atomic `write_file`."""

    host_alias: str
    path: str
    unified_diff: str
    backup_path: str | None
    bytes_written: int


@dataclass(frozen=True, slots=True)
class SudoApprovalRequest:
    """Immutable approval payload rendered to the owner in Telegram."""

    request_id: str
    topic_id: int
    host_alias: str
    command: str
    ttl_sec: int
    allow_persistent: bool = True


@dataclass(frozen=True, slots=True)
class AcpUsageSnapshot:
    """Token usage snapshot separating active context window from cumulative totals."""

    context_tokens: int
    cumulative_input_tokens: int
    cumulative_output_tokens: int
    cumulative_cache_read_tokens: int
    model: str
    account_name: str | None = None


@dataclass(frozen=True, slots=True)
class AcpWorkerSnapshot:
    """Read-only snapshot of an active ACP worker slot for the live dashboard."""

    topic_id: int
    is_active: bool
    model_slug: str | None
    account_slug: str | None
    session_id: str | None


@dataclass(frozen=True, slots=True)
class AcpTurnEvent:
    """Normalized streaming event emitted by `agy acp` during a turn."""

    kind: str
    text: str = ""
    tool_call_id: str | None = None
    tool_name: str | None = None
    tool_summary: str | None = None
    is_error: bool = False
    usage: AcpUsageSnapshot | None = None
    terminal_status: TurnStatus | None = None


class SecretRedactorPort(Protocol):
    """Scrubs API keys, Bearer tokens, and credentials before logging or rendering."""

    def redact(self, text: str) -> str:
        """Returns `text` with all detected secret values replaced by safe markers."""


class SudoApproverPort(Protocol):
    """Requests owner confirmation in Telegram for `sudo=True` operations."""

    async def request_approval(
        self,
        request: SudoApprovalRequest,
    ) -> SudoApprovalDecision:
        """Prompts owner and returns their decision or EXPIRED on TTL timeout."""


class RemoteExecutorPort(Protocol):
    """Uniform SSH/SFTP execution contract across all equal remote hosts."""

    async def exec_command(self, request: ExecRequest) -> ExecResult:
        """Runs a non-interactive command with Sync->Auto-Async promotion."""

    async def read_file(
        self,
        *,
        host_alias: str,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        sudo: bool = False,
    ) -> FileReadResult:
        """Reads a remote file (or line range) via SFTP or `sudo cat`."""

    async def edit_file(
        self,
        *,
        host_alias: str,
        path: str,
        old_text: str,
        new_text: str,
        sudo: bool = False,
    ) -> FileEditResult:
        """Performs exact-match replacement in `agy-bot` memory and writes atomically."""

    async def write_file(
        self,
        *,
        host_alias: str,
        path: str,
        content: str,
        mode: int | None = None,
        sudo: bool = False,
    ) -> FileEditResult:
        """Writes a file atomically via SFTP or `sudo tee` and returns unified diff."""

    async def manage_job(
        self,
        *,
        action: str,
        topic_id: int,
        job_id: str | None = None,
        tail_lines: int = 100,
    ) -> tuple[BackgroundJobInfo, ...]:
        """Lists, inspects, tails, waits on, or kills background remote jobs."""


class AgentRunnerPort(Protocol):
    """Protocol for driving `agy acp --process-per-session` sessions."""

    def run_turn(
        self,
        *,
        topic_id: int,
        conversation_id: str | None,
        prompt: str,
        cwd_path: str,
        attachments: tuple[str, ...] = (),
        model_slug: str | None = None,
        account_env: dict[str, str] | None = None,
        account_slug: str | None = None,
        additional_dirs: tuple[str, ...] = (),
    ) -> AsyncIterator[AcpTurnEvent]:
        """Streams normalized ACP turn events for a user or automation prompt."""

    async def steer_turn(self, *, topic_id: int, text: str) -> None:
        """Injects mid-turn clarification into an active ACP session."""

    async def cancel_turn(self, *, topic_id: int) -> None:
        """Issues native ACP `session/cancel` for an active turn."""

    async def fork_side_question(
        self,
        *,
        topic_id: int,
        conversation_id: str,
        question: str,
    ) -> str:
        """Answers a `/btw` side question via native ACP `session/fork`."""
