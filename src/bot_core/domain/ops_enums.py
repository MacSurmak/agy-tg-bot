"""Domain enumerations for Antigravity Ops orchestration, SSH sudo policy, and automations.

Responsibility:
    Defines canonical StrEnum value sets shared across domain models,
    application services, MCP tools, and Telegram presentation layers.

Invariants:
    - All enum values are lowercase snake_case strings suitable for DB storage
      and JSON-RPC serialization without translation tables.
    - Zero external dependencies beyond the Python standard library.

Dependencies:
    enum.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Final

__all__: Final[tuple[str, ...]] = (
    "AutomationKind",
    "AutomationStatus",
    "JobStatus",
    "SteeringAction",
    "SudoApprovalDecision",
    "SudoPolicy",
    "TurnStatus",
)


class SudoPolicy(StrEnum):
    """Host-level default authorization policy for `exec(..., sudo=True)`."""

    ASK_WITH_TTL = "ask_with_ttl"
    ASK_ALWAYS = "ask_always"


class SudoApprovalDecision(StrEnum):
    """Owner decision returned from an interactive Telegram sudo approval card."""

    ALLOW_ONCE = "allow_once"
    ALLOW_HOST = "allow_host"
    ALLOW_TOPIC_ALL = "allow_topic_all"
    ALLOW_GLOBAL = "allow_global"
    DENY = "deny"
    EXPIRED = "expired"


class JobStatus(StrEnum):
    """Lifecycle status of an asynchronous remote command managed by `task_manage`."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    KILLED = "killed"


class AutomationKind(StrEnum):
    """Execution mode for a persisted automation (zero-token sensor or timer)."""

    POLL_COMMAND = "poll_command"
    STREAM_WATCH = "stream_watch"
    CRON_TIMER = "cron_timer"
    ONE_SHOT_TIMER = "one_shot_timer"


class AutomationStatus(StrEnum):
    """Lifecycle status of a persisted sensor or timer."""

    ACTIVE = "active"
    PAUSED = "paused"
    TRIGGERED = "triggered"
    CANCELLED = "cancelled"
    FAILED = "failed"


class TurnStatus(StrEnum):
    """Terminal state of an `agy acp` agent turn."""

    COMPLETED = "completed"
    CANCELLED = "cancelled"
    ERROR = "error"


class SteeringAction(StrEnum):
    """Owner choice when a message arrives while a topic turn is already in flight."""

    STEER = "steer"
    QUEUE = "queue"
    INTERRUPT = "interrupt"
