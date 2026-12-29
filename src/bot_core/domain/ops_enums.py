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
    "HostArch",
    "HostPrivilegeMode",
    "JobStatus",
    "NotifyPolicy",
    "SensorTriggerCondition",
    "SensorWakeMode",
    "SteeringAction",
    "SudoApprovalDecision",
    "SudoPolicy",
    "TopicKind",
    "TurnStatus",
)


class TopicKind(StrEnum):
    """Classification of a Telegram Forum Topic managed by Antigravity Ops."""

    CONTROL_PANEL = "control_panel"
    PERMANENT_WORKSPACE = "permanent_workspace"
    TASK_TOPIC = "task_topic"


class SudoPolicy(StrEnum):
    """Host-level default authorization policy for `exec(..., sudo=True)`."""

    AUTO_ALLOW = "auto_allow"
    ASK_WITH_TTL = "ask_with_ttl"
    ASK_ALWAYS = "ask_always"


class SudoApprovalDecision(StrEnum):
    """Owner decision returned from an interactive Telegram sudo approval card."""

    ALLOW_ONCE = "allow_once"
    ALLOW_HOST = "allow_host"
    ALLOW_TOPIC_ALL = "allow_topic_all"
    DENY = "deny"
    EXPIRED = "expired"


class HostPrivilegeMode(StrEnum):
    """Probed privilege escalation capability on a remote SSH host."""

    ROOT_DIRECT = "root_direct"
    SUDO_NOPASSWD = "sudo_nopasswd"
    SUDO_PASSWORD = "sudo_password"
    UNPRIVILEGED_ONLY = "unprivileged_only"


class HostArch(StrEnum):
    """Probed CPU architecture of a remote SSH host."""

    X86_64 = "x86_64"
    AARCH64 = "aarch64"
    UNSUPPORTED = "unsupported"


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


class NotifyPolicy(StrEnum):
    """Delivery rule for automation wake turns and sensor reports."""

    ALWAYS = "always"
    ALERT_ONLY = "alert_only"


class SensorTriggerCondition(StrEnum):
    """Condition evaluated by a zero-token sensor before triggering reflex or LLM wake."""

    ON_EXIT_ZERO = "on_exit_zero"
    ON_EXIT_NONZERO = "on_exit_nonzero"
    ON_OUTPUT_CHANGE = "on_output_change"
    ON_REGEX_MATCH = "on_regex_match"


class SensorWakeMode(StrEnum):
    """Determines whether a triggered sensor wakes the LLM or stays 0-token."""

    ALWAYS = "always"
    ON_ACTION_FAILURE = "on_action_failure"
    NEVER = "never"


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
