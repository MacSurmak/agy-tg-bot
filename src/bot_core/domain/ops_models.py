"""3NF SQLAlchemy 2.x ORM models for Antigravity Ops Core.

Responsibility:
    Defines the relational persistence schema extending `bot_core.domain.models`:
    - `SystemSetting`: dynamic key-value runtime settings (`ui_language`,
      `default_model`, `dashboard_msg_id`) stored as validated JSON text.
    - `GoogleAccount`: isolated `agy` OAuth profile pool with encrypted keyring
      passphrase, encrypted token backup, priority, default flag, and quota cache.
    - `SshIdentity`: named SSH private key metadata with default SSH username
      and optional Fernet-encrypted passphrase / default sudo password.
    - `Host`: flat, strictly equal SSH host registry (optional `ProxyJump`
      self-reference, Fernet-encrypted sudo password override, probed privilege
      mode and CPU arch, editable passport path).
    - `WorkspaceTopic`: 1-to-1 binding between a Telegram Forum Topic and an `agy`
      conversation UUID, tracking topic kind, assigned account, pinned card ID,
      persisted sudo carte-blanche, and `last_user_msg_id`.
    - `TopicSession`: per-conversation turn, token, and duration telemetry.
    - `Automation`: unified ACID persistence for zero-token sensors (`POLL_COMMAND`,
      `STREAM_WATCH`, reflex `action_command`, `wake_mode`) and scheduled timers.

Invariants:
    - All hosts are strictly equal SSH endpoints; zero special-case host types or
      transport-specific columns (`ct:<id>`, `sshfs_*`, `ssh_credentials`).
    - All secrets (`passphrase_enc`, `default_sudo_password_enc`, `sudo_password_enc`,
      `encrypted_keyring_pass`, `encrypted_token_backup`) are stored strictly as
      Fernet ciphertext managed by `agy-bot`, never exposed to `agy-agent`.
    - All timestamps use timezone-aware UTC (`DateTime(timezone=True)`).

Dependencies:
    datetime, sqlalchemy, bot_core.domain.base, bot_core.domain.ops_enums.
"""

from __future__ import annotations

from datetime import datetime
from typing import Final

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from bot_core.domain.base import Base, TimestampMixin
from bot_core.domain.ops_enums import (
    AutomationKind,
    AutomationStatus,
    HostArch,
    HostPrivilegeMode,
    NotifyPolicy,
    SensorTriggerCondition,
    SensorWakeMode,
    SudoPolicy,
    TopicKind,
)

__all__: Final[tuple[str, ...]] = (
    "Automation",
    "GoogleAccount",
    "Host",
    "SshIdentity",
    "SystemSetting",
    "TopicSession",
    "WorkspaceTopic",
)


class SystemSetting(Base):
    """Dynamic runtime setting stored in PostgreSQL as JSON-encoded text."""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class GoogleAccount(TimestampMixin, Base):
    """Isolated Google/Antigravity OAuth profile with quota tracking and failover priority."""

    __tablename__ = "google_accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    slug: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    email_label: Mapped[str] = mapped_column(String(255), nullable=False)
    xdg_data_dir: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    dbus_socket_path: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    encrypted_keyring_pass: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_token_backup: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    priority: Mapped[int] = mapped_column(Integer, default=100, nullable=False)
    last_quota_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_quota_check_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    @property
    def display_email(self) -> str:
        """Returns cleaned email label if present, otherwise the unique profile slug."""
        stripped = self.email_label.strip()
        return stripped if stripped else self.slug


class SshIdentity(TimestampMixin, Base):
    """Named SSH keypair owned exclusively by the `agy-bot` control plane."""

    __tablename__ = "ssh_identities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    private_key_path: Mapped[str] = mapped_column(String(512), nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    passphrase_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    default_sudo_password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)


class Host(TimestampMixin, Base):
    """Flat, strictly equal SSH target host with optional ProxyJump and sudo vault."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alias: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=22, nullable=False)
    username: Mapped[str] = mapped_column(String(64), nullable=False)
    identity_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("ssh_identities.id", ondelete="RESTRICT"),
        nullable=False,
    )
    proxy_jump_host_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("hosts.id", ondelete="SET NULL"),
        nullable=True,
    )
    sudo_password_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    sudo_policy: Mapped[str] = mapped_column(
        String(32),
        default=SudoPolicy.ASK_WITH_TTL.value,
        nullable=False,
    )
    privilege_mode: Mapped[str] = mapped_column(
        String(32),
        default=HostPrivilegeMode.SUDO_PASSWORD.value,
        nullable=False,
    )
    arch: Mapped[str] = mapped_column(
        String(32),
        default=HostArch.X86_64.value,
        nullable=False,
    )
    group_tag: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    passport_path: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)


class WorkspaceTopic(TimestampMixin, Base):
    """1-to-1 binding between a Telegram Forum Topic and an `agy` conversation."""

    __tablename__ = "workspace_topics"
    __table_args__ = (
        UniqueConstraint("chat_id", "topic_id", name="uq_workspace_topics_chat_topic"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    chat_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    topic_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    kind: Mapped[str] = mapped_column(
        String(32),
        default=TopicKind.TASK_TOPIC.value,
        nullable=False,
    )
    agy_conversation_id: Mapped[str | None] = mapped_column(
        String(128),
        unique=True,
        nullable=True,
        index=True,
    )
    last_user_msg_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pinned_card_msg_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    assigned_account_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("google_accounts.id", ondelete="SET NULL"),
        nullable=True,
    )
    account_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cwd_path: Mapped[str] = mapped_column(String(512), nullable=False)
    sudo_carte_blanche: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)


class TopicSession(TimestampMixin, Base):
    """Per-conversation turn, token, and duration metrics for a WorkspaceTopic."""

    __tablename__ = "topic_sessions"

    conversation_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    topic_db_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("workspace_topics.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    account_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("google_accounts.id", ondelete="SET NULL"),
        nullable=True,
    )
    workspace_path: Mapped[str] = mapped_column(String(512), nullable=False)
    turns_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cumulative_tokens: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    cumulative_duration_sec: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    last_turn_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class Automation(TimestampMixin, Base):
    """Persisted zero-token sensor or scheduled timer bound to a WorkspaceTopic."""

    __tablename__ = "automations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    topic_db_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("workspace_topics.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    host_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("hosts.id", ondelete="SET NULL"),
        nullable=True,
    )
    reply_to_message_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    kind: Mapped[str] = mapped_column(
        String(32),
        default=AutomationKind.POLL_COMMAND.value,
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(32),
        default=AutomationStatus.ACTIVE.value,
        nullable=False,
        index=True,
    )
    command: Mapped[str | None] = mapped_column(Text, nullable=True)
    trigger_condition: Mapped[str] = mapped_column(
        String(32),
        default=SensorTriggerCondition.ON_REGEX_MATCH.value,
        nullable=False,
    )
    match_pattern: Mapped[str | None] = mapped_column(String(512), nullable=True)
    action_command: Mapped[str | None] = mapped_column(Text, nullable=True)
    wake_mode: Mapped[str] = mapped_column(
        String(32),
        default=SensorWakeMode.ALWAYS.value,
        nullable=False,
    )
    interval_sec: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cooldown_sec: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    one_shot: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    cron_expr: Mapped[str | None] = mapped_column(String(128), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    notify_policy: Mapped[str] = mapped_column(
        String(32),
        default=NotifyPolicy.ALWAYS.value,
        nullable=False,
    )
    triggers_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_fired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
