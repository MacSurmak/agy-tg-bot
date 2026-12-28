"""3NF SQLAlchemy 2.x ORM models for Antigravity Ops Core (hosts, topics, automations).

Responsibility:
    Defines the relational persistence schema extending `bot_core.domain.models`:
    - `SshIdentity`: named SSH private key metadata and optional Fernet-encrypted passphrase.
    - `Host`: flat, strictly equal SSH host registry (including optional `ProxyJump`
      self-reference, Fernet-encrypted sudo password, and editable passport path).
    - `WorkspaceTopic`: 1-to-1 binding between a Telegram Forum Topic and an `agy`
      conversation UUID, tracking `last_user_msg_id` for reliable wake-turn replies.
    - `Automation`: unified ACID persistence for zero-token sensors (`POLL_COMMAND`,
      `STREAM_WATCH`) and scheduled timers (`CRON_TIMER`, `ONE_SHOT_TIMER`).

Invariants:
    - All hosts are strictly equal SSH endpoints; zero special-case host types or
      transport-specific columns (`ct:<id>`, `sshfs_*`, `ssh_credentials`).
    - All secrets (`passphrase_enc`, `sudo_password_enc`) are stored strictly as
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
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from bot_core.domain.base import Base, TimestampMixin
from bot_core.domain.ops_enums import AutomationKind, AutomationStatus, SudoPolicy

__all__: Final[tuple[str, ...]] = (
    "Automation",
    "Host",
    "SshIdentity",
    "WorkspaceTopic",
)


class SshIdentity(TimestampMixin, Base):
    """Named SSH keypair owned exclusively by the `agy-bot` control plane."""

    __tablename__ = "ssh_identities"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    private_key_path: Mapped[str] = mapped_column(String(512), nullable=False)
    public_key: Mapped[str] = mapped_column(Text, nullable=False)
    passphrase_enc: Mapped[str | None] = mapped_column(Text, nullable=True)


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
    agy_conversation_id: Mapped[str | None] = mapped_column(
        String(128),
        unique=True,
        nullable=True,
        index=True,
    )
    last_user_msg_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model: Mapped[str] = mapped_column(String(128), nullable=False)
    account_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cwd_path: Mapped[str] = mapped_column(String(512), nullable=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)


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
    match_pattern: Mapped[str | None] = mapped_column(String(512), nullable=True)
    interval_sec: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cron_expr: Mapped[str | None] = mapped_column(String(128), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )
    prompt: Mapped[str] = mapped_column(Text, nullable=False)
    last_fired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
