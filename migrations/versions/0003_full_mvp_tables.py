"""Add full MVP tables (system_settings, google_accounts, topic_sessions) and columns.

Revision ID: 0003_full_mvp_tables
Revises: 0002_agy_ops_core
Create Date: 2026-12-29 12:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: Final[str] = "0003_full_mvp_tables"
down_revision: Final[str | None] = "0002_agy_ops_core"
branch_labels: Final[str | Sequence[str] | None] = None
depends_on: Final[str | Sequence[str] | None] = None


def upgrade() -> None:
    """Create system_settings, google_accounts, topic_sessions and extend ops tables."""
    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("value_json", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_system_settings")),
    )

    op.create_table(
        "google_accounts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("slug", sa.String(length=255), nullable=False),
        sa.Column("email_label", sa.String(length=255), nullable=False),
        sa.Column("xdg_data_dir", sa.Text(), nullable=False),
        sa.Column("dbus_socket_path", sa.Text(), nullable=False),
        sa.Column("encrypted_keyring_pass", sa.Text(), nullable=False),
        sa.Column("encrypted_token_backup", sa.Text(), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("priority", sa.Integer(), nullable=False, server_default=sa.text("100")),
        sa.Column("last_quota_json", sa.Text(), nullable=True),
        sa.Column("last_quota_check_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_google_accounts")),
        sa.UniqueConstraint("slug", name=op.f("uq_google_accounts_slug")),
        sa.UniqueConstraint("xdg_data_dir", name=op.f("uq_google_accounts_xdg_data_dir")),
        sa.UniqueConstraint(
            "dbus_socket_path",
            name=op.f("uq_google_accounts_dbus_socket_path"),
        ),
    )
    op.create_index(op.f("ix_google_accounts_slug"), "google_accounts", ["slug"], unique=True)
    op.create_index(op.f("ix_google_accounts_is_enabled"), "google_accounts", ["is_enabled"])

    op.create_table(
        "topic_sessions",
        sa.Column("conversation_id", sa.String(length=128), nullable=False),
        sa.Column("topic_db_id", sa.Integer(), nullable=False),
        sa.Column("account_id", sa.Integer(), nullable=True),
        sa.Column("workspace_path", sa.String(length=512), nullable=False),
        sa.Column("turns_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column(
            "cumulative_tokens",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "cumulative_duration_sec",
            sa.Float(),
            nullable=False,
            server_default=sa.text("0.0"),
        ),
        sa.Column("last_turn_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["topic_db_id"],
            ["workspace_topics.id"],
            name=op.f("fk_topic_sessions_topic_db_id_workspace_topics"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["account_id"],
            ["google_accounts.id"],
            name=op.f("fk_topic_sessions_account_id_google_accounts"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("conversation_id", name=op.f("pk_topic_sessions")),
    )
    op.create_index(op.f("ix_topic_sessions_topic_db_id"), "topic_sessions", ["topic_db_id"])

    op.add_column(
        "ssh_identities",
        sa.Column("username", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "ssh_identities",
        sa.Column("default_sudo_password_enc", sa.Text(), nullable=True),
    )

    op.add_column(
        "hosts",
        sa.Column(
            "privilege_mode",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'sudo_password'"),
        ),
    )
    op.add_column(
        "hosts",
        sa.Column(
            "arch",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'x86_64'"),
        ),
    )

    op.add_column(
        "workspace_topics",
        sa.Column(
            "kind",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'task_topic'"),
        ),
    )
    op.add_column(
        "workspace_topics",
        sa.Column("pinned_card_msg_id", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "workspace_topics",
        sa.Column("assigned_account_id", sa.Integer(), nullable=True),
    )
    op.add_column(
        "workspace_topics",
        sa.Column(
            "sudo_carte_blanche",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.create_foreign_key(
        op.f("fk_workspace_topics_assigned_account_id_google_accounts"),
        "workspace_topics",
        "google_accounts",
        ["assigned_account_id"],
        ["id"],
        ondelete="SET NULL",
    )

    op.add_column(
        "automations",
        sa.Column("reply_to_message_id", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "automations",
        sa.Column(
            "trigger_condition",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'on_regex_match'"),
        ),
    )
    op.add_column(
        "automations",
        sa.Column("action_command", sa.Text(), nullable=True),
    )
    op.add_column(
        "automations",
        sa.Column(
            "wake_mode",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'always'"),
        ),
    )
    op.add_column(
        "automations",
        sa.Column("cooldown_sec", sa.Integer(), nullable=False, server_default=sa.text("60")),
    )
    op.add_column(
        "automations",
        sa.Column("one_shot", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column(
        "automations",
        sa.Column(
            "notify_policy",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'always'"),
        ),
    )
    op.add_column(
        "automations",
        sa.Column("triggers_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
    )


def downgrade() -> None:
    """Revert full MVP tables and added columns."""
    op.drop_column("automations", "triggers_count")
    op.drop_column("automations", "notify_policy")
    op.drop_column("automations", "one_shot")
    op.drop_column("automations", "cooldown_sec")
    op.drop_column("automations", "wake_mode")
    op.drop_column("automations", "action_command")
    op.drop_column("automations", "trigger_condition")
    op.drop_column("automations", "reply_to_message_id")

    op.drop_constraint(
        op.f("fk_workspace_topics_assigned_account_id_google_accounts"),
        "workspace_topics",
        type_="foreignkey",
    )
    op.drop_column("workspace_topics", "sudo_carte_blanche")
    op.drop_column("workspace_topics", "assigned_account_id")
    op.drop_column("workspace_topics", "pinned_card_msg_id")
    op.drop_column("workspace_topics", "kind")

    op.drop_column("hosts", "arch")
    op.drop_column("hosts", "privilege_mode")

    op.drop_column("ssh_identities", "default_sudo_password_enc")
    op.drop_column("ssh_identities", "username")

    op.drop_table("topic_sessions")
    op.drop_table("google_accounts")
    op.drop_table("system_settings")
