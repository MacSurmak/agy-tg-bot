"""Add Antigravity Ops core tables: ssh_identities, hosts, workspace_topics, automations.

Revision ID: 0002_agy_ops_core
Revises: 0001_initial_core
Create Date: 2026-12-28 14:00:00+00:00
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

import sqlalchemy as sa
from alembic import op

revision: Final[str] = "0002_agy_ops_core"
down_revision: Final[str | None] = "0001_initial_core"
branch_labels: Final[str | Sequence[str] | None] = None
depends_on: Final[str | Sequence[str] | None] = None


def upgrade() -> None:
    """Create 3NF Antigravity Ops core tables."""
    op.create_table(
        "ssh_identities",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("private_key_path", sa.String(length=512), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("passphrase_enc", sa.Text(), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ssh_identities")),
        sa.UniqueConstraint("name", name=op.f("uq_ssh_identities_name")),
    )
    op.create_index(op.f("ix_ssh_identities_name"), "ssh_identities", ["name"], unique=True)

    op.create_table(
        "hosts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("alias", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False, server_default=sa.text("22")),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("identity_id", sa.Integer(), nullable=False),
        sa.Column("proxy_jump_host_id", sa.Integer(), nullable=True),
        sa.Column("sudo_password_enc", sa.Text(), nullable=True),
        sa.Column(
            "sudo_policy",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'ask_with_ttl'"),
        ),
        sa.Column("group_tag", sa.String(length=64), nullable=True),
        sa.Column("passport_path", sa.String(length=512), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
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
            ["identity_id"],
            ["ssh_identities.id"],
            name=op.f("fk_hosts_identity_id_ssh_identities"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["proxy_jump_host_id"],
            ["hosts.id"],
            name=op.f("fk_hosts_proxy_jump_host_id_hosts"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_hosts")),
        sa.UniqueConstraint("alias", name=op.f("uq_hosts_alias")),
    )
    op.create_index(op.f("ix_hosts_alias"), "hosts", ["alias"], unique=True)
    op.create_index(op.f("ix_hosts_group_tag"), "hosts", ["group_tag"], unique=False)
    op.create_index(op.f("ix_hosts_is_active"), "hosts", ["is_active"], unique=False)

    op.create_table(
        "workspace_topics",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("chat_id", sa.BigInteger(), nullable=False),
        sa.Column("topic_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("agy_conversation_id", sa.String(length=128), nullable=True),
        sa.Column("last_user_msg_id", sa.Integer(), nullable=True),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("account_name", sa.String(length=128), nullable=True),
        sa.Column("cwd_path", sa.String(length=512), nullable=False),
        sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.false()),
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
        sa.PrimaryKeyConstraint("id", name=op.f("pk_workspace_topics")),
        sa.UniqueConstraint("chat_id", "topic_id", name="uq_workspace_topics_chat_topic"),
        sa.UniqueConstraint(
            "agy_conversation_id",
            name=op.f("uq_workspace_topics_agy_conversation_id"),
        ),
    )
    op.create_index(op.f("ix_workspace_topics_chat_id"), "workspace_topics", ["chat_id"])
    op.create_index(op.f("ix_workspace_topics_topic_id"), "workspace_topics", ["topic_id"])
    op.create_index(
        op.f("ix_workspace_topics_agy_conversation_id"),
        "workspace_topics",
        ["agy_conversation_id"],
        unique=True,
    )
    op.create_index(op.f("ix_workspace_topics_is_archived"), "workspace_topics", ["is_archived"])

    op.create_table(
        "automations",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("topic_db_id", sa.Integer(), nullable=False),
        sa.Column("host_id", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column(
            "kind",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'poll_command'"),
        ),
        sa.Column(
            "status",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'active'"),
        ),
        sa.Column("command", sa.Text(), nullable=True),
        sa.Column("match_pattern", sa.String(length=512), nullable=True),
        sa.Column("interval_sec", sa.Integer(), nullable=True),
        sa.Column("cron_expr", sa.String(length=128), nullable=True),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("prompt", sa.Text(), nullable=False),
        sa.Column("last_fired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default=sa.text("0")),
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
            name=op.f("fk_automations_topic_db_id_workspace_topics"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["host_id"],
            ["hosts.id"],
            name=op.f("fk_automations_host_id_hosts"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_automations")),
    )
    op.create_index(op.f("ix_automations_topic_db_id"), "automations", ["topic_db_id"])
    op.create_index(op.f("ix_automations_kind"), "automations", ["kind"])
    op.create_index(op.f("ix_automations_status"), "automations", ["status"])
    op.create_index(op.f("ix_automations_next_run_at"), "automations", ["next_run_at"])


def downgrade() -> None:
    """Drop Antigravity Ops core tables in reverse FK dependency order."""
    op.drop_table("automations")
    op.drop_table("workspace_topics")
    op.drop_table("hosts")
    op.drop_table("ssh_identities")
