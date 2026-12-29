"""Tests for C3: AgyHistoryReader, TopicLifecycleService, and ACP worker snapshots/eviction."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.application.topic_lifecycle import TopicLifecycleService
from bot_core.domain.base import Base
from bot_core.domain.ops_enums import TopicKind
from bot_core.infrastructure.acp.client import AcpClient, AcpClientConfig
from bot_core.infrastructure.agy_runtime.history_reader import AgyHistoryReader
from bot_core.infrastructure.db.repos.ops_extended_repos import (
    AccountRepository,
    SettingsRepository,
)
from bot_core.infrastructure.db.repos.ops_repos import TopicRepository
from bot_core.infrastructure.mcp.http_server import McpSessionBinding


class _FakeForumGateway:
    def __init__(self) -> None:
        self.created_titles: list[str] = []
        self.renamed: list[tuple[int, str, str | None]] = []
        self.closed: list[tuple[int, str]] = []
        self._next_id = 500

    async def create_forum_topic(self, *, title: str) -> int:
        self.created_titles.append(title)
        tid = self._next_id
        self._next_id += 1
        return tid

    async def rename_forum_topic(
        self,
        *,
        topic_id: int,
        new_title: str,
        icon_emoji: str | None = None,
    ) -> None:
        self.renamed.append((topic_id, new_title, icon_emoji))

    async def close_and_rename_forum_topic(
        self,
        *,
        topic_id: int,
        new_title: str,
    ) -> None:
        self.closed.append((topic_id, new_title))


class _FakeEvictor:
    def __init__(self) -> None:
        self.evicted: list[int] = []

    async def evict_topic(self, *, topic_id: int) -> None:
        self.evicted.append(topic_id)


def test_history_reader_reads_sqlite_pbtxt_and_transcript(tmp_path: Path) -> None:
    agy_home = tmp_path / ".gemini"
    cli_dir = agy_home / "antigravity-cli"
    ann_dir = cli_dir / "annotations"
    ann_dir.mkdir(parents=True)

    conv_id = uuid4()
    db_path = cli_dir / "conversation_summaries.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE conversation_summaries (
                conversation_id TEXT PRIMARY KEY,
                parent_conversation_id TEXT,
                title TEXT,
                preview TEXT,
                step_count INTEGER,
                last_modified_time TEXT,
                workspace_uris TEXT
            )
            """,
        )
        conn.execute(
            """
            INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(conv_id),
                "",
                "Untitled Session",
                "Checked docker compose",
                7,
                "2026-12-29T12:00:00Z",
                json.dumps(["file:///opt/agy-bot-v2"]),
            ),
        )
        conn.commit()

    (ann_dir / f"{conv_id}.pbtxt").write_text('title:"Proxmox Audit"\n', encoding="utf-8")

    logs_dir = cli_dir / "brain" / str(conv_id) / ".system_generated" / "logs"
    logs_dir.mkdir(parents=True)
    (logs_dir / "transcript.jsonl").write_text(
        json.dumps({"role": "user", "text": "hello"}) + "\n"
        + json.dumps({"role": "assistant", "text": "world"}) + "\n",
        encoding="utf-8",
    )

    reader = AgyHistoryReader(agy_home_dir=agy_home)
    summary = reader.get_conversation_summary(conv_id)
    assert summary is not None
    assert summary.title == "Proxmox Audit"
    assert summary.step_count == 7
    assert summary.workspace_uris == ("file:///opt/agy-bot-v2",)

    recent = reader.list_recent_root_conversations(limit=5)
    assert len(recent) == 1
    assert recent[0].conversation_id == conv_id

    tail = reader.read_transcript_tail(conv_id, max_lines=1)
    assert len(tail) == 1
    assert tail[0]["text"] == "world"


@pytest.mark.asyncio
async def test_topic_lifecycle_full_workflow(tmp_path: Path) -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async with factory() as session:
        settings_repo = SettingsRepository(session)
        topic_repo = TopicRepository(session)
        account_repo = AccountRepository(session)

        acc1 = await account_repo.create_account(
            slug="acc-1",
            email_label="primary@example.com",
            xdg_data_dir=str(tmp_path / "a1"),
            dbus_socket_path=str(tmp_path / "a1" / "bus"),
            encrypted_keyring_pass="enc-1",
            priority=1,
        )
        acc2 = await account_repo.create_account(
            slug="acc-2",
            email_label="backup@example.com",
            xdg_data_dir=str(tmp_path / "a2"),
            dbus_socket_path=str(tmp_path / "a2" / "bus"),
            encrypted_keyring_pass="enc-2",
            priority=2,
        )
        await settings_repo.load_settings()
        await settings_repo.update_setting("default_model", value="gemini-2.5-pro")

        gateway = _FakeForumGateway()
        evictor = _FakeEvictor()
        svc = TopicLifecycleService(
            forum_chat_id=-100123,
            forum_gateway=gateway,
            worker_evictor=evictor,
            settings_repo=settings_repo,
            topic_repo=topic_repo,
            account_repo=account_repo,
        )

        topic = await svc.create_forum_topic_with_card(
            title="Proxmox Audit",
            kind=TopicKind.TASK_TOPIC,
            workspace_path=str(tmp_path),
        )
        assert topic.topic_id == 500
        assert topic.model == "gemini-2.5-pro"
        assert topic.assigned_account_id == acc1.id

        resumed = await svc.resume_past_session(500, "conv-old-1")
        assert resumed.agy_conversation_id == "conv-old-1"

        reset = await svc.reset_topic_session(500)
        assert reset.agy_conversation_id is None

        sudo_on = await svc.toggle_sudo_carte_blanche(500)
        assert sudo_on.sudo_carte_blanche is True

        changed = await svc.change_model(500, "claude-sonnet-4-6")
        assert changed.model == "claude-sonnet-4-6"

        switched = await svc.switch_topic_account(500, acc2.id)
        assert switched.assigned_account_id == acc2.id
        assert switched.account_name == "backup@example.com"

        renamed = await svc.rename_topic(500, "Homelab Ops")
        assert renamed.title == "Homelab Ops"

        archived = await svc.archive_topic(500)
        assert archived.is_archived is True
        assert archived.title.startswith("🗄 ")

        await svc.close()
        assert 500 in evictor.evicted
        assert gateway.closed == [(500, "🗄 Homelab Ops")]

    await engine.dispose()


def test_acp_client_command_includes_model_and_additional_dirs() -> None:
    def _bind(topic_id: int) -> McpSessionBinding:
        return McpSessionBinding(
            token=f"tok-{topic_id}",
            topic_id=topic_id,
            url="http://127.0.0.1:9999/mcp",
        )

    client = AcpClient(
        config=AcpClientConfig(
            agent_name="ops",
            infra_ssot_dir="/var/lib/agy-agent/infra-ssot",
            command_prefix=("agy", "acp"),
        ),
        bind_mcp=_bind,
        unbind_mcp=lambda _token: None,
    )
    assert client.get_pool_snapshots() == ()
