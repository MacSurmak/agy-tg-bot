"""Step 6 end-to-end integration smoke test for `OpsApplication` bootstrap.

Responsibility:
    Boots the real `OpsApplication` stack against an in-memory SQLite async DB
    and real loopback `StreamableHttpMcpServer` to verify:
    - `sync_commands()` registers ONLY `/start` in Telegram's command menu.
    - Real HTTP JSON-RPC calls to `/mcp` (`tools/list`, `manage_automation`
      create -> list -> pause) authenticate via Bearer token and persist to DB.
    - `tick_automations()` evaluates persisted rows cleanly with zero errors.
    - `stop()` shuts down the MCP HTTP server and SSH pool cleanly.
"""

from __future__ import annotations

import json
import socket
from datetime import UTC, datetime
from pathlib import Path
from typing import Final
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from aiogram import Bot
from aiogram.types import Chat, Document, Message, PhotoSize, Voice
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.config.ops_settings import OpsSettings
from bot_core.config.settings import (
    AppSettings,
    DatabaseSettings,
    HealthSettings,
    RedisSettings,
    SchedulerSettings,
    SecretsSettings,
    Settings,
    TelegramSettings,
    ThrottlingSettings,
    WebhookSettings,
)
from bot_core.domain.base import Base
from bot_core.domain.enums import AuthMode
from bot_core.infrastructure.db.repos.ops_repos import TopicRepository
from bot_core.lexicon.loader import LexiconRegistry
from bot_core.ops_bootstrap import OpsApplication
from bot_core.presentation.handlers.ops import extract_media_descriptor

_OWNER_ID: Final[int] = 990011
_TOPIC_ID: Final[int] = 42
_HTTP_OK: Final[int] = 200
_EXPECTED_TOOLS: Final[int] = 13


def _free_loopback_port() -> int:
    """Allocates an unused ephemeral TCP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_settings(tmp_path: Path, *, mcp_port: int) -> Settings:
    """Constructs a valid `Settings` instance pointing at temporary directories."""
    return Settings(
        app=AppSettings(
            name="agy-bot-v2-test",
            timezone="UTC",
            log_level="INFO",
            log_file=str(tmp_path / "bot.log"),
        ),
        telegram=TelegramSettings(
            admin_ids=(_OWNER_ID,),
            default_language="ru",
            supported_languages=("ru", "en"),
            auth_mode=AuthMode.WHITELIST,
            use_local_api=False,
        ),
        throttling=ThrottlingSettings(
            callback_lock_ms=2000,
            message_window_sec=1,
            message_ban_sec=5,
            message_warn_cooldown_sec=10,
        ),
        redis=RedisSettings(
            fsm_state_ttl_sec=3600,
            fsm_data_ttl_sec=3600,
            last_seen_debounce_sec=60,
            error_alert_debounce_sec=60,
        ),
        database=DatabaseSettings(
            pool_size=2,
            max_overflow=2,
            pool_timeout_sec=5,
            pool_recycle_sec=1800,
            echo_sql=False,
        ),
        webhook=WebhookSettings(
            enabled=False,
            host="127.0.0.1",
            port=8080,
            path="/webhook",
            base_url="",
        ),
        health=HealthSettings(enabled=False, host="127.0.0.1", port=8090),
        scheduler=SchedulerSettings(enabled=False, standalone_mode=False),
        ops=OpsSettings(
            agy_binary="agy",
            agent_user="agy-agent",
            agent_name="ops",
            default_model="gemini-2.5-pro",
            infra_ssot_dir=str(tmp_path / "infra-ssot"),
            topics_root_dir=str(tmp_path / "topics"),
            mcp_bind_host="127.0.0.1",
            mcp_bind_port=mcp_port,
            default_exec_timeout_sec=10,
            max_exec_timeout_sec=60,
            max_output_bytes=65536,
            sudo_ttl_sec=3600,
            sudo_approval_wait_sec=60,
            ssh_idle_ttl_sec=300,
            ssh_connect_timeout_sec=10,
            burst_debounce_sec=0.05,
            automation_max_errors=3,
        ),
        secrets=SecretsSettings(
            bot_token=SecretStr("123456:TEST_TOKEN_SECRET"),
            db_dsn=SecretStr("sqlite+aiosqlite:///:memory:"),
            redis_url=SecretStr("redis://127.0.0.1:6379/0"),
            encryption_key=None,
            webhook_secret=None,
        ),
    )


@pytest.mark.asyncio
async def test_ops_application_end_to_end_smoke(
    tmp_path: Path,
    test_lexicon: LexiconRegistry,
) -> None:
    """Boots OpsApplication, verifies /start-only commands, live HTTP MCP, and clean shutdown."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
        engine,
        expire_on_commit=False,
    )

    async with session_factory() as session:
        await TopicRepository(session).create(
            chat_id=_OWNER_ID,
            topic_id=_TOPIC_ID,
            title="Smoke Topic",
            model="gemini-2.5-pro",
            cwd_path=str(tmp_path / "topics" / "topic_42"),
        )
        await session.commit()

    mock_bot = MagicMock(spec=Bot)
    mock_bot.set_my_commands = AsyncMock(return_value=True)
    port = _free_loopback_port()
    settings = _make_settings(tmp_path, mcp_port=port)

    ops_app = OpsApplication(
        bot=mock_bot,
        settings=settings,
        lexicon=test_lexicon,
        session_factory=session_factory,
        vault=None,
        log_dir=tmp_path / "ops_logs",
    )

    await ops_app.start()
    try:
        # 1. Telegram command menu registers ONLY /start
        await ops_app.sync_commands()
        cmds = mock_bot.set_my_commands.await_args.args[0]
        assert [c.command for c in cmds] == ["start"]

        # 2. Bot secrets are pre-seeded in SecretRedactor
        assert "[REDACTED]" in ops_app.redactor.redact("leaked 123456:TEST_TOKEN_SECRET here")

        # 3. Real loopback Streamable HTTP MCP round-trip (tools/list + manage_automation)
        binding = ops_app.mcp_server.register_session(topic_id=_TOPIC_ID)
        headers = {"Authorization": f"Bearer {binding.token}"}
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp_list = await client.post(
                binding.url,
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert resp_list.status_code == _HTTP_OK
            tools = resp_list.json()["result"]["tools"]
            assert len(tools) == _EXPECTED_TOOLS

            resp_create = await client.post(
                binding.url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "manage_automation",
                        "arguments": {
                            "action": "create",
                            "name": "nightly_check",
                            "kind": "cron_timer",
                            "cron_expr": "0 3 * * *",
                            "prompt": "Check ZFS pool health",
                        },
                    },
                },
            )
            assert resp_create.status_code == _HTTP_OK
            created_payload = json.loads(
                resp_create.json()["result"]["content"][0]["text"],
            )
            assert created_payload["status"] == "created"
            auto_id = int(created_payload["automation_id"])

            # 4. AutomationRunner ticks against the real persisted DB row cleanly
            tick = await ops_app.tick_automations()
            assert tick.checked == 1
            assert tick.errors == 0

            # 5. Pause automation via MCP and verify tick checks 0 active rows
            resp_pause = await client.post(
                binding.url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "manage_automation",
                        "arguments": {"action": "pause", "automation_id": auto_id},
                    },
                },
            )
            assert resp_pause.status_code == _HTTP_OK
            tick_after = await ops_app.tick_automations()
            assert tick_after.checked == 0
    finally:
        await ops_app.stop()
        await engine.dispose()


def test_extract_media_descriptor_sanitizes_and_classifies() -> None:
    """Verifies media descriptor extraction and filename traversal sanitization."""
    chat = Chat(id=-1001234567890, type="supergroup")
    now = datetime.now(tz=UTC)

    doc_msg = Message(
        message_id=10,
        date=now,
        chat=chat,
        document=Document(
            file_id="doc_123",
            file_unique_id="u_doc_123",
            file_name="../../etc/passwd;rm.log",
        ),
    )
    assert extract_media_descriptor(doc_msg) == ("doc_123", "passwd_rm.log")

    photo_msg = Message(
        message_id=11,
        date=now,
        chat=chat,
        photo=[
            PhotoSize(file_id="p_small", file_unique_id="u1", width=90, height=90),
            PhotoSize(file_id="p_large", file_unique_id="u2", width=1280, height=720),
        ],
    )
    assert extract_media_descriptor(photo_msg) == ("p_large", "photo.jpg")

    voice_msg = Message(
        message_id=12,
        date=now,
        chat=chat,
        voice=Voice(file_id="v_1", file_unique_id="uv1", duration=3),
    )
    assert extract_media_descriptor(voice_msg) == ("v_1", "voice.ogg")

    text_msg = Message(message_id=13, date=now, chat=chat, text="hello")
    assert extract_media_descriptor(text_msg) is None
