"""Commit C8 tests: TopicEmojiRegistry, Workspace Topic Passport, TopicSession, OpsApplication wiring."""

from __future__ import annotations

import json
import socket
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram import Bot
from aiogram.types import Sticker, StickerSet
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.application.sudo_cache import SudoGate
from bot_core.application.topic_coordinator import TopicCoordinator, TopicKey, TopicMessageBatch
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
from bot_core.domain.ops_enums import SudoApprovalDecision, TurnStatus
from bot_core.domain.ops_ports import (
    AcpTurnEvent,
    AcpUsageSnapshot,
    AcpWorkerSnapshot,
    SudoApprovalRequest,
)
from bot_core.infrastructure.db.repos.ops_extended_repos import SessionRepository
from bot_core.infrastructure.db.repos.ops_repos import TopicRepository
from bot_core.lexicon.loader import load_lexicon
from bot_core.ops_bootstrap import OpsApplication
from bot_core.presentation.handlers.ops import OpsRuntime, execute_topic_turn
from bot_core.presentation.handlers.ops_panel import ControlPanelServices
from bot_core.presentation.handlers.ops_topic import render_topic_passport_html
from bot_core.presentation.messaging.turn_renderer import TelegramTurnSink, TurnRenderer
from bot_core.presentation.sudo_approver import SudoPromptTransport, TelegramSudoApprover
from bot_core.presentation.topic_emoji_registry import (
    TopicEmojiRegistry,
    load_topic_emoji_config_specs,
    normalize_emoji_key,
)

_LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"
_OWNER_ID = 391102946


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _FakeRunner:
    def __init__(self) -> None:
        self.last_model: str | None = None

    async def run_turn(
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
        del topic_id, conversation_id, prompt, cwd_path, attachments
        del account_env, account_slug, additional_dirs
        self.last_model = model_slug
        yield AcpTurnEvent(kind="session_started", text="sess-c8-12345678")
        yield AcpTurnEvent(kind="text", text="All services healthy.")
        yield AcpTurnEvent(
            kind="done",
            terminal_status=TurnStatus.COMPLETED,
            usage=AcpUsageSnapshot(
                context_tokens=1200,
                cumulative_input_tokens=800,
                cumulative_output_tokens=400,
                cumulative_cache_read_tokens=200,
                model=model_slug or "gemini-2.5-pro",
            ),
        )

    async def steer_turn(self, *, topic_id: int, text: str) -> None:
        del topic_id, text

    async def cancel_turn(self, *, topic_id: int) -> None:
        del topic_id

    async def fork_side_question(
        self,
        *,
        topic_id: int,
        conversation_id: str,
        question: str,
    ) -> str:
        del topic_id, conversation_id
        return f"Forked answer for: {question}"


class _AutoAllowApprover:
    async def request_approval(self, request: SudoApprovalRequest) -> SudoApprovalDecision:
        del request
        return SudoApprovalDecision.ALLOW_ONCE


@dataclass(frozen=True, slots=True)
class _NoopRedactor:
    def redact(self, text: str) -> str:
        return text


async def _make_session_factory(tmp_path: Path) -> async_sessionmaker[AsyncSession]:
    db_file = tmp_path / "c8_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return async_sessionmaker(engine, expire_on_commit=False)


def _make_ops_settings(tmp_path: Path, *, mcp_port: int) -> OpsSettings:
    return OpsSettings(
        agy_binary="agy",
        agent_user="agy-agent",
        agent_name="ops",
        default_model="gemini-2.5-pro",
        infra_ssot_dir=str(tmp_path / "infra-ssot"),
        topics_root_dir=str(tmp_path / "topics"),
        mcp_bind_host="127.0.0.1",
        mcp_bind_port=mcp_port,
        default_exec_timeout_sec=10,
        max_exec_timeout_sec=30,
        max_output_bytes=65536,
        sudo_ttl_sec=300,
        sudo_approval_wait_sec=60,
        ssh_idle_ttl_sec=60,
        ssh_connect_timeout_sec=10,
        burst_debounce_sec=0.0,
        automation_max_errors=3,
        forum_chat_id=-100999888,
    )


def _make_full_settings(tmp_path: Path, *, mcp_port: int) -> Settings:
    return Settings(
        app=AppSettings(
            name="agy-bot-v2-c8-test",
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
        ops=_make_ops_settings(tmp_path, mcp_port=mcp_port),
        secrets=SecretsSettings(
            bot_token=SecretStr("123456:ABCDEF_test_token_value"),
            db_dsn=SecretStr("postgresql+asyncpg://u:p@127.0.0.1:5432/db"),
            redis_url=SecretStr("redis://127.0.0.1:6379/0"),
        ),
    )


@pytest.mark.asyncio
async def test_topic_emoji_registry_loads_config_and_sticker_set(tmp_path: Path) -> None:
    cfg = tmp_path / "topic_emoji_packs.json"
    cfg.write_text(
        json.dumps(
            {
                "pack_short_names": ["boucle_ops_pack"],
                "icons": {
                    "🛠️": {"label": "DevOps", "document_id": "53000111222"},
                },
            },
        ),
        encoding="utf-8",
    )

    assert normalize_emoji_key("🛠️") == "🛠"
    specs = load_topic_emoji_config_specs(cfg)
    assert len(specs) == 1
    assert specs[0].custom_emoji_id == "53000111222"

    reg = TopicEmojiRegistry(config_path=cfg)
    sticker_set = StickerSet(
        name="boucle_ops_pack",
        title="Boucle Ops Pack",
        sticker_type="custom_emoji",
        stickers=[
            Sticker(
                file_id="fid1",
                file_unique_id="fuid1",
                type="custom_emoji",
                width=100,
                height=100,
                is_animated=False,
                is_video=False,
                emoji="🐳",
                custom_emoji_id="53000999888",
            ),
        ],
    )
    mock_bot = MagicMock(spec=Bot)
    mock_bot.get_sticker_set = AsyncMock(return_value=sticker_set)
    loaded = await reg.load_from_bot(mock_bot)
    assert loaded == 2
    assert reg.resolve_icon_id("🛠️") == "53000111222"
    assert reg.resolve_icon_id("🛠") == "53000111222"
    assert reg.resolve_icon_id("🐳") == "53000999888"
    assert reg.resolve_icon_id("999888777") == "999888777"
    assert reg.resolve_icon_id("❓") is None


@pytest.mark.asyncio
async def test_render_topic_passport_html_shows_warm_state_and_controls(tmp_path: Path) -> None:
    sf = await _make_session_factory(tmp_path)
    lex = load_lexicon(_LOCALES_DIR, languages=("ru", "en"), default_language="ru").get("ru").ops
    async with sf() as session:
        await TopicRepository(session).create(
            chat_id=-1001,
            topic_id=42,
            title="Proxmox Audit",
            model="claude-sonnet-4-6",
            cwd_path=str(tmp_path / "topics" / "topic_42"),
            last_user_msg_id=None,
        )
        await session.commit()

    async def _snapshots() -> tuple[AcpWorkerSnapshot, ...]:
        return (
            AcpWorkerSnapshot(
                topic_id=42,
                is_active=True,
                model_slug="claude-sonnet-4-6",
                account_slug="ops@example.com",
                session_id="sess-9999",
            ),
        )

    gate = SudoGate(approver=_AutoAllowApprover(), approval_wait_sec=30)
    gate.set_topic_carte_blanche(topic_id=42, enabled=True)
    text, kb = await render_topic_passport_html(
        chat_id=-1001,
        topic_id=42,
        session_factory=sf,
        sudo_gate=gate,
        lexicon=lex,
        default_model="gemini-2.5-pro",
        services=ControlPanelServices(get_pool_snapshots=_snapshots),
    )

    assert "Proxmox Audit" in text
    assert "🟢 warm" in text
    assert "claude-sonnet-4-6" in text
    flat_cbs = [btn.callback_data for row in kb.inline_keyboard for btn in row]
    assert any(cb and ":models" in cb for cb in flat_cbs)
    assert any(cb and ":accounts" in cb for cb in flat_cbs)
    assert any(cb and ":sessions" in cb for cb in flat_cbs)
    assert any(cb and ":btw" in cb for cb in flat_cbs)
    assert any(cb and ":archive" in cb for cb in flat_cbs)


@pytest.mark.asyncio
async def test_execute_topic_turn_records_topic_session_and_model(tmp_path: Path) -> None:
    sf = await _make_session_factory(tmp_path)
    lex = load_lexicon(_LOCALES_DIR, languages=("ru", "en"), default_language="ru").get("ru").ops
    sent_messages: list[str] = []

    async def _send_html(chat_id: int, thread_id: int, text: str, reply_to: int | None) -> int:
        del chat_id, thread_id, reply_to
        sent_messages.append(text)
        return len(sent_messages)

    async def _edit_html(chat_id: int, msg_id: int, text: str) -> None:
        del chat_id, msg_id
        sent_messages.append(text)

    async def _del_msg(chat_id: int, msg_id: int) -> None:
        del chat_id, msg_id

    runner = _FakeRunner()
    gate = SudoGate(approver=_AutoAllowApprover(), approval_wait_sec=30)
    approver = TelegramSudoApprover(
        owner_chat_id=-1001,
        transport=SudoPromptTransport(
            send_prompt=lambda *_a: _send_html(0, 0, "", None),
            edit_prompt=lambda *_a: _edit_html(0, 0, ""),
        ),
        lexicon=lex,
    )
    runtime = OpsRuntime(
        owner_telegram_id=_OWNER_ID,
        settings=_make_ops_settings(tmp_path, mcp_port=_free_loopback_port()),
        lexicon=lex,
        session_factory=sf,
        coordinator=TopicCoordinator(debounce_sec=0.0),
        agent_runner=runner,
        renderer=TurnRenderer(
            sink=TelegramTurnSink(
                send_html=_send_html,
                edit_html=_edit_html,
                delete_message=_del_msg,
            ),
            redactor=_NoopRedactor(),
        ),
        sudo_gate=gate,
        sudo_approver=approver,
    )

    batch = TopicMessageBatch(
        topic_key=TopicKey(chat_id=-1001, thread_id=77),
        text="Check nginx status",
        attachments=(),
        reply_to_message_id=10,
        epoch=0,
        is_wake_turn=False,
    )
    await execute_topic_turn(runtime, batch)
    assert runner.last_model == "gemini-2.5-pro"

    async with sf() as session:
        topic = await TopicRepository(session).get_by_chat_topic(chat_id=-1001, topic_id=77)
        assert topic is not None
        assert topic.agy_conversation_id == "sess-c8-12345678"
        sess_row = await SessionRepository(session).get_session("sess-c8-12345678")
        assert sess_row is not None
        assert sess_row.turns_count == 1
        assert sess_row.cumulative_tokens == 1200


@pytest.mark.asyncio
async def test_ops_application_wires_all_services_and_only_start_command(tmp_path: Path) -> None:
    sf = await _make_session_factory(tmp_path)
    settings = _make_full_settings(tmp_path, mcp_port=_free_loopback_port())
    lexicon = load_lexicon(_LOCALES_DIR, languages=("ru", "en"), default_language="ru")
    mock_bot = MagicMock(spec=Bot)
    mock_bot.set_my_commands = AsyncMock(return_value=True)
    app = OpsApplication(
        bot=mock_bot,
        settings=settings,
        lexicon=lexicon,
        session_factory=sf,
        vault=None,
        log_dir=tmp_path / "logs",
        ssh_key_path=tmp_path / "id_ed25519",
    )

    assert app.panel_services.profile_manager is app.profile_manager
    assert app.panel_services.cli_inspector is app.cli_inspector
    assert app.panel_services.host_onboarding is app.host_onboarding_ro
    assert app.panel_services.lexicon_registry is lexicon
    assert app.panel_services.get_pool_snapshots is not None
    assert app.runtime.evict_topic_fn is not None

    router = app.build_router()
    assert router.name == "agy_ops_root"

    await app.sync_commands()
    mock_bot.set_my_commands.assert_awaited_once()
    cmds = mock_bot.set_my_commands.call_args.args[0]
    assert len(cmds) == 1
    assert cmds[0].command == "start"
