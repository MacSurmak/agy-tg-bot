"""Commit C9 tests: quota failover, SSH stream_command, live Stop button, pinned refresh, tick loop."""

from __future__ import annotations

import json
import socket
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiogram import Bot
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.application.remote_ops import (
    OpsRemoteExecutor,
    RemoteProcessHandle,
    RemoteTransport,
)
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
from bot_core.domain.ops_enums import SudoApprovalDecision, SudoPolicy, TurnStatus
from bot_core.domain.ops_ports import AcpTurnEvent, SudoApprovalRequest
from bot_core.infrastructure.acp.client import AcpError
from bot_core.infrastructure.agy_runtime.profile_manager import AgyProfileManager
from bot_core.infrastructure.db.repos.ops_extended_repos import AccountRepository
from bot_core.infrastructure.db.repos.ops_repos import HostRepository, TopicRepository
from bot_core.infrastructure.ssh.asyncssh_pool import SshEndpoint
from bot_core.lexicon.loader import load_lexicon
from bot_core.ops_bootstrap import OpsApplication
from bot_core.presentation.handlers.ops import OpsRuntime, execute_topic_turn
from bot_core.presentation.handlers.ops_panel import ControlPanelServices
from bot_core.presentation.messaging.turn_renderer import TelegramTurnSink, TurnRenderer
from bot_core.presentation.sudo_approver import SudoPromptTransport, TelegramSudoApprover

_LOCALES_DIR = Path(__file__).resolve().parent.parent / "locales"
_OWNER_ID = 391102946


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _AutoAllowApprover:
    async def request_approval(self, request: SudoApprovalRequest) -> SudoApprovalDecision:
        del request
        return SudoApprovalDecision.ALLOW_ONCE


@dataclass(frozen=True, slots=True)
class _MaskSecretRedactor:
    secret: str = "TOPSECRET"

    def redact(self, text: str) -> str:
        return text.replace(self.secret, "[REDACTED]")


async def _make_session_factory(tmp_path: Path) -> async_sessionmaker[AsyncSession]:
    db_file = tmp_path / "c9_test.db"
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
            name="agy-bot-v2-c9-test",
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
async def test_remote_executor_stream_command_redacts_and_terminates(tmp_path: Path) -> None:
    sf = await _make_session_factory(tmp_path)
    async with sf() as session:
        repo = HostRepository(session)
        ident = await repo.create_identity(
            name="ops",
            private_key_path="/etc/agy-bot/ssh/id_ed25519",
            public_key="ssh-ed25519 AAAA_test",
            username="root",
        )
        await repo.create_host(
            alias="node1",
            hostname="192.168.10.50",
            port=22,
            username="root",
            identity_id=ident.id,
            sudo_policy=SudoPolicy.ASK_WITH_TTL,
            passport_path=str(tmp_path / "infra-node1.md"),
        )
        await session.commit()

    chunks = [b"line1 TOPSECRET\nline2 ", b"cont\n", b""]
    terminated = False

    async def _read_stdout(_n: int) -> bytes:
        return chunks.pop(0) if chunks else b""

    async def _read_stderr(_n: int) -> bytes:
        return b""

    async def _wait_exit() -> int:
        return 0

    async def _terminate() -> None:
        nonlocal terminated
        terminated = True

    async def _start_proc(
        _endpoints: tuple[SshEndpoint, ...],
        _cmd: str,
        _stdin: bytes | None,
    ) -> RemoteProcessHandle:
        return RemoteProcessHandle(
            read_stdout=_read_stdout,
            read_stderr=_read_stderr,
            wait_exit=_wait_exit,
            terminate=_terminate,
        )

    async def _sftp_read(_e: tuple[SshEndpoint, ...], _p: str) -> bytes:
        return b""

    async def _sftp_write(_e: tuple[SshEndpoint, ...], _p: str, _b: bytes, _m: int | None) -> None:
        return None

    executor = OpsRemoteExecutor(
        session_factory=sf,
        transport=RemoteTransport(
            start_process=_start_proc,
            sftp_read_bytes=_sftp_read,
            sftp_write_bytes=_sftp_write,
        ),
        sudo_gate=SudoGate(approver=_AutoAllowApprover(), approval_wait_sec=30),
        redactor=_MaskSecretRedactor(),
        settings=_make_ops_settings(tmp_path, mcp_port=_free_loopback_port()),
        log_dir=tmp_path / "logs",
    )

    lines: list[str] = []
    async for line in executor.stream_command("node1", "journalctl -f"):
        lines.append(line)

    assert lines == ["line1 [REDACTED]", "line2 cont"]
    assert terminated is True


@pytest.mark.asyncio
async def test_turn_renderer_uses_live_progress_callbacks_and_clears_on_finalize() -> None:
    calls: list[str] = []

    async def _send_html(_c: int, _t: int, _txt: str, _r: int | None) -> int:
        calls.append("send_html")
        return 2

    async def _send_progress(_c: int, _t: int, _txt: str, _r: int | None) -> int:
        calls.append("send_progress")
        return 1

    async def _edit_html(_c: int, _m: int, _txt: str) -> None:
        calls.append("edit_html")

    async def _edit_progress(_c: int, _t: int, _m: int, _txt: str) -> None:
        calls.append("edit_progress")

    async def _delete(_c: int, _m: int) -> None:
        calls.append("delete")

    renderer = TurnRenderer(
        sink=TelegramTurnSink(
            send_html=_send_html,
            edit_html=_edit_html,
            delete_message=_delete,
            send_progress_html=_send_progress,
            edit_progress_html=_edit_progress,
        ),
        redactor=_MaskSecretRedactor(),
        edit_interval_sec=0.0,
    )

    async def _events() -> AsyncIterator[AcpTurnEvent]:
        yield AcpTurnEvent(kind="tool_call", tool_name="exec")
        yield AcpTurnEvent(kind="text", text="Done!")
        yield AcpTurnEvent(kind="done", terminal_status=TurnStatus.COMPLETED)

    await renderer.render_stream(chat_id=-1001, thread_id=5, events=_events())
    assert calls[0] == "send_progress"
    assert "edit_progress" in calls
    assert "edit_html" in calls
    assert calls[-1] == "send_html"


@pytest.mark.asyncio
async def test_execute_topic_turn_auto_failover_and_pinned_refresh(tmp_path: Path) -> None:
    sf = await _make_session_factory(tmp_path)
    lex = load_lexicon(_LOCALES_DIR, languages=("ru", "en"), default_language="ru").get("ru").ops
    async with sf() as session:
        acc_repo = AccountRepository(session)
        a1 = await acc_repo.create_account(
            slug="primary@example.com",
            email_label="primary@example.com",
            xdg_data_dir=str(tmp_path / "p1"),
            dbus_socket_path=str(tmp_path / "p1" / "bus.sock"),
            encrypted_keyring_pass="enc1",
            is_default=True,
        )
        a2 = await acc_repo.create_account(
            slug="backup@example.com",
            email_label="backup@example.com",
            xdg_data_dir=str(tmp_path / "p2"),
            dbus_socket_path=str(tmp_path / "p2" / "bus.sock"),
            encrypted_keyring_pass="enc2",
            is_default=False,
        )
        await acc_repo.update_quota_snapshot(a1.id, quota_json=json.dumps({"min_remaining_pct": 0}))
        await acc_repo.update_quota_snapshot(a2.id, quota_json=json.dumps({"min_remaining_pct": 95}))
        await session.commit()

    attempts: list[str | None] = []
    evicted: list[int] = []
    refreshed: list[tuple[int, int]] = []

    class _FailoverRunner:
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
            del model_slug, account_env, additional_dirs
            attempts.append(account_slug)
            if account_slug == "primary@example.com":
                raise AcpError(code=429, message="Quota exhausted for this account")
            yield AcpTurnEvent(kind="session_started", text="sess-failover-1")
            yield AcpTurnEvent(kind="text", text="Recovered on backup account.")
            yield AcpTurnEvent(kind="done", terminal_status=TurnStatus.COMPLETED)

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
            del topic_id, conversation_id, question
            return ""

    async def _send_html(_c: int, _t: int, _txt: str, _r: int | None) -> int:
        return 1

    async def _edit_html(_c: int, _m: int, _txt: str) -> None:
        return None

    async def _del_msg(_c: int, _m: int) -> None:
        return None

    async def _evict(tid: int) -> None:
        evicted.append(tid)

    async def _refresh(cid: int, tid: int) -> None:
        refreshed.append((cid, tid))

    profile_mgr = AgyProfileManager(
        agy_binary="agy",
        agent_user=None,
        agy_home_dir=tmp_path / "agy_home",
        workspaces_root_dir=tmp_path / "topics",
        encrypt_fn=lambda s: s,
        decrypt_fn=lambda s: s,
    )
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
        agent_runner=_FailoverRunner(),
        renderer=TurnRenderer(
            sink=TelegramTurnSink(
                send_html=_send_html,
                edit_html=_edit_html,
                delete_message=_del_msg,
            ),
            redactor=_MaskSecretRedactor(),
        ),
        sudo_gate=gate,
        sudo_approver=approver,
        panel_services=ControlPanelServices(profile_manager=profile_mgr),
        evict_topic_fn=_evict,
        refresh_pinned_card_fn=_refresh,
    )

    batch = TopicMessageBatch(
        topic_key=TopicKey(chat_id=-1001, thread_id=55),
        text="Check disk usage",
        attachments=(),
        reply_to_message_id=9,
        epoch=0,
        is_wake_turn=False,
    )
    await execute_topic_turn(runtime, batch)

    assert attempts == ["primary@example.com", "backup@example.com"]
    assert evicted == [55]
    assert refreshed == [(-1001, 55)]
    async with sf() as session:
        topic = await TopicRepository(session).get_by_chat_topic(chat_id=-1001, topic_id=55)
        assert topic is not None
        assert topic.account_name == "backup@example.com"


@pytest.mark.asyncio
async def test_ops_application_starts_and_stops_tick_loop_and_history_reader(
    tmp_path: Path,
) -> None:
    sf = await _make_session_factory(tmp_path)
    settings = _make_full_settings(tmp_path, mcp_port=_free_loopback_port())
    lexicon = load_lexicon(_LOCALES_DIR, languages=("ru", "en"), default_language="ru")
    mock_bot = MagicMock(spec=Bot)
    mock_bot.get_sticker_set = AsyncMock(side_effect=RuntimeError("no network"))
    app = OpsApplication(
        bot=mock_bot,
        settings=settings,
        lexicon=lexicon,
        session_factory=sf,
        vault=None,
        log_dir=tmp_path / "logs",
        ssh_key_path=tmp_path / "id_ed25519",
    )

    assert app.panel_services.history_reader is app.history_reader
    assert app.runtime.refresh_pinned_card_fn is not None

    await app.start()
    try:
        assert app.is_tick_loop_running is True
    finally:
        await app.stop()
    assert app.is_tick_loop_running is False
