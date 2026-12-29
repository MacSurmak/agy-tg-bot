"""End-to-end Antigravity Ops v2 runtime bootstrap and lifecycle management.

Responsibility:
    Assembles and manages the full Antigravity Ops subsystem stack on top of
    `tg-bot-template` core infrastructure:
    - `SecretRedactor` pre-seeded with bot/DB/Redis/Fernet secrets.
    - `AsyncSshPool` + `OpsRemoteExecutor` + `SudoGate` + `TelegramSudoApprover`.
    - In-process loopback `StreamableHttpMcpServer` wired with Telegram
      `send_file`, `rename_topic`, and PostgreSQL `manage_automation` callbacks.
    - `AcpClient` spawning `agy acp --process-per-session --agent ops` under
      the configured unprivileged `agent_user` when different from the bot user.
    - `TopicCoordinator` + `TurnRenderer` + `AutomationRunner` + button-only
      `OpsRuntime` router (ONLY `/start` registered in Telegram command menu).

Invariants:
    - ZERO slash commands beyond `/start` (`sync_commands()` registers only `/start`).
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.
    - Deterministic `start()` and `stop()` releasing MCP server and SSH pool cleanly.

Dependencies:
    datetime, getpass, pathlib, typing, aiogram, loguru, sqlalchemy.ext.asyncio,
    bot_core.*.
"""

from __future__ import annotations

import getpass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from aiogram import Bot, Router
from aiogram.types import BotCommand, FSInputFile, InlineKeyboardMarkup
from loguru import logger
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.automation_runner import AutomationRunner, TickSummary
from bot_core.application.remote_ops import OpsRemoteExecutor, build_asyncssh_transport
from bot_core.application.sudo_cache import SudoGate
from bot_core.application.topic_coordinator import TopicCoordinator, TopicMessageBatch
from bot_core.config.ops_settings import OpsSettings
from bot_core.config.settings import Settings
from bot_core.domain.ops_enums import AutomationKind, AutomationStatus
from bot_core.infrastructure.acp.client import AcpClient, AcpClientConfig
from bot_core.infrastructure.crypto.fernet import FernetVault
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)
from bot_core.infrastructure.mcp.http_server import (
    JsonObject,
    JsonValue,
    McpSessionBinding,
    McpToolCallbacks,
    StreamableHttpMcpServer,
)
from bot_core.infrastructure.secrets.redactor import SecretRedactor
from bot_core.infrastructure.ssh.asyncssh_pool import AsyncSshPool
from bot_core.lexicon.loader import LexiconRegistry
from bot_core.presentation.handlers.chat_member import router as chat_member_router
from bot_core.presentation.handlers.errors import router as errors_router
from bot_core.presentation.handlers.ops import (
    OpsRuntime,
    build_ops_router,
    execute_topic_turn,
)
from bot_core.presentation.messaging.turn_renderer import TelegramTurnSink, TurnRenderer
from bot_core.presentation.sudo_approver import SudoPromptTransport, TelegramSudoApprover

__all__: Final[tuple[str, ...]] = (
    "OpsApplication",
    "build_acp_command_prefix",
)

_DEFAULT_AUTOMATION_INTERVAL_SEC: Final[int] = 30
_DEFAULT_LOG_SUBDIR: Final[str] = "ops_logs"


def build_acp_command_prefix(ops: OpsSettings) -> tuple[str, ...]:
    """Returns the subprocess prefix for `agy acp`, dropping to `agent_user` when needed."""
    current_user = getpass.getuser()
    if ops.agent_user and ops.agent_user != current_user:
        return ("sudo", "-n", "-u", ops.agent_user, "--", ops.agy_binary, "acp")
    return (ops.agy_binary, "acp")


def _collect_initial_secrets(settings: Settings) -> tuple[str, ...]:
    """Collects configured runtime secrets so `SecretRedactor` scrubs them from outputs."""
    values: list[str] = [
        settings.secrets.bot_token.get_secret_value(),
        settings.secrets.db_dsn.get_secret_value(),
        settings.secrets.redis_url.get_secret_value(),
    ]
    if settings.secrets.encryption_key is not None:
        values.append(settings.secrets.encryption_key.get_secret_value())
    if settings.secrets.webhook_secret is not None:
        values.append(settings.secrets.webhook_secret.get_secret_value())
    return tuple(v for v in values if v)


def _build_turn_sink(bot: Bot) -> TelegramTurnSink:
    """Creates a `TelegramTurnSink` backed by `aiogram.Bot`."""

    async def _send_html(
        chat_id: int,
        thread_id: int,
        text: str,
        reply_to: int | None,
    ) -> int:
        sent = await bot.send_message(
            chat_id=chat_id,
            text=text,
            message_thread_id=thread_id if thread_id > 0 else None,
            reply_to_message_id=reply_to,
        )
        return sent.message_id

    async def _edit_html(chat_id: int, msg_id: int, text: str) -> None:
        await bot.edit_message_text(chat_id=chat_id, message_id=msg_id, text=text)

    async def _delete_msg(chat_id: int, msg_id: int) -> None:
        await bot.delete_message(chat_id=chat_id, message_id=msg_id)

    return TelegramTurnSink(
        send_html=_send_html,
        edit_html=_edit_html,
        delete_message=_delete_msg,
    )


def _build_sudo_transport(bot: Bot) -> SudoPromptTransport:
    """Creates a `SudoPromptTransport` backed by `aiogram.Bot`."""

    async def _send_prompt(
        chat_id: int,
        topic_id: int,
        text: str,
        kb: InlineKeyboardMarkup,
    ) -> int:
        sent = await bot.send_message(
            chat_id=chat_id,
            text=text,
            message_thread_id=topic_id if topic_id > 0 else None,
            reply_markup=kb,
        )
        return sent.message_id

    async def _edit_prompt(
        chat_id: int,
        msg_id: int,
        text: str,
        kb: InlineKeyboardMarkup | None,
    ) -> None:
        await bot.edit_message_text(
            chat_id=chat_id,
            message_id=msg_id,
            text=text,
            reply_markup=kb,
        )

    return SudoPromptTransport(send_prompt=_send_prompt, edit_prompt=_edit_prompt)


def _opt_str(args: JsonObject, key: str) -> str | None:
    """Extracts an optional string field from a JSON object."""
    val = args.get(key)
    return val if isinstance(val, str) and val.strip() else None


def _opt_int(args: JsonObject, key: str) -> int | None:
    """Extracts an optional integer field (excluding bools) from a JSON object."""
    val = args.get(key)
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return None


async def _handle_manage_automation(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    owner_chat_id: int,
    topic_id: int,
    args: JsonObject,
) -> JsonObject:
    """Dispatches MCP `manage_automation` (`create`, `list`, `pause`, `delete`) against PG."""
    raw_action = _opt_str(args, "action")
    action = raw_action if raw_action is not None else "list"
    async with session_factory() as session:
        auto_repo = AutomationRepository(session)
        topic_repo = TopicRepository(session)
        host_repo = HostRepository(session)

        if action == "list":
            rows = await auto_repo.list_active()
            items: list[JsonValue] = [
                {
                    "id": row.id,
                    "name": row.name,
                    "kind": row.kind,
                    "status": row.status,
                    "cron_expr": row.cron_expr,
                    "interval_sec": row.interval_sec,
                }
                for row in rows
            ]
            return {"automations": items}

        if action in ("pause", "delete"):
            auto_id = _opt_int(args, "automation_id")
            if auto_id is None:
                msg = "Parameter 'automation_id' is required for pause/delete"
                raise ValueError(msg)
            new_status = (
                AutomationStatus.CANCELLED if action == "delete" else AutomationStatus.PAUSED
            )
            await auto_repo.set_status(auto_id, status=new_status)
            await session.commit()
            return {"status": new_status.value, "automation_id": auto_id}

        if action == "create":
            topic = await topic_repo.get_by_chat_topic(chat_id=owner_chat_id, topic_id=topic_id)
            if topic is None:
                msg = f"WorkspaceTopic not found for topic_id={topic_id}"
                raise ValueError(msg)
            raw_name = _opt_str(args, "name")
            name = raw_name if raw_name is not None else f"auto_{topic_id}"
            raw_kind = _opt_str(args, "kind")
            kind = AutomationKind(
                raw_kind if raw_kind is not None else AutomationKind.POLL_COMMAND.value,
            )
            raw_prompt = _opt_str(args, "prompt")
            prompt = raw_prompt if raw_prompt is not None else "Automation triggered."
            host_alias = _opt_str(args, "host")
            host_id: int | None = None
            if host_alias is not None:
                host = await host_repo.get_by_alias(host_alias)
                if host is None:
                    msg = f"Unknown host alias: '{host_alias}'"
                    raise ValueError(msg)
                host_id = host.id
            next_run_raw = _opt_str(args, "trigger_at")
            next_run_at = (
                datetime.fromisoformat(next_run_raw).astimezone(UTC)
                if next_run_raw is not None
                else None
            )
            created = await auto_repo.create(
                topic_db_id=topic.id,
                name=name,
                kind=kind,
                prompt=prompt,
                host_id=host_id,
                command=_opt_str(args, "command"),
                match_pattern=_opt_str(args, "trigger_condition"),
                interval_sec=(
                    raw_interval
                    if (raw_interval := _opt_int(args, "interval_sec")) is not None
                    else _DEFAULT_AUTOMATION_INTERVAL_SEC
                ),
                cron_expr=_opt_str(args, "cron_expr"),
                next_run_at=next_run_at,
            )
            await session.commit()
            return {"status": "created", "automation_id": created.id, "name": created.name}

    msg = f"Unsupported manage_automation action: '{action}'"
    raise ValueError(msg)


class OpsApplication:
    """Cohesive lifecycle owner for the Antigravity Ops v2 runtime inside `main.py`."""

    def __init__(
        self,
        *,
        bot: Bot,
        settings: Settings,
        lexicon: LexiconRegistry,
        session_factory: async_sessionmaker[AsyncSession],
        vault: FernetVault | None,
        log_dir: Path | None = None,
    ) -> None:
        """Wires all ops components with strict typing and single-owner boundaries."""
        self._bot = bot
        self._settings = settings
        self._lexicon = lexicon
        self._owner_id = settings.telegram.admin_ids[0]
        self._ops_lex = lexicon.get(settings.telegram.default_language).ops

        ops = settings.ops
        self._ops_chat_id = (
            ops.forum_chat_id if ops.forum_chat_id is not None else self._owner_id
        )
        resolved_log_dir = (
            log_dir
            if log_dir is not None
            else Path(ops.topics_root_dir) / _DEFAULT_LOG_SUBDIR
        )

        self.redactor = SecretRedactor(initial_secrets=_collect_initial_secrets(settings))
        self.ssh_pool = AsyncSshPool(
            idle_ttl_sec=float(ops.ssh_idle_ttl_sec),
            connect_timeout_sec=float(ops.ssh_connect_timeout_sec),
        )
        self.sudo_approver = TelegramSudoApprover(
            owner_chat_id=self._ops_chat_id,
            transport=_build_sudo_transport(bot),
            lexicon=self._ops_lex,
        )
        self.sudo_gate = SudoGate(
            approver=self.sudo_approver,
            approval_wait_sec=ops.sudo_approval_wait_sec,
        )
        def _decrypt_str(token: str) -> str:
            if vault is None:
                msg = "FernetVault is not configured"
                raise RuntimeError(msg)
            return vault.decrypt(token.encode("utf-8"))

        decrypt_fn = _decrypt_str if vault is not None else None
        self.executor = OpsRemoteExecutor(
            session_factory=session_factory,
            transport=build_asyncssh_transport(self.ssh_pool),
            sudo_gate=self.sudo_gate,
            redactor=self.redactor,
            settings=ops,
            log_dir=resolved_log_dir,
            decrypt_fn=decrypt_fn,
        )
        self.mcp_server = StreamableHttpMcpServer(
            executor=self.executor,
            callbacks=self._build_mcp_callbacks(session_factory=session_factory),
            host=ops.mcp_bind_host,
            port=ops.mcp_bind_port,
        )
        def _bind_mcp(topic_id: int) -> McpSessionBinding:
            return self.mcp_server.register_session(topic_id=topic_id)

        self.acp_client = AcpClient(
            config=AcpClientConfig(
                agent_name=ops.agent_name,
                infra_ssot_dir=ops.infra_ssot_dir,
                command_prefix=build_acp_command_prefix(ops),
            ),
            bind_mcp=_bind_mcp,
            unbind_mcp=self.mcp_server.unregister_session,
        )
        self.coordinator = TopicCoordinator(debounce_sec=ops.burst_debounce_sec)
        self.renderer = TurnRenderer(
            sink=_build_turn_sink(bot),
            redactor=self.redactor,
        )
        self.runtime = OpsRuntime(
            owner_telegram_id=self._owner_id,
            settings=ops,
            lexicon=self._ops_lex,
            session_factory=session_factory,
            coordinator=self.coordinator,
            agent_runner=self.acp_client,
            renderer=self.renderer,
            sudo_gate=self.sudo_gate,
            sudo_approver=self.sudo_approver,
        )
        self.automation_runner = AutomationRunner(
            session_factory=session_factory,
            executor=self.executor,
            coordinator=self.coordinator,
            on_wake_turn=self._run_wake_turn,
            settings=ops,
        )

    def _build_mcp_callbacks(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
    ) -> McpToolCallbacks:
        """Builds Telegram and DB callbacks exposed via Streamable HTTP MCP."""

        async def _send_file(topic_id: int, file_path: str, caption: str | None) -> str:
            await self._bot.send_document(
                chat_id=self._ops_chat_id,
                document=FSInputFile(file_path),
                message_thread_id=topic_id if topic_id > 0 else None,
                caption=caption,
            )
            return f"Sent file '{Path(file_path).name}'"

        async def _rename_topic(
            topic_id: int,
            title: str,
            icon_emoji: str | None,
        ) -> str:
            await self._bot.edit_forum_topic(
                chat_id=self._ops_chat_id,
                message_thread_id=topic_id,
                name=title,
                icon_custom_emoji_id=icon_emoji,
            )
            return f"Renamed topic #{topic_id} to '{title}'"

        async def _manage_automation(topic_id: int, args: JsonObject) -> JsonObject:
            return await _handle_manage_automation(
                session_factory=session_factory,
                owner_chat_id=self._ops_chat_id,
                topic_id=topic_id,
                args=args,
            )

        return McpToolCallbacks(
            send_file=_send_file,
            rename_topic=_rename_topic,
            manage_automation=_manage_automation,
        )

    async def _run_wake_turn(self, batch: TopicMessageBatch) -> None:
        """Dispatches a sensor/timer wake turn through the canonical turn executor."""
        await execute_topic_turn(self.runtime, batch)

    def build_router(self) -> Router:
        """Builds the button-only ops root router (errors + chat_member + ops)."""
        root = Router(name="agy_ops_root")
        root.include_router(errors_router)
        root.include_router(chat_member_router)
        root.include_router(build_ops_router(self.runtime))
        return root

    async def sync_commands(self) -> None:
        """Registers ONLY `/start` in Telegram's command menu (zero extra slash commands)."""
        desc = self._lexicon.get(self._settings.telegram.default_language).common.cmd_start_desc
        await self._bot.set_my_commands([BotCommand(command="start", description=desc)])

    async def start(self) -> None:
        """Starts the loopback Streamable HTTP MCP server."""
        await self.mcp_server.start()
        logger.info("Antigravity Ops MCP server listening at {}", self.mcp_server.url)

    async def tick_automations(self) -> TickSummary:
        """Runs one zero-token sensor/timer evaluation tick."""
        return await self.automation_runner.tick()

    async def stop(self) -> None:
        """Deterministically stops the MCP server and closes all pooled SSH connections."""
        await self.mcp_server.stop()
        await self.ssh_pool.close_all()
        logger.info("Antigravity Ops subsystem stopped cleanly")
