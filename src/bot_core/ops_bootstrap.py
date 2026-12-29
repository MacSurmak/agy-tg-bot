"""End-to-end Antigravity Ops v2 runtime bootstrap and lifecycle management.

Responsibility:
    Assembles and manages the full Antigravity Ops subsystem stack on top of
    `tg-bot-template` core infrastructure:
    - `SecretRedactor` pre-seeded with bot/DB/Redis/Fernet secrets.
    - `AsyncSshPool` + `OpsRemoteExecutor` + `SudoGate` + `TelegramSudoApprover`.
    - `AgyProfileManager` + `AgyCliInspector` (isolated OAuth homes, Fernet token
      backup, 3600s model cache, `/usage` quota probing).
    - `HostOnboardingService` (`infra-<alias>.md`, `_index.md`, SSH public key).
    - `TopicEmojiRegistry` (custom Telegram forum topic emoji packs).
    - In-process loopback `StreamableHttpMcpServer` wired with all 9 callbacks
      backing all 13 MCP ops tools.
    - `AcpClient` spawning `agy acp --process-per-session --agent ops` under
      the configured unprivileged `agent_user` when different from the bot user.
    - `TopicCoordinator` + `TurnRenderer` + `AutomationRunner` (3-stage 0-token
      reflex + continuous stream watchers) + full button-first `OpsRuntime` router
      (ONLY `/start` registered in Telegram command menu).

Invariants:
    - ZERO slash commands beyond `/start` (`sync_commands()` registers only `/start`).
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.
    - Deterministic `start()` and `stop()` releasing stream watchers, ACP workers,
      MCP server, and SSH pool cleanly.

Dependencies:
    asyncio, contextlib, getpass, os, pathlib, typing, aiogram, loguru,
    sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import os
from pathlib import Path
from typing import Final

from aiogram import Bot, Router
from aiogram.exceptions import TelegramAPIError
from aiogram.types import BotCommand, BufferedInputFile, FSInputFile, InlineKeyboardMarkup
from loguru import logger
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.automation_runner import (
    AutomationRunner,
    TickSummary,
    parse_relative_or_iso_utc,
)
from bot_core.application.host_onboarding import HostOnboardingService
from bot_core.application.remote_ops import OpsRemoteExecutor, build_asyncssh_transport
from bot_core.application.sudo_cache import SudoGate
from bot_core.application.topic_coordinator import TopicCoordinator, TopicMessageBatch
from bot_core.config.ops_settings import OpsSettings
from bot_core.config.settings import Settings
from bot_core.domain.ops_enums import (
    AutomationKind,
    AutomationStatus,
    NotifyPolicy,
    SensorWakeMode,
    SudoPolicy,
)
from bot_core.domain.ops_ports import AcpWorkerSnapshot
from bot_core.infrastructure.acp.client import AcpClient, AcpClientConfig
from bot_core.infrastructure.agy_runtime.cli_inspector import AgyCliInspector
from bot_core.infrastructure.agy_runtime.history_reader import AgyHistoryReader
from bot_core.infrastructure.agy_runtime.profile_manager import AgyProfileManager
from bot_core.infrastructure.crypto.fernet import FernetVault
from bot_core.infrastructure.db.repos.ops_extended_repos import AccountRepository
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
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.handlers.chat_member import router as chat_member_router
from bot_core.presentation.handlers.errors import router as errors_router
from bot_core.presentation.handlers.ops import (
    OpsRuntime,
    build_ops_router,
    execute_topic_turn,
)
from bot_core.presentation.handlers.ops_panel import ControlPanelServices
from bot_core.presentation.handlers.ops_topic import render_topic_passport_html
from bot_core.presentation.keyboards.ops_kb import live_progress_kb
from bot_core.presentation.messaging.turn_renderer import TelegramTurnSink, TurnRenderer
from bot_core.presentation.sudo_approver import SudoPromptTransport, TelegramSudoApprover
from bot_core.presentation.topic_emoji_registry import TopicEmojiRegistry

__all__: Final[tuple[str, ...]] = (
    "OpsApplication",
    "build_acp_command_prefix",
)

_DEFAULT_AUTOMATION_INTERVAL_SEC: Final[int] = 30
_DEFAULT_LOG_SUBDIR: Final[str] = "ops_logs"
_DEFAULT_PROFILES_SUBDIR: Final[str] = "profiles"
_DEFAULT_SSH_KEY_PATH: Final[Path] = Path("/etc/agy-bot/ssh/id_ed25519")
_DEFAULT_SSH_PORT: Final[int] = 22
_DEFAULT_COOLDOWN_SEC: Final[int] = 60
_AUTOMATION_TICK_LOOP_SEC: Final[float] = 15.0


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


def _build_turn_sink(bot: Bot, *, lexicon: OpsLexicon) -> TelegramTurnSink:
    """Creates a `TelegramTurnSink` backed by `aiogram.Bot` with live Stop button."""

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

    async def _send_progress_html(
        chat_id: int,
        thread_id: int,
        text: str,
        reply_to: int | None,
    ) -> int:
        kb = live_progress_kb(topic_id=thread_id, lexicon=lexicon) if thread_id > 0 else None
        sent = await bot.send_message(
            chat_id=chat_id,
            text=text,
            message_thread_id=thread_id if thread_id > 0 else None,
            reply_to_message_id=reply_to,
            reply_markup=kb,
        )
        return sent.message_id

    async def _edit_html(chat_id: int, msg_id: int, text: str) -> None:
        await bot.edit_message_text(
            chat_id=chat_id,
            message_id=msg_id,
            text=text,
            reply_markup=None,
        )

    async def _edit_progress_html(
        chat_id: int,
        thread_id: int,
        msg_id: int,
        text: str,
    ) -> None:
        kb = live_progress_kb(topic_id=thread_id, lexicon=lexicon) if thread_id > 0 else None
        await bot.edit_message_text(
            chat_id=chat_id,
            message_id=msg_id,
            text=text,
            reply_markup=kb,
        )

    async def _delete_msg(chat_id: int, msg_id: int) -> None:
        await bot.delete_message(chat_id=chat_id, message_id=msg_id)

    return TelegramTurnSink(
        send_html=_send_html,
        edit_html=_edit_html,
        delete_message=_delete_msg,
        send_progress_html=_send_progress_html,
        edit_progress_html=_edit_progress_html,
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


async def _create_automation_from_args(
    *,
    session: AsyncSession,
    owner_chat_id: int,
    topic_id: int,
    args: JsonObject,
) -> JsonObject:
    auto_repo = AutomationRepository(session)
    topic_repo = TopicRepository(session)
    host_repo = HostRepository(session)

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
    next_run_at = parse_relative_or_iso_utc(next_run_raw) if next_run_raw is not None else None
    raw_wake = _opt_str(args, "wake_mode")
    wake_mode = SensorWakeMode(raw_wake) if raw_wake is not None else SensorWakeMode.ALWAYS
    raw_notify = _opt_str(args, "notify_policy")
    notify_policy = (
        NotifyPolicy(raw_notify) if raw_notify is not None else NotifyPolicy.ALERT_ONLY
    )
    raw_interval = _opt_int(args, "interval_sec")
    raw_cooldown = _opt_int(args, "cooldown_sec")

    created = await auto_repo.create(
        topic_db_id=topic.id,
        name=name,
        kind=kind,
        prompt=prompt,
        host_id=host_id,
        command=_opt_str(args, "command"),
        match_pattern=_opt_str(args, "trigger_condition"),
        interval_sec=(
            raw_interval if raw_interval is not None else _DEFAULT_AUTOMATION_INTERVAL_SEC
        ),
        cron_expr=_opt_str(args, "cron_expr"),
        next_run_at=next_run_at,
        action_command=_opt_str(args, "action_command"),
        wake_mode=wake_mode,
        notify_policy=notify_policy,
        cooldown_sec=raw_cooldown if raw_cooldown is not None else _DEFAULT_COOLDOWN_SEC,
    )
    await session.commit()
    return {"status": "created", "automation_id": created.id, "name": created.name}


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
                    "wake_mode": row.wake_mode,
                    "notify_policy": row.notify_policy,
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
            return await _create_automation_from_args(
                session=session,
                owner_chat_id=owner_chat_id,
                topic_id=topic_id,
                args=args,
            )

    msg = f"Unsupported manage_automation action: '{action}'"
    raise ValueError(msg)


async def _handle_register_host(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    infra_ssot_dir: Path,
    ssh_pub_key_path: Path,
    args: JsonObject,
) -> JsonObject:
    """Executes MCP `register_remote_host` via `HostOnboardingService`."""
    alias = _opt_str(args, "alias")
    hostname = _opt_str(args, "hostname")
    identity_name = _opt_str(args, "identity_name")
    if alias is None or hostname is None or identity_name is None:
        msg = "Parameters 'alias', 'hostname', and 'identity_name' are required"
        raise ValueError(msg)
    raw_port = _opt_int(args, "port")
    port = raw_port if raw_port is not None else _DEFAULT_SSH_PORT
    raw_group = _opt_str(args, "group_tag")
    group_tag = raw_group if raw_group is not None else "default"
    raw_policy = _opt_str(args, "sudo_policy")
    sudo_policy = SudoPolicy(raw_policy) if raw_policy is not None else SudoPolicy.ASK_WITH_TTL
    probe_flag = args.get("run_probe", True)
    probe_env = dict(os.environ) if probe_flag is not False else None

    async with session_factory() as session:
        onboarding = HostOnboardingService(
            host_repo=HostRepository(session),
            infra_ssot_dir=infra_ssot_dir,
            ssh_public_key_path=ssh_pub_key_path,
        )
        res = await onboarding.register_host(
            alias=alias,
            hostname=hostname,
            port=port,
            identity_name=identity_name,
            jump_host_alias=_opt_str(args, "jump_host_alias"),
            group_tag=group_tag,
            sudo_policy=sudo_policy,
            probe_env=probe_env,
        )
        await session.commit()
    return {
        "status": "registered",
        "alias": res.host.alias,
        "hostname": res.host.hostname,
        "port": res.host.port,
        "privilege_mode": res.host.privilege_mode,
        "arch": res.host.arch,
        "passport_path": str(res.passport_path),
        "probe_ok": res.probe.auth_ok if res.probe is not None else None,
    }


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
        ssh_key_path: Path = _DEFAULT_SSH_KEY_PATH,
    ) -> None:
        """Wires all ops components with strict typing and single-owner boundaries."""
        self._bot = bot
        self._settings = settings
        self._lexicon = lexicon
        self._session_factory = session_factory
        self._owner_id = settings.telegram.admin_ids[0]
        self._ops_lex = lexicon.get(settings.telegram.default_language).ops
        self._ssh_key_path = ssh_key_path
        self._ssh_pub_key_path = Path(f"{ssh_key_path}.pub")

        ops = settings.ops
        self._ops_chat_id = (
            ops.forum_chat_id if ops.forum_chat_id is not None else self._owner_id
        )
        resolved_log_dir = (
            log_dir
            if log_dir is not None
            else Path(ops.topics_root_dir) / _DEFAULT_LOG_SUBDIR
        )

        def _encrypt_str(plain: str) -> str:
            if vault is None:
                msg = "FernetVault is not configured"
                raise RuntimeError(msg)
            return vault.encrypt(plain).decode("utf-8")

        def _decrypt_str(token: str) -> str:
            if vault is None:
                msg = "FernetVault is not configured"
                raise RuntimeError(msg)
            return vault.decrypt(token.encode("utf-8"))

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
        agy_home_dir = Path(ops.infra_ssot_dir).parent
        agent_user = ops.agent_user if ops.agent_user != getpass.getuser() else None
        self.profile_manager = AgyProfileManager(
            agy_binary=ops.agy_binary,
            agent_user=agent_user,
            agy_home_dir=agy_home_dir,
            workspaces_root_dir=Path(ops.topics_root_dir),
            encrypt_fn=_encrypt_str,
            decrypt_fn=_decrypt_str,
            on_email_detected=self._on_account_email_detected,
            on_token_backup=self._on_account_token_backup,
        )
        self.cli_inspector = AgyCliInspector(
            profile_manager=self.profile_manager,
            workspaces_root_dir=Path(ops.topics_root_dir),
        )
        self.history_reader = AgyHistoryReader(agy_home_dir=agy_home_dir)
        self.emoji_registry = TopicEmojiRegistry(
            config_path=agy_home_dir / ".gemini" / "topic_emoji_packs.json",
        )
        self.host_onboarding_ro = HostOnboardingService(
            host_repo=HostRepository(session_factory()),
            infra_ssot_dir=Path(ops.infra_ssot_dir),
            ssh_public_key_path=self._ssh_pub_key_path,
        )
        self.mcp_server = StreamableHttpMcpServer(
            executor=self.executor,
            callbacks=self._build_mcp_callbacks(session_factory=session_factory),
            host=ops.mcp_bind_host,
            port=ops.mcp_bind_port,
        )
        self.acp_client = AcpClient(
            config=AcpClientConfig(
                agent_name=ops.agent_name,
                infra_ssot_dir=ops.infra_ssot_dir,
                command_prefix=build_acp_command_prefix(ops),
            ),
            bind_mcp=self._bind_mcp_session,
            unbind_mcp=self.mcp_server.unregister_session,
        )
        self.coordinator = TopicCoordinator(debounce_sec=ops.burst_debounce_sec)
        self.renderer = TurnRenderer(
            sink=_build_turn_sink(bot, lexicon=self._ops_lex),
            redactor=self.redactor,
        )
        self.panel_services = ControlPanelServices(
            profile_manager=self.profile_manager,
            cli_inspector=self.cli_inspector,
            host_onboarding=self.host_onboarding_ro,
            lexicon_registry=lexicon,
            encrypt_fn=_encrypt_str if vault is not None else None,
            profiles_data_dir=Path(ops.topics_root_dir) / _DEFAULT_PROFILES_SUBDIR,
            default_ssh_key_path=self._ssh_key_path,
            get_pool_snapshots=self._get_pool_snapshots,
            history_reader=self.history_reader,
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
            panel_services=self.panel_services,
            evict_topic_fn=self._evict_topic,
            refresh_pinned_card_fn=self._refresh_pinned_card,
        )
        self.automation_runner = AutomationRunner(
            session_factory=session_factory,
            executor=self.executor,
            coordinator=self.coordinator,
            on_wake_turn=self._run_wake_turn,
            on_reflex_report=self._send_reflex_report,
            stream_starter=self.executor.stream_command,
            settings=ops,
        )
        self._automation_tick_task: asyncio.Task[None] | None = None

    def _bind_mcp_session(self, topic_id: int) -> McpSessionBinding:
        return self.mcp_server.register_session(topic_id=topic_id)

    async def _get_pool_snapshots(self) -> tuple[AcpWorkerSnapshot, ...]:
        return self.acp_client.get_pool_snapshots()

    async def _evict_topic(self, topic_id: int) -> None:
        await self.acp_client.evict_topic(topic_id=topic_id)

    async def _refresh_pinned_card(self, chat_id: int, topic_id: int) -> None:
        async with self._session_factory() as session:
            topic = await TopicRepository(session).get_by_chat_topic(
                chat_id=chat_id,
                topic_id=topic_id,
            )
        if topic is None or topic.pinned_card_msg_id is None:
            return
        text, kb = await render_topic_passport_html(
            chat_id=chat_id,
            topic_id=topic_id,
            session_factory=self._session_factory,
            sudo_gate=self.sudo_gate,
            lexicon=self._ops_lex,
            default_model=self._settings.ops.default_model,
            services=self.panel_services,
        )
        with contextlib.suppress(TelegramAPIError):
            await self._bot.edit_message_text(
                chat_id=chat_id,
                message_id=topic.pinned_card_msg_id,
                text=text,
                reply_markup=kb,
            )

    async def _on_account_email_detected(self, account_id: int, email: str) -> None:
        async with self._session_factory() as session:
            await AccountRepository(session).update_email_label(account_id, email_label=email)
            await session.commit()

    async def _on_account_token_backup(self, account_id: int, encrypted_bundle: str) -> None:
        async with self._session_factory() as session:
            await AccountRepository(session).update_token_backup(
                account_id,
                encrypted_token=encrypted_bundle,
            )
            await session.commit()

    async def _send_reflex_report(
        self,
        chat_id: int,
        topic_id: int,
        text: str,
        auto_name: str,
        reply_to: int | None,
    ) -> None:
        del auto_name
        await self._bot.send_message(
            chat_id=chat_id,
            message_thread_id=topic_id if topic_id > 0 else None,
            text=text,
            reply_to_message_id=reply_to,
        )

    def _build_mcp_callbacks(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
    ) -> McpToolCallbacks:
        """Builds all 9 Telegram, host-onboarding, and automation callbacks for MCP."""
        infra_dir = Path(self._settings.ops.infra_ssot_dir)
        pub_key_path = self._ssh_pub_key_path

        async def _send_file(topic_id: int, file_path: str, caption: str | None) -> str:
            await self._bot.send_document(
                chat_id=self._ops_chat_id,
                document=FSInputFile(file_path),
                message_thread_id=topic_id if topic_id > 0 else None,
                caption=caption,
            )
            return f"Sent file '{Path(file_path).name}'"

        async def _send_remote_file(
            topic_id: int,
            host_alias: str,
            remote_path: str,
            caption: str | None,
        ) -> str:
            read_res = await self.executor.read_file(host_alias=host_alias, path=remote_path)
            filename = Path(remote_path).name or "remote_file.txt"
            doc = BufferedInputFile(read_res.content.encode("utf-8"), filename=filename)
            await self._bot.send_document(
                chat_id=self._ops_chat_id,
                document=doc,
                message_thread_id=topic_id if topic_id > 0 else None,
                caption=caption,
            )
            return f"Sent remote file '{host_alias}:{remote_path}'"

        async def _rename_topic(
            topic_id: int,
            title: str,
            icon_emoji: str | None,
        ) -> str:
            resolved_icon = (
                self.emoji_registry.resolve_icon_id(icon_emoji)
                if icon_emoji is not None
                else None
            )
            await self._bot.edit_forum_topic(
                chat_id=self._ops_chat_id,
                message_thread_id=topic_id,
                name=title[:128],
                icon_custom_emoji_id=resolved_icon,
            )
            async with session_factory() as session:
                repo = TopicRepository(session)
                topic = await repo.get_by_chat_topic(
                    chat_id=self._ops_chat_id,
                    topic_id=topic_id,
                )
                if topic is not None:
                    await repo.update_title(topic.id, title=title[:128])
                    await session.commit()
            return f"Renamed topic #{topic_id} to '{title}'"

        async def _manage_automation(topic_id: int, args: JsonObject) -> JsonObject:
            return await _handle_manage_automation(
                session_factory=session_factory,
                owner_chat_id=self._ops_chat_id,
                topic_id=topic_id,
                args=args,
            )

        async def _register_remote_host(topic_id: int, args: JsonObject) -> JsonObject:
            del topic_id
            return await _handle_register_host(
                session_factory=session_factory,
                infra_ssot_dir=infra_dir,
                ssh_pub_key_path=pub_key_path,
                args=args,
            )

        async def _delete_remote_host(topic_id: int, alias: str) -> JsonObject:
            del topic_id
            async with session_factory() as session:
                onboarding = HostOnboardingService(
                    host_repo=HostRepository(session),
                    infra_ssot_dir=infra_dir,
                    ssh_public_key_path=pub_key_path,
                )
                deleted = await onboarding.delete_host(alias)
                await session.commit()
            return {"status": "deleted" if deleted else "not_found", "alias": alias}

        async def _get_ssh_pub_key() -> str:
            return await self.host_onboarding_ro.get_bot_ssh_public_key()

        async def _update_host_knowledge(
            alias: str,
            section_markdown: str,
            mode: str,
        ) -> JsonObject:
            async with session_factory() as session:
                onboarding = HostOnboardingService(
                    host_repo=HostRepository(session),
                    infra_ssot_dir=infra_dir,
                    ssh_public_key_path=pub_key_path,
                )
                path = await onboarding.update_host_knowledge(
                    alias=alias,
                    section_markdown=section_markdown,
                    mode=mode,
                )
            return {"status": "updated", "alias": alias, "passport_path": str(path)}

        async def _create_workspace_topic(topic_id: int, args: JsonObject) -> JsonObject:
            del topic_id
            raw_title = _opt_str(args, "title")
            title = raw_title if raw_title is not None else self._ops_lex.new_topic_default_title
            raw_icon = _opt_str(args, "icon_emoji")
            resolved_icon = (
                self.emoji_registry.resolve_icon_id(raw_icon) if raw_icon is not None else None
            )
            created = await self._bot.create_forum_topic(
                chat_id=self._ops_chat_id,
                name=title[:128],
                icon_custom_emoji_id=resolved_icon,
            )
            new_tid = created.message_thread_id
            cwd_path = Path(self._settings.ops.topics_root_dir) / f"topic_{new_tid}"
            await asyncio.to_thread(cwd_path.mkdir, parents=True, exist_ok=True)
            async with session_factory() as session:
                created_topic = await TopicRepository(session).create(
                    chat_id=self._ops_chat_id,
                    topic_id=new_tid,
                    title=title[:128],
                    model=self._settings.ops.default_model,
                    cwd_path=str(cwd_path),
                    last_user_msg_id=None,
                )
                await session.commit()
            text, kb = await render_topic_passport_html(
                chat_id=self._ops_chat_id,
                topic_id=new_tid,
                session_factory=session_factory,
                sudo_gate=self.sudo_gate,
                lexicon=self._ops_lex,
                default_model=self._settings.ops.default_model,
                services=self.panel_services,
            )
            card_msg = await self._bot.send_message(
                chat_id=self._ops_chat_id,
                message_thread_id=new_tid,
                text=text,
                reply_markup=kb,
            )
            with contextlib.suppress(TelegramAPIError):
                await self._bot.pin_chat_message(
                    chat_id=self._ops_chat_id,
                    message_id=card_msg.message_id,
                    disable_notification=True,
                )
            async with session_factory() as session:
                await TopicRepository(session).set_pinned_card_msg_id(
                    created_topic.id,
                    msg_id=card_msg.message_id,
                )
                await session.commit()
            return {
                "status": "created",
                "topic_id": new_tid,
                "title": title[:128],
                "cwd_path": str(cwd_path),
            }

        return McpToolCallbacks(
            send_file=_send_file,
            send_remote_file=_send_remote_file,
            rename_topic=_rename_topic,
            manage_automation=_manage_automation,
            register_remote_host=_register_remote_host,
            delete_remote_host=_delete_remote_host,
            get_bot_ssh_public_key=_get_ssh_pub_key,
            update_host_knowledge=_update_host_knowledge,
            create_workspace_topic=_create_workspace_topic,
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

    async def _automation_tick_loop(self) -> None:
        while True:
            await asyncio.sleep(_AUTOMATION_TICK_LOOP_SEC)
            try:
                await self.tick_automations()
            except asyncio.CancelledError:
                raise
            except (OSError, RuntimeError, ValueError) as exc:
                logger.opt(exception=exc).warning("Periodic automation tick failed")

    async def start(self) -> None:
        """Starts MCP server, loads emoji registry, prewarms models, watchers, and tick loop."""
        await self.mcp_server.start()
        with contextlib.suppress(TelegramAPIError):
            await self.emoji_registry.load_from_bot(self._bot)
        async with self._session_factory() as session:
            accounts = await AccountRepository(session).list_enabled_accounts()
        if accounts:
            self.cli_inspector.start_background_prewarm(accounts)
        await self.automation_runner.start_stream_watchers()
        if self._automation_tick_task is None or self._automation_tick_task.done():
            self._automation_tick_task = asyncio.create_task(self._automation_tick_loop())
        logger.info("Antigravity Ops MCP server listening at {}", self.mcp_server.url)

    @property
    def is_tick_loop_running(self) -> bool:
        """Returns True while the periodic automation tick loop task is active."""
        return self._automation_tick_task is not None and not self._automation_tick_task.done()

    async def tick_automations(self) -> TickSummary:
        """Runs one zero-token sensor/timer evaluation tick."""
        return await self.automation_runner.tick()

    async def stop(self) -> None:
        """Deterministically stops tick loop, watchers, ACP workers, MCP server, and SSH pool."""
        if self._automation_tick_task is not None and not self._automation_tick_task.done():
            self._automation_tick_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._automation_tick_task
        self._automation_tick_task = None
        await self.automation_runner.stop_stream_watchers()
        await self.acp_client.close()
        await self.mcp_server.stop()
        await self.ssh_pool.close_all()
        logger.info("Antigravity Ops subsystem stopped cleanly")
