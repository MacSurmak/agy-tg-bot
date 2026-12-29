"""Button-first Telegram ops router: ONLY `/start` + inline menus + topic turn routing.

Responsibility:
    Plugs cleanly into `tg-bot-template`'s `build_root_router(extra_routers=...)`
    extension point with ZERO slash commands beyond `/start`:
    - `/start` in General / DM (`topic_id in (0, 1)`) opens the full Control Panel
      Dashboard (ACP workers, hosts, automations, accounts/OAuth, settings, SSH key).
    - `/start` in any Workspace Topic (`topic_id > 1`) opens the full Topic Passport
      Card (session ID, warm/cold worker, model, account, sudo, cwd, pickers, `/btw`).
    - Inline callbacks (`SudoDecisionCb`, `OpsTopicCb`, `OpsTopicArgCb`, `OpsPanelCb`,
      `OpsAccountCb`, `OpsHostCb`, `OpsSettingCb`) control sudo approvals, topic
      carte-blanche, model/account/session switching, side questions, archive,
      staged media, Google OAuth accounts, hosts/identities/batch import, settings,
      and automations pause/resume/delete.
    - Free-text and media messages inside topics route into `TopicCoordinator` ->
      `AcpClient` -> `TurnRenderer` while persisting `agy_conversation_id`,
      `TopicSession` telemetry, and `last_user_msg_id`.

Invariants:
    - STRICTLY ZERO slash commands except `/start`.
    - All FSM handlers (`OpsPanelState`, `OpsTopicState`) register BEFORE generic
      `F.text` topic routing.
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.
    - All user-facing strings come strictly from `OpsLexicon` (`locales/{lang}/ops.yaml`).

Dependencies:
    asyncio, contextlib, dataclasses, html, pathlib, time, collections.abc, typing,
    aiogram, sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, InlineKeyboardMarkup, Message
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.sudo_cache import SudoGate, SudoGrantSnapshot
from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    TopicMessageBatch,
    save_long_prompt_to_file,
)
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.ops_enums import AutomationStatus, SudoPolicy
from bot_core.domain.ops_ports import AgentRunnerPort
from bot_core.infrastructure.acp.client import AcpError
from bot_core.infrastructure.agy_runtime.quota_parser import select_failover_account
from bot_core.infrastructure.db.repos.ops_extended_repos import (
    AccountRepository,
    SessionRepository,
)
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.handlers.ops_panel import (
    ControlPanelServices,
    register_control_panel_handlers,
    render_automations_screen,
    render_control_panel_dashboard,
    render_host_card_full,
    render_hosts_page,
)
from bot_core.presentation.handlers.ops_topic import (
    register_workspace_topic_handlers,
    render_topic_passport_html,
)
from bot_core.presentation.keyboards.ops_kb import staged_media_kb
from bot_core.presentation.messaging.turn_renderer import TurnRenderer, TurnRenderResult
from bot_core.presentation.ops_callbacks import (
    OpsPanelCb,
    SudoDecisionCb,
)
from bot_core.presentation.sudo_approver import TelegramSudoApprover

__all__: Final[tuple[str, ...]] = (
    "OpsRuntime",
    "build_ops_router",
    "cycle_sudo_policy",
    "execute_topic_turn",
    "extract_media_descriptor",
    "format_topic_card",
)

_CONTROL_PANEL_THREADS: Final[frozenset[int]] = frozenset({0, 1})
_QUOTA_EXHAUSTION_MARKERS: Final[tuple[str, ...]] = (
    "quota",
    "rate limit",
    "exhausted",
    "429",
    "usage limit",
    "too many requests",
)


@dataclass(frozen=True, slots=True)
class OpsRuntime:
    """Immutable dependency bundle injected into the ops Telegram router."""

    owner_telegram_id: int
    settings: OpsSettings
    lexicon: OpsLexicon
    session_factory: async_sessionmaker[AsyncSession]
    coordinator: TopicCoordinator
    agent_runner: AgentRunnerPort
    renderer: TurnRenderer
    sudo_gate: SudoGate
    sudo_approver: TelegramSudoApprover
    panel_services: ControlPanelServices = field(default_factory=ControlPanelServices)
    evict_topic_fn: Callable[[int], Awaitable[None]] | None = None
    refresh_pinned_card_fn: Callable[[int, int], Awaitable[None]] | None = None


@dataclass(frozen=True, slots=True)
class _TopicTurnContext:
    """Resolved workspace topic database state for executing one ACP turn."""

    topic_db_id: int
    conversation_id: str | None
    cwd_path: str
    model: str
    assigned_account_id: int | None
    account_name: str | None


def _thread_id_of(message: Message) -> int:
    """Returns the Telegram forum thread ID (0 for general/DM)."""
    tid = message.message_thread_id
    return 0 if tid is None else int(tid)


def _is_owner_message(message: Message, owner_id: int) -> bool:
    """Returns True iff `message` originates from the configured bot owner."""
    return message.from_user is not None and message.from_user.id == owner_id


def _is_owner_callback(callback: CallbackQuery, owner_id: int) -> bool:
    """Returns True iff `callback` originates from the configured bot owner."""
    return callback.from_user.id == owner_id


def cycle_sudo_policy(current: SudoPolicy) -> SudoPolicy:
    """Cycles a host's persisted `SudoPolicy`: ASK_WITH_TTL -> AUTO_ALLOW -> ASK_ALWAYS."""
    if current is SudoPolicy.ASK_WITH_TTL:
        return SudoPolicy.AUTO_ALLOW
    if current is SudoPolicy.AUTO_ALLOW:
        return SudoPolicy.ASK_ALWAYS
    return SudoPolicy.ASK_WITH_TTL


def format_topic_card(
    *,
    topic_id: int,
    snapshot: SudoGrantSnapshot,
    lexicon: OpsLexicon,
) -> str:
    """Formats the compact workspace topic menu header in Telegram HTML."""
    if snapshot.topic_carte_blanche:
        sudo_state = lexicon.topic_sudo_carte_blanche
    elif snapshot.active_host_aliases:
        hosts_csv = ", ".join(f"<code>{html.escape(h)}</code>" for h in snapshot.active_host_aliases)
        sudo_state = lexicon.topic_sudo_hosts.format(hosts=hosts_csv)
    else:
        sudo_state = lexicon.topic_sudo_prompt
    return lexicon.topic_card.format(topic_id=topic_id, sudo_state=sudo_state).strip()


async def _render_control_panel(runtime: OpsRuntime) -> tuple[str, InlineKeyboardMarkup]:
    """Builds the live Control Panel dashboard text and inline keyboard."""
    return await render_control_panel_dashboard(
        session_factory=runtime.session_factory,
        agent_runner=runtime.agent_runner,
        fallback_lexicon=runtime.lexicon,
        default_model=runtime.settings.default_model,
        services=runtime.panel_services,
    )


async def _ensure_topic_row(
    runtime: OpsRuntime,
    *,
    chat_id: int,
    topic_id: int,
    last_msg_id: int | None,
) -> _TopicTurnContext:
    """Loads or creates a `WorkspaceTopic` row and ensures its `cwd_path` exists."""
    async with runtime.session_factory() as session:
        repo = TopicRepository(session)
        topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=topic_id)
        if topic is None:
            cwd_path = Path(runtime.settings.topics_root_dir) / f"topic_{topic_id}"
            await asyncio.to_thread(cwd_path.mkdir, parents=True, exist_ok=True)
            topic = await repo.create(
                chat_id=chat_id,
                topic_id=topic_id,
                title=f"Topic #{topic_id}",
                model=runtime.settings.default_model,
                cwd_path=str(cwd_path),
                last_user_msg_id=last_msg_id,
            )
            await session.commit()
            return _TopicTurnContext(
                topic_db_id=topic.id,
                conversation_id=topic.agy_conversation_id,
                cwd_path=topic.cwd_path,
                model=topic.model,
                assigned_account_id=topic.assigned_account_id,
                account_name=topic.account_name,
            )

        if last_msg_id is not None:
            await repo.update_last_user_msg_id(topic.id, message_id=last_msg_id)
            await session.commit()
        return _TopicTurnContext(
            topic_db_id=topic.id,
            conversation_id=topic.agy_conversation_id,
            cwd_path=topic.cwd_path,
            model=topic.model,
            assigned_account_id=topic.assigned_account_id,
            account_name=topic.account_name,
        )


async def _resolve_account_execution_env(
    runtime: OpsRuntime,
    *,
    assigned_account_id: int | None,
) -> tuple[int | None, str | None, dict[str, str] | None]:
    """Resolves `(account_id, account_slug, env_map)` for isolated profile execution."""
    profile_mgr = runtime.panel_services.profile_manager
    if profile_mgr is None:
        return (assigned_account_id, None, None)
    async with runtime.session_factory() as session:
        acc_repo = AccountRepository(session)
        account = (
            await acc_repo.get_by_id(assigned_account_id)
            if assigned_account_id is not None
            else None
        )
        if account is None:
            account = await acc_repo.get_default_account()
    if account is None:
        return (None, None, None)
    env = await profile_mgr.ensure_account_env(account)
    return (account.id, account.display_email, env)


def _is_quota_exhausted_text(raw_text: str) -> bool:
    """Returns True if an ACP error message indicates Google quota/rate-limit exhaustion."""
    lowered = raw_text.lower()
    return any(marker in lowered for marker in _QUOTA_EXHAUSTION_MARKERS)


async def _try_select_failover_account(
    runtime: OpsRuntime,
    *,
    topic_db_id: int,
    topic_id: int,
    failed_account_id: int | None,
) -> tuple[int, str, dict[str, str]] | None:
    """Selects a backup Google account, persists assignment, evicts worker, and builds env."""
    profile_mgr = runtime.panel_services.profile_manager
    if profile_mgr is None or failed_account_id is None:
        return None
    async with runtime.session_factory() as session:
        enabled = await AccountRepository(session).list_enabled_accounts()
        backup = select_failover_account(
            current_account_id=failed_account_id,
            enabled_accounts=enabled,
        )
        if backup is None:
            return None
        await TopicRepository(session).update_assigned_account(
            topic_db_id,
            account_id=backup.id,
            account_name=backup.display_email,
        )
        await session.commit()
    if runtime.evict_topic_fn is not None:
        await runtime.evict_topic_fn(topic_id)
    env = await profile_mgr.ensure_account_env(backup)
    return (backup.id, backup.display_email, env)


async def _run_turn_attempt(
    runtime: OpsRuntime,
    *,
    batch: TopicMessageBatch,
    ctx: _TopicTurnContext,
    account_slug: str | None,
    account_env: dict[str, str] | None,
) -> TurnRenderResult:
    events = runtime.agent_runner.run_turn(
        topic_id=batch.topic_key.thread_id,
        conversation_id=ctx.conversation_id,
        prompt=batch.text,
        cwd_path=ctx.cwd_path,
        attachments=batch.attachments,
        model_slug=ctx.model if ctx.model else runtime.settings.default_model,
        account_env=account_env,
        account_slug=account_slug if account_slug is not None else ctx.account_name,
    )
    return await runtime.renderer.render_stream(
        chat_id=batch.topic_key.chat_id,
        thread_id=batch.topic_key.thread_id,
        events=events,
        reply_to_message_id=batch.reply_to_message_id,
    )


async def execute_topic_turn(
    runtime: OpsRuntime,
    batch: TopicMessageBatch,
) -> None:
    """Executes one coalesced turn with automatic quota failover and pinned-card refresh."""
    ctx = await _ensure_topic_row(
        runtime,
        chat_id=batch.topic_key.chat_id,
        topic_id=batch.topic_key.thread_id,
        last_msg_id=None if batch.is_wake_turn else batch.reply_to_message_id,
    )
    account_id, account_slug, account_env = await _resolve_account_execution_env(
        runtime,
        assigned_account_id=ctx.assigned_account_id,
    )
    started_at = time.monotonic()
    try:
        render_res = await _run_turn_attempt(
            runtime,
            batch=batch,
            ctx=ctx,
            account_slug=account_slug,
            account_env=account_env,
        )
    except AcpError as exc:
        if not _is_quota_exhausted_text(str(exc)):
            raise
        failover = await _try_select_failover_account(
            runtime,
            topic_db_id=ctx.topic_db_id,
            topic_id=batch.topic_key.thread_id,
            failed_account_id=account_id,
        )
        if failover is None:
            raise
        account_id, account_slug, account_env = failover
        render_res = await _run_turn_attempt(
            runtime,
            batch=batch,
            ctx=ctx,
            account_slug=account_slug,
            account_env=account_env,
        )

    elapsed_sec = max(0.0, time.monotonic() - started_at)
    if render_res.session_id:
        async with runtime.session_factory() as session:
            if render_res.session_id != ctx.conversation_id:
                await TopicRepository(session).update_conversation_id(
                    ctx.topic_db_id,
                    conversation_id=render_res.session_id,
                )
            sess_repo = SessionRepository(session)
            await sess_repo.ensure_session_initialized(
                conversation_id=render_res.session_id,
                topic_db_id=ctx.topic_db_id,
                account_id=account_id,
                workspace_path=ctx.cwd_path,
            )
            delta_tokens = (
                render_res.usage.cumulative_input_tokens
                + render_res.usage.cumulative_output_tokens
                if render_res.usage is not None
                else 0
            )
            await sess_repo.record_turn_completion(
                conversation_id=render_res.session_id,
                account_id=account_id,
                turn_delta_tokens=delta_tokens,
                turn_delta_duration_sec=elapsed_sec,
            )
            await session.commit()
    if runtime.refresh_pinned_card_fn is not None:
        await runtime.refresh_pinned_card_fn(
            batch.topic_key.chat_id,
            batch.topic_key.thread_id,
        )


def _register_start_and_sudo(router: Router, runtime: OpsRuntime) -> None:
    """Registers the sole `/start` entrypoint and `SudoDecisionCb` approval buttons."""
    lex = runtime.lexicon

    @router.message(CommandStart())
    async def cmd_start(message: Message, state: FSMContext) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        await state.clear()
        tid = _thread_id_of(message)
        if tid in _CONTROL_PANEL_THREADS:
            text, kb = await _render_control_panel(runtime)
            await message.answer(text, reply_markup=kb)
            return
        await _ensure_topic_row(
            runtime,
            chat_id=message.chat.id,
            topic_id=tid,
            last_msg_id=None,
        )
        text, kb = await render_topic_passport_html(
            chat_id=message.chat.id,
            topic_id=tid,
            session_factory=runtime.session_factory,
            sudo_gate=runtime.sudo_gate,
            lexicon=lex,
            default_model=runtime.settings.default_model,
            services=runtime.panel_services,
        )
        await message.answer(text, reply_markup=kb)

    @router.callback_query(SudoDecisionCb.filter())
    async def cb_sudo_decision(
        callback: CallbackQuery,
        callback_data: SudoDecisionCb,
    ) -> None:
        if not _is_owner_callback(callback, runtime.owner_telegram_id):
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        resolved = runtime.sudo_approver.resolve_callback(
            request_token=callback_data.req,
            action_code=callback_data.act,
        )
        await callback.answer(lex.cb_accepted if resolved else lex.cb_expired)


async def _create_new_forum_topic(
    runtime: OpsRuntime,
    callback: CallbackQuery,
) -> tuple[str, bool]:
    """Creates a new Telegram forum topic, provisions its cwd/DB row, and pins its passport."""
    lex = runtime.lexicon
    if (
        not isinstance(callback.message, Message)
        or callback.message.chat.type != "supergroup"
        or callback.bot is None
    ):
        return (lex.cb_topic_forum_only, True)
    chat_id = callback.message.chat.id
    created = await callback.bot.create_forum_topic(
        chat_id=chat_id,
        name=lex.new_topic_default_title,
    )
    new_tid = created.message_thread_id
    ctx = await _ensure_topic_row(runtime, chat_id=chat_id, topic_id=new_tid, last_msg_id=None)
    text, kb = await render_topic_passport_html(
        chat_id=chat_id,
        topic_id=new_tid,
        session_factory=runtime.session_factory,
        sudo_gate=runtime.sudo_gate,
        lexicon=lex,
        default_model=runtime.settings.default_model,
        services=runtime.panel_services,
    )
    card_msg = await callback.bot.send_message(
        chat_id=chat_id,
        message_thread_id=new_tid,
        text=text,
        reply_markup=kb,
    )
    await callback.bot.pin_chat_message(
        chat_id=chat_id,
        message_id=card_msg.message_id,
        disable_notification=True,
    )
    async with runtime.session_factory() as session:
        await TopicRepository(session).set_pinned_card_msg_id(
            ctx.topic_db_id,
            msg_id=card_msg.message_id,
        )
        await session.commit()
    return (lex.cb_topic_created.format(topic_id=new_tid), False)


def _register_panel_callbacks(router: Router, runtime: OpsRuntime) -> None:
    """Registers Control Panel navigation, topic creation, host sudo cycling, and automations."""
    lex = runtime.lexicon

    @router.callback_query(OpsPanelCb.filter())
    async def cb_panel_action(
        callback: CallbackQuery,
        callback_data: OpsPanelCb,
        state: FSMContext,
    ) -> None:
        if not _is_owner_callback(callback, runtime.owner_telegram_id):
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        await state.clear()
        act = callback_data.act
        target = callback_data.target
        toast = lex.cb_updated

        if act == "new_topic":
            msg_toast, is_alert = await _create_new_forum_topic(runtime, callback)
            await callback.answer(msg_toast, show_alert=is_alert)
            return

        text, kb, toast = await _dispatch_panel_screen(
            runtime=runtime,
            act=act,
            target=target,
            default_toast=toast,
        )
        if isinstance(callback.message, Message):
            with contextlib.suppress(TelegramBadRequest):
                await callback.message.edit_text(text, reply_markup=kb)
        await callback.answer(toast)


async def _dispatch_panel_screen(
    *,
    runtime: OpsRuntime,
    act: str,
    target: str,
    default_toast: str,
) -> tuple[str, InlineKeyboardMarkup, str]:
    lex = runtime.lexicon
    toast = default_toast
    if act == "host_sudo" and target:
        async with runtime.session_factory() as session:
            repo = HostRepository(session)
            host = await repo.get_by_alias(target)
            if host is not None:
                next_pol = cycle_sudo_policy(SudoPolicy(host.sudo_policy))
                await repo.set_sudo_policy(host.alias, policy=next_pol)
                await session.commit()
        text, kb = await render_host_card_full(
            session_factory=runtime.session_factory,
            lex=lex,
            alias=target,
        )
    elif act == "host" and target:
        text, kb = await render_host_card_full(
            session_factory=runtime.session_factory,
            lex=lex,
            alias=target,
        )
    elif act == "hosts":
        page = int(target) if target.isdigit() else 0
        text, kb = await render_hosts_page(
            session_factory=runtime.session_factory,
            lex=lex,
            page=page,
        )
    elif act in ("auto_stop", "auto_resume", "auto_del") and target.isdigit():
        new_status = (
            AutomationStatus.PAUSED
            if act == "auto_stop"
            else (AutomationStatus.ACTIVE if act == "auto_resume" else AutomationStatus.CANCELLED)
        )
        async with runtime.session_factory() as session:
            await AutomationRepository(session).set_status(int(target), status=new_status)
            await session.commit()
        toast = (
            lex.cb_auto_paused
            if act == "auto_stop"
            else (lex.cb_auto_resumed if act == "auto_resume" else lex.cb_auto_deleted)
        )
        text, kb = await render_automations_screen(
            session_factory=runtime.session_factory,
            lex=lex,
        )
    elif act == "autos":
        text, kb = await render_automations_screen(
            session_factory=runtime.session_factory,
            lex=lex,
        )
    else:
        text, kb = await _render_control_panel(runtime)
    return text, kb, toast


def _sanitize_upload_name(raw_name: str) -> str:
    """Returns a safe basename free of directory separators or traversal."""
    base = Path(raw_name).name
    cleaned = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in base)
    return cleaned if cleaned else "attachment.bin"


def extract_media_descriptor(message: Message) -> tuple[str, str] | None:
    """Extracts `(file_id, safe_filename)` from a supported Telegram media message."""
    if message.document is not None:
        raw = message.document.file_name if message.document.file_name is not None else "file.bin"
        return (message.document.file_id, _sanitize_upload_name(raw))
    if message.photo:
        return (message.photo[-1].file_id, "photo.jpg")
    if message.voice is not None:
        return (message.voice.file_id, "voice.ogg")
    if message.audio is not None:
        raw = message.audio.file_name if message.audio.file_name is not None else "audio.mp3"
        return (message.audio.file_id, _sanitize_upload_name(raw))
    if message.video is not None:
        raw = message.video.file_name if message.video.file_name is not None else "video.mp4"
        return (message.video.file_id, _sanitize_upload_name(raw))
    return None


def _register_topic_messages(
    router: Router,
    runtime: OpsRuntime,
    *,
    on_turn: Callable[[TopicMessageBatch], Awaitable[None]],
    on_steer: Callable[[TopicKey, str], Awaitable[None]],
) -> None:
    """Registers free-text and media/file handlers routing into `TopicCoordinator`."""
    lex = runtime.lexicon

    @router.message(F.text)
    async def handle_topic_text(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        raw_text = message.text if message.text is not None else ""
        text = raw_text.strip()
        if not text or text.startswith("/"):
            return
        tid = _thread_id_of(message)
        key = TopicKey(chat_id=message.chat.id, thread_id=tid)
        staged = runtime.coordinator.pop_staged_attachments(key)
        prompts_dir = Path(runtime.settings.topics_root_dir) / f"topic_{tid}" / "prompts"
        spilled = await asyncio.to_thread(
            save_long_prompt_to_file,
            text,
            target_dir=prompts_dir,
            filename=f"prompt_{message.message_id}.md",
        )
        if spilled is not None:
            attachments = (*staged, str(spilled))
            prompt_text = f"Read full prompt from attached file: {spilled.name}"
        else:
            attachments = staged
            prompt_text = text
        await runtime.coordinator.submit_message(
            key=key,
            text=prompt_text,
            attachments=attachments,
            message_id=message.message_id,
            on_turn=on_turn,
            on_steer=on_steer,
        )

    @router.message(F.document | F.photo | F.voice | F.audio | F.video)
    async def handle_topic_media(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        descriptor = extract_media_descriptor(message)
        if descriptor is None or message.bot is None:
            return
        file_id, safe_name = descriptor
        tid = _thread_id_of(message)
        uploads_dir = Path(runtime.settings.topics_root_dir) / f"topic_{tid}" / "uploads"
        await asyncio.to_thread(uploads_dir.mkdir, parents=True, exist_ok=True)
        dest = uploads_dir / f"{message.message_id}_{safe_name}"
        await message.bot.download(file=file_id, destination=dest)
        caption = message.caption.strip() if message.caption is not None else ""
        key = TopicKey(chat_id=message.chat.id, thread_id=tid)
        if not caption:
            count = runtime.coordinator.stage_attachments(key, (str(dest),))
            await message.reply(
                lex.topic_staged_media_card.format(count=count),
                reply_markup=staged_media_kb(topic_id=tid, lexicon=lex),
            )
            return
        staged = runtime.coordinator.pop_staged_attachments(key)
        await runtime.coordinator.submit_message(
            key=key,
            text=caption,
            attachments=(*staged, str(dest)),
            message_id=message.message_id,
            on_turn=on_turn,
            on_steer=on_steer,
        )


def build_ops_router(runtime: OpsRuntime) -> Router:
    """Builds the owner-only button-first Antigravity Ops `Router`."""
    router = Router(name="agy_ops")

    async def _on_turn(batch: TopicMessageBatch) -> None:
        await execute_topic_turn(runtime, batch)

    async def _on_steer(steer_key: TopicKey, steer_text: str) -> None:
        await runtime.agent_runner.steer_turn(topic_id=steer_key.thread_id, text=steer_text)

    _register_start_and_sudo(router, runtime)
    _register_panel_callbacks(router, runtime)
    register_control_panel_handlers(
        router=router,
        owner_id=runtime.owner_telegram_id,
        session_factory=runtime.session_factory,
        agent_runner=runtime.agent_runner,
        fallback_lexicon=runtime.lexicon,
        default_model=runtime.settings.default_model,
        services=runtime.panel_services,
    )
    register_workspace_topic_handlers(
        router=router,
        owner_id=runtime.owner_telegram_id,
        session_factory=runtime.session_factory,
        coordinator=runtime.coordinator,
        agent_runner=runtime.agent_runner,
        sudo_gate=runtime.sudo_gate,
        lexicon=runtime.lexicon,
        default_model=runtime.settings.default_model,
        services=runtime.panel_services,
        on_turn=_on_turn,
        on_steer=_on_steer,
        evict_topic_fn=runtime.evict_topic_fn,
    )
    _register_topic_messages(
        router,
        runtime,
        on_turn=_on_turn,
        on_steer=_on_steer,
    )
    return router
