"""Button-first Telegram ops router: ONLY `/start` + inline menus + topic turn routing.

Responsibility:
    Plugs cleanly into `tg-bot-template`'s `build_root_router(extra_routers=...)`
    extension point with ZERO slash commands beyond `/start`:
    - `/start` in General / DM (`topic_id in (0, 1)`) opens the full Control Panel
      Dashboard (ACP workers, hosts, automations, accounts/OAuth, settings, SSH key).
    - `/start` in any Workspace Topic (`topic_id > 1`) opens the Topic Menu Card.
    - Inline callbacks (`SudoDecisionCb`, `OpsTopicCb`, `OpsPanelCb`,
      `OpsAccountCb`, `OpsHostCb`, `OpsSettingCb`) control sudo approvals,
      topic carte-blanche, Google OAuth accounts, hosts/identities/batch import,
      settings/2-level default model picker, and automations pause/resume/delete.
    - Free-text messages inside topics route into `TopicCoordinator` -> `AcpClient`
      -> `TurnRenderer` while persisting `agy_conversation_id` and `last_user_msg_id`.

Invariants:
    - STRICTLY ZERO slash commands except `/start`.
    - Control Panel FSM handlers register BEFORE generic `F.text` topic routing.
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.
    - All user-facing strings come strictly from `OpsLexicon` (`locales/{lang}/ops.yaml`).

Dependencies:
    asyncio, contextlib, dataclasses, html, pathlib, typing, aiogram,
    sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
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
)
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.ops_enums import AutomationStatus, SudoPolicy
from bot_core.domain.ops_ports import AgentRunnerPort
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
from bot_core.presentation.keyboards.ops_kb import topic_menu_kb
from bot_core.presentation.messaging.turn_renderer import TurnRenderer
from bot_core.presentation.ops_callbacks import (
    OpsPanelCb,
    OpsTopicCb,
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
    """Formats the pinned/editable workspace topic menu header in Telegram HTML."""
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
) -> tuple[int, str | None, str]:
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
            return topic.id, topic.agy_conversation_id, topic.cwd_path

        if last_msg_id is not None:
            await repo.update_last_user_msg_id(topic.id, message_id=last_msg_id)
            await session.commit()
        return topic.id, topic.agy_conversation_id, topic.cwd_path


async def execute_topic_turn(
    runtime: OpsRuntime,
    batch: TopicMessageBatch,
) -> None:
    """Executes one coalesced user or wake turn through `AcpClient` and `TurnRenderer`."""
    topic_db_id, conv_id, cwd_path = await _ensure_topic_row(
        runtime,
        chat_id=batch.topic_key.chat_id,
        topic_id=batch.topic_key.thread_id,
        last_msg_id=None if batch.is_wake_turn else batch.reply_to_message_id,
    )
    events = runtime.agent_runner.run_turn(
        topic_id=batch.topic_key.thread_id,
        conversation_id=conv_id,
        prompt=batch.text,
        cwd_path=cwd_path,
        attachments=batch.attachments,
    )
    render_res = await runtime.renderer.render_stream(
        chat_id=batch.topic_key.chat_id,
        thread_id=batch.topic_key.thread_id,
        events=events,
        reply_to_message_id=batch.reply_to_message_id,
    )
    if render_res.session_id and render_res.session_id != conv_id:
        async with runtime.session_factory() as session:
            await TopicRepository(session).update_conversation_id(
                topic_db_id,
                conversation_id=render_res.session_id,
            )
            await session.commit()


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
        snap = runtime.sudo_gate.describe_grants(topic_id=tid)
        await message.answer(
            format_topic_card(topic_id=tid, snapshot=snap, lexicon=lex),
            reply_markup=topic_menu_kb(topic_id=tid, snapshot=snap, lexicon=lex),
        )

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


def _register_topic_callbacks(router: Router, runtime: OpsRuntime) -> None:
    """Registers button-only workspace topic callbacks (`toggle_sudo`, `new`, `cancel`)."""
    lex = runtime.lexicon

    @router.callback_query(OpsTopicCb.filter())
    async def cb_topic_action(
        callback: CallbackQuery,
        callback_data: OpsTopicCb,
    ) -> None:
        if not _is_owner_callback(callback, runtime.owner_telegram_id):
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        tid = callback_data.topic_id
        act = callback_data.act
        toast = lex.cb_updated

        if act == "toggle_sudo":
            snap_before = runtime.sudo_gate.describe_grants(topic_id=tid)
            runtime.sudo_gate.set_topic_carte_blanche(
                topic_id=tid,
                enabled=not snap_before.has_any_grant,
            )
        elif act == "new" and isinstance(callback.message, Message):
            chat_id = callback.message.chat.id
            runtime.coordinator.bump_epoch(TopicKey(chat_id=chat_id, thread_id=tid))
            runtime.sudo_gate.revoke(topic_id=tid)
            async with runtime.session_factory() as session:
                repo = TopicRepository(session)
                topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=tid)
                if topic is not None:
                    await repo.update_conversation_id(topic.id, conversation_id=None)
                    await session.commit()
            toast = lex.cb_session_reset
        elif act == "cancel":
            await runtime.agent_runner.cancel_turn(topic_id=tid)
            await callback.answer(lex.cb_turn_stopped)
            return

        if isinstance(callback.message, Message):
            snap = runtime.sudo_gate.describe_grants(topic_id=tid)
            with contextlib.suppress(TelegramBadRequest):
                await callback.message.edit_text(
                    format_topic_card(topic_id=tid, snapshot=snap, lexicon=lex),
                    reply_markup=topic_menu_kb(topic_id=tid, snapshot=snap, lexicon=lex),
                )
        await callback.answer(toast)


async def _create_new_forum_topic(
    runtime: OpsRuntime,
    callback: CallbackQuery,
) -> tuple[str, bool]:
    """Creates a new Telegram forum topic, provisions its cwd/DB row, and pins its menu card."""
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
    await _ensure_topic_row(runtime, chat_id=chat_id, topic_id=new_tid, last_msg_id=None)
    snap = runtime.sudo_gate.describe_grants(topic_id=new_tid)
    card_msg = await callback.bot.send_message(
        chat_id=chat_id,
        message_thread_id=new_tid,
        text=format_topic_card(topic_id=new_tid, snapshot=snap, lexicon=lex),
        reply_markup=topic_menu_kb(topic_id=new_tid, snapshot=snap, lexicon=lex),
    )
    await callback.bot.pin_chat_message(
        chat_id=chat_id,
        message_id=card_msg.message_id,
        disable_notification=True,
    )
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


def _register_topic_messages(router: Router, runtime: OpsRuntime) -> None:
    """Registers free-text and media/file handlers routing into `TopicCoordinator`."""

    async def _on_turn(batch: TopicMessageBatch) -> None:
        await execute_topic_turn(runtime, batch)

    async def _on_steer(steer_key: TopicKey, steer_text: str) -> None:
        await runtime.agent_runner.steer_turn(topic_id=steer_key.thread_id, text=steer_text)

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
        await runtime.coordinator.submit_message(
            key=key,
            text=text,
            message_id=message.message_id,
            on_turn=_on_turn,
            on_steer=_on_steer,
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
        prompt_text = caption if caption else f"Attached file: {dest.name}"
        key = TopicKey(chat_id=message.chat.id, thread_id=tid)
        await runtime.coordinator.submit_message(
            key=key,
            text=prompt_text,
            attachments=(str(dest),),
            message_id=message.message_id,
            on_turn=_on_turn,
            on_steer=_on_steer,
        )


def build_ops_router(runtime: OpsRuntime) -> Router:
    """Builds the owner-only button-first Antigravity Ops `Router`."""
    router = Router(name="agy_ops")
    _register_start_and_sudo(router, runtime)
    _register_topic_callbacks(router, runtime)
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
    _register_topic_messages(router, runtime)
    return router
