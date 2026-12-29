"""Full button-first Workspace Topic passport, pickers, session history, and side-question handlers.

Responsibility:
    Ports the Workspace Topic inline UI from old `agy-bot/presentation/workspace_topic_ui.py`
    to `aiogram 3.x` with ZERO slash commands beyond `/start`:
    - Rich pinned topic passport (`render_topic_passport_html`) showing session ID,
      warm/cold ACP worker state, model, Google account, sudo carte-blanche, and cwd.
    - 2-level family->variant Model Picker (`models`, `mgrp`, `set_model`) with
      automatic ACP worker eviction.
    - Google Account switcher (`accounts`, `set_acc`) with worker eviction.
    - Session History switcher (`sessions`, `resume`) backed by `SessionRepository`.
    - Side Question (`/btw` replacement) button (`btw`) via `OpsTopicState.await_side_question`
      calling `agent_runner.fork_side_question(...)`.
    - Topic Archive (`archive`) closing and renaming the forum topic in Telegram.
    - Staged Media flush/clear (`flush_files`, `clear_files`).

Invariants:
    - Strictly owner-only; zero slash commands beyond `/start`.
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.

Dependencies:
    contextlib, html, collections.abc, typing, aiogram, sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
from collections.abc import Awaitable, Callable
from typing import Final

from aiogram import F, Router
from aiogram.exceptions import TelegramAPIError, TelegramBadRequest
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, InlineKeyboardMarkup, Message
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.sudo_cache import SudoGate, SudoGrantSnapshot
from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    TopicMessageBatch,
)
from bot_core.domain.ops_ports import AgentRunnerPort
from bot_core.infrastructure.agy_runtime.cli_inspector import AgyCliError
from bot_core.infrastructure.agy_runtime.history_reader import AgyHistoryError
from bot_core.infrastructure.db.repos.ops_extended_repos import (
    AccountRepository,
    SessionRepository,
)
from bot_core.infrastructure.db.repos.ops_repos import TopicRepository
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.handlers.ops_panel import ControlPanelServices
from bot_core.presentation.keyboards.ops_kb import (
    AccountButtonItem,
    SessionButtonItem,
    cancel_fsm_kb,
    group_models_by_family,
    topic_accounts_kb,
    topic_model_groups_kb,
    topic_model_variants_kb,
    topic_passport_kb,
    topic_sessions_kb,
)
from bot_core.presentation.messaging.gfm_html import markdown_to_telegram_html
from bot_core.presentation.ops_callbacks import OpsTopicArgCb, OpsTopicCb
from bot_core.presentation.states import OpsTopicState

__all__: Final[tuple[str, ...]] = (
    "register_workspace_topic_handlers",
    "render_topic_passport_html",
)

_ARCHIVE_PREFIX: Final[str] = "🗄 "
_SESSIONS_LIMIT: Final[int] = 10


def _format_sudo_state(snapshot: SudoGrantSnapshot, lexicon: OpsLexicon) -> str:
    if snapshot.topic_carte_blanche:
        return lexicon.topic_sudo_carte_blanche
    if snapshot.active_host_aliases:
        hosts_csv = ", ".join(
            f"<code>{html.escape(h)}</code>" for h in snapshot.active_host_aliases
        )
        return lexicon.topic_sudo_hosts.format(hosts=hosts_csv)
    return lexicon.topic_sudo_prompt


async def render_topic_passport_html(
    *,
    chat_id: int,
    topic_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    sudo_gate: SudoGate,
    lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> tuple[str, InlineKeyboardMarkup]:
    """Renders the full pinned workspace topic passport card and inline keyboard."""
    async with session_factory() as session:
        topic = await TopicRepository(session).get_by_chat_topic(
            chat_id=chat_id,
            topic_id=topic_id,
        )
    snap = sudo_gate.describe_grants(topic_id=topic_id)
    if topic is None:
        text = lexicon.topic_card.format(
            topic_id=topic_id,
            sudo_state=_format_sudo_state(snap, lexicon),
        ).strip()
        return text, topic_passport_kb(topic_id=topic_id, snapshot=snap, lexicon=lexicon)

    snapshots = (
        await services.get_pool_snapshots() if services.get_pool_snapshots is not None else ()
    )
    is_warm = any(s.topic_id == topic_id and s.is_active for s in snapshots)
    worker_state = "🟢 warm" if is_warm else "⚪️ cold"
    session_id_str = (
        topic.agy_conversation_id[:8] if topic.agy_conversation_id is not None else "new"
    )
    model_str = topic.model if topic.model else default_model
    account_str = topic.account_name if topic.account_name is not None else "default"

    text = lexicon.topic_passport.format(
        topic_id=topic_id,
        title=html.escape(topic.title),
        session_id=html.escape(session_id_str),
        worker_state=worker_state,
        model=html.escape(model_str),
        account=html.escape(account_str),
        sudo_state=_format_sudo_state(snap, lexicon),
        cwd=html.escape(topic.cwd_path),
    ).strip()
    return text, topic_passport_kb(topic_id=topic_id, snapshot=snap, lexicon=lexicon)


async def _load_topic_models(
    *,
    chat_id: int,
    topic_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
) -> tuple[str, tuple[str, ...]]:
    """Returns `(current_model, available_models)` for a topic."""
    if services.cli_inspector is None:
        return ("", ())
    async with session_factory() as session:
        topic = await TopicRepository(session).get_by_chat_topic(
            chat_id=chat_id,
            topic_id=topic_id,
        )
        acc_repo = AccountRepository(session)
        account = (
            await acc_repo.get_by_id(topic.assigned_account_id)
            if topic is not None and topic.assigned_account_id is not None
            else None
        )
        if account is None:
            account = await acc_repo.get_default_account()
    current_model = topic.model if topic is not None else ""
    if account is None:
        return (current_model, ())
    try:
        models = await services.cli_inspector.list_available_models(account)
    except AgyCliError:
        return (current_model, ())
    return (current_model, models)


async def _evict_worker(evict_fn: Callable[[int], Awaitable[None]] | None, topic_id: int) -> None:
    if evict_fn is not None:
        await evict_fn(topic_id)


async def _safe_edit(
    message: Message,
    text: str,
    reply_markup: InlineKeyboardMarkup | None,
) -> None:
    with contextlib.suppress(TelegramBadRequest):
        await message.edit_text(text, reply_markup=reply_markup)


def _register_topic_primary_callbacks(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    coordinator: TopicCoordinator,
    agent_runner: AgentRunnerPort,
    sudo_gate: SudoGate,
    lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    on_turn: Callable[[TopicMessageBatch], Awaitable[None]],
    on_steer: Callable[[TopicKey, str], Awaitable[None]],
    evict_topic_fn: Callable[[int], Awaitable[None]] | None,
) -> None:
    """Registers `OpsTopicCb` callbacks for workspace topic passport buttons."""

    @router.callback_query(OpsTopicCb.filter())
    async def cb_topic_action(
        callback: CallbackQuery,
        callback_data: OpsTopicCb,
        state: FSMContext,
    ) -> None:
        if callback.from_user.id != owner_id:
            await callback.answer(lexicon.cb_owner_only, show_alert=True)
            return
        tid = callback_data.topic_id
        act = callback_data.act

        if act == "cancel":
            await agent_runner.cancel_turn(topic_id=tid)
            await callback.answer(lexicon.cb_turn_stopped)
            return

        if not isinstance(callback.message, Message):
            await callback.answer(lexicon.cb_updated)
            return
        chat_id = callback.message.chat.id

        if act in ("flush_files", "clear_files"):
            await _handle_staged_media_cb(
                callback=callback,
                chat_id=chat_id,
                topic_id=tid,
                act=act,
                coordinator=coordinator,
                lexicon=lexicon,
                on_turn=on_turn,
                on_steer=on_steer,
            )
            return

        if act in ("models", "accounts", "sessions", "btw"):
            await _handle_topic_submenu_cb(
                callback=callback,
                state=state,
                chat_id=chat_id,
                topic_id=tid,
                act=act,
                session_factory=session_factory,
                lexicon=lexicon,
                default_model=default_model,
                services=services,
            )
            return

        toast = await _handle_topic_mutation_cb(
            callback=callback,
            state=state,
            chat_id=chat_id,
            topic_id=tid,
            act=act,
            session_factory=session_factory,
            coordinator=coordinator,
            sudo_gate=sudo_gate,
            lexicon=lexicon,
            evict_topic_fn=evict_topic_fn,
        )
        text, kb = await render_topic_passport_html(
            chat_id=chat_id,
            topic_id=tid,
            session_factory=session_factory,
            sudo_gate=sudo_gate,
            lexicon=lexicon,
            default_model=default_model,
            services=services,
        )
        await _safe_edit(callback.message, text, kb)
        await callback.answer(toast)


async def _handle_staged_media_cb(
    *,
    callback: CallbackQuery,
    chat_id: int,
    topic_id: int,
    act: str,
    coordinator: TopicCoordinator,
    lexicon: OpsLexicon,
    on_turn: Callable[[TopicMessageBatch], Awaitable[None]],
    on_steer: Callable[[TopicKey, str], Awaitable[None]],
) -> None:
    key = TopicKey(chat_id=chat_id, thread_id=topic_id)
    if act == "clear_files":
        coordinator.clear_staged_attachments(key)
        if isinstance(callback.message, Message):
            with contextlib.suppress(TelegramBadRequest):
                await callback.message.delete()
        await callback.answer(lexicon.cb_staged_cleared)
        return
    files = coordinator.pop_staged_attachments(key)
    if isinstance(callback.message, Message):
        with contextlib.suppress(TelegramBadRequest):
            await callback.message.delete()
    if files:
        msg_id = callback.message.message_id if isinstance(callback.message, Message) else None
        await coordinator.submit_message(
            key=key,
            text=lexicon.topic_staged_default_prompt,
            attachments=files,
            message_id=msg_id,
            on_turn=on_turn,
            on_steer=on_steer,
        )
    await callback.answer(lexicon.cb_accepted)


async def _handle_topic_submenu_cb(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    chat_id: int,
    topic_id: int,
    act: str,
    session_factory: async_sessionmaker[AsyncSession],
    lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> None:
    if not isinstance(callback.message, Message):
        return
    if act == "models":
        current_model, models = await _load_topic_models(
            chat_id=chat_id,
            topic_id=topic_id,
            session_factory=session_factory,
            services=services,
        )
        if not models:
            await callback.answer(lexicon.models_unavailable, show_alert=True)
            return
        cur = current_model if current_model else default_model
        text = lexicon.settings_select_model.format(current_model=html.escape(cur))
        kb = topic_model_groups_kb(
            topic_id=topic_id,
            models=models,
            current_model=cur,
            lexicon=lexicon,
        )
        await _safe_edit(callback.message, text, kb)
        await callback.answer()
        return

    if act == "accounts":
        async with session_factory() as session:
            topic = await TopicRepository(session).get_by_chat_topic(
                chat_id=chat_id,
                topic_id=topic_id,
            )
            accounts = await AccountRepository(session).list_enabled_accounts()
        items = tuple(
            AccountButtonItem(
                account_id=a.id,
                display_email=a.display_email,
                is_default=a.is_default,
                is_enabled=a.is_enabled,
                min_quota_pct=None,
            )
            for a in accounts
        )
        active_id = topic.assigned_account_id if topic is not None else None
        text = lexicon.topic_accounts_title.format(topic_id=topic_id)
        kb = topic_accounts_kb(
            topic_id=topic_id,
            accounts=items,
            active_account_id=active_id,
            lexicon=lexicon,
        )
        await _safe_edit(callback.message, text, kb)
        await callback.answer()
        return

    if act == "sessions":
        async with session_factory() as session:
            topic = await TopicRepository(session).get_by_chat_topic(
                chat_id=chat_id,
                topic_id=topic_id,
            )
            sess_rows = (
                await SessionRepository(session).list_topic_sessions(
                    topic.id,
                    limit=_SESSIONS_LIMIT,
                )
                if topic is not None
                else ()
            )
        active_cid = topic.agy_conversation_id if topic is not None else None
        merged_items: list[SessionButtonItem] = [
            SessionButtonItem(
                conversation_id=s.conversation_id,
                turns_count=s.turns_count,
                cumulative_tokens=s.cumulative_tokens,
                is_active=(s.conversation_id == active_cid),
            )
            for s in sess_rows
        ]
        seen_cids = {s.conversation_id for s in sess_rows}
        if services.history_reader is not None and len(merged_items) < _SESSIONS_LIMIT:
            with contextlib.suppress(AgyHistoryError):
                ext_convs = await asyncio.to_thread(
                    services.history_reader.list_recent_root_conversations,
                    limit=_SESSIONS_LIMIT,
                )
                for conv in ext_convs:
                    cid_str = str(conv.conversation_id)
                    if cid_str in seen_cids:
                        continue
                    seen_cids.add(cid_str)
                    merged_items.append(
                        SessionButtonItem(
                            conversation_id=cid_str,
                            turns_count=0,
                            cumulative_tokens=0,
                            is_active=(conv.conversation_id == active_cid),
                        ),
                    )
                    if len(merged_items) >= _SESSIONS_LIMIT:
                        break
        sess_items = tuple(merged_items)
        text = (
            lexicon.topic_sessions_title.format(topic_id=topic_id)
            if sess_items
            else lexicon.topic_sessions_empty
        )
        kb = topic_sessions_kb(topic_id=topic_id, sessions=sess_items, lexicon=lexicon)
        await _safe_edit(callback.message, text, kb)
        await callback.answer()
        return

    await state.set_state(OpsTopicState.await_side_question)
    await state.update_data(side_topic_id=topic_id, side_chat_id=chat_id)
    text = lexicon.topic_side_question_prompt.format(topic_id=topic_id).strip()
    kb = cancel_fsm_kb(
        lexicon=lexicon,
        back_cb=OpsTopicCb(topic_id=topic_id, act="refresh").pack(),
    )
    await _safe_edit(callback.message, text, kb)
    await callback.answer()


async def _handle_topic_mutation_cb(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    chat_id: int,
    topic_id: int,
    act: str,
    session_factory: async_sessionmaker[AsyncSession],
    coordinator: TopicCoordinator,
    sudo_gate: SudoGate,
    lexicon: OpsLexicon,
    evict_topic_fn: Callable[[int], Awaitable[None]] | None,
) -> str:
    await state.clear()
    if act == "toggle_sudo":
        snap_before = sudo_gate.describe_grants(topic_id=topic_id)
        new_enabled = not snap_before.has_any_grant
        sudo_gate.set_topic_carte_blanche(topic_id=topic_id, enabled=new_enabled)
        async with session_factory() as session:
            repo = TopicRepository(session)
            topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=topic_id)
            if topic is not None:
                await repo.set_sudo_carte_blanche(topic.id, enabled=new_enabled)
                await session.commit()
        return lexicon.cb_updated

    if act == "new":
        coordinator.bump_epoch(TopicKey(chat_id=chat_id, thread_id=topic_id))
        sudo_gate.revoke(topic_id=topic_id)
        async with session_factory() as session:
            repo = TopicRepository(session)
            topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=topic_id)
            if topic is not None:
                await repo.update_conversation_id(topic.id, conversation_id=None)
                await repo.set_sudo_carte_blanche(topic.id, enabled=False)
                await session.commit()
        await _evict_worker(evict_topic_fn, topic_id)
        return lexicon.cb_session_reset

    if act == "archive":
        async with session_factory() as session:
            repo = TopicRepository(session)
            topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=topic_id)
            if topic is not None:
                await repo.set_archived(topic.id, is_archived=True)
                await session.commit()
                if callback.bot is not None:
                    archived_title = (
                        topic.title
                        if topic.title.startswith(_ARCHIVE_PREFIX)
                        else f"{_ARCHIVE_PREFIX}{topic.title}"
                    )
                    with contextlib.suppress(TelegramAPIError):
                        await callback.bot.edit_forum_topic(
                            chat_id=chat_id,
                            message_thread_id=topic_id,
                            name=archived_title[:128],
                        )
                        await callback.bot.close_forum_topic(
                            chat_id=chat_id,
                            message_thread_id=topic_id,
                        )
        await _evict_worker(evict_topic_fn, topic_id)
        return lexicon.cb_topic_archived

    return lexicon.cb_updated


def _register_topic_arg_callbacks(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    sudo_gate: SudoGate,
    lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    evict_topic_fn: Callable[[int], Awaitable[None]] | None,
) -> None:
    """Registers `OpsTopicArgCb` callbacks (`mgrp`, `set_model`, `set_acc`, `resume`)."""

    @router.callback_query(OpsTopicArgCb.filter())
    async def cb_topic_arg(
        callback: CallbackQuery,
        callback_data: OpsTopicArgCb,
    ) -> None:
        if callback.from_user.id != owner_id:
            await callback.answer(lexicon.cb_owner_only, show_alert=True)
            return
        if not isinstance(callback.message, Message):
            await callback.answer(lexicon.cb_updated)
            return
        chat_id = callback.message.chat.id
        tid = callback_data.topic_id
        act = callback_data.act
        arg = callback_data.arg

        if act == "mgrp" and arg.isdigit():
            cur_model, models = await _load_topic_models(
                chat_id=chat_id,
                topic_id=tid,
                session_factory=session_factory,
                services=services,
            )
            groups = group_models_by_family(models)
            idx = int(arg)
            if not (0 <= idx < len(groups)):
                await callback.answer(lexicon.cb_expired)
                return
            family, variants = groups[idx]
            text = lexicon.settings_select_variant.format(family=html.escape(family))
            kb = topic_model_variants_kb(
                topic_id=tid,
                variants=variants,
                current_model=cur_model if cur_model else default_model,
                lexicon=lexicon,
            )
            await _safe_edit(callback.message, text, kb)
            await callback.answer()
            return

        toast = lexicon.cb_updated
        if act == "set_model" and arg:
            async with session_factory() as session:
                repo = TopicRepository(session)
                topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=tid)
                if topic is not None:
                    await repo.update_model(topic.id, model=arg)
                    await session.commit()
            await _evict_worker(evict_topic_fn, tid)
            toast = lexicon.cb_model_updated.format(model=arg)
        elif act == "set_acc" and arg.isdigit():
            acc_id = int(arg)
            async with session_factory() as session:
                t_repo = TopicRepository(session)
                a_repo = AccountRepository(session)
                topic = await t_repo.get_by_chat_topic(chat_id=chat_id, topic_id=tid)
                acc = await a_repo.get_by_id(acc_id)
                if topic is not None and acc is not None:
                    await t_repo.update_assigned_account(
                        topic.id,
                        account_id=acc.id,
                        account_name=acc.display_email,
                    )
                    await session.commit()
            await _evict_worker(evict_topic_fn, tid)
            toast = lexicon.cb_account_switched
        elif act == "resume" and arg:
            async with session_factory() as session:
                repo = TopicRepository(session)
                topic = await repo.get_by_chat_topic(chat_id=chat_id, topic_id=tid)
                if topic is not None:
                    await repo.update_conversation_id(topic.id, conversation_id=arg)
                    await session.commit()
            await _evict_worker(evict_topic_fn, tid)
            toast = lexicon.cb_session_resumed

        text, kb = await render_topic_passport_html(
            chat_id=chat_id,
            topic_id=tid,
            session_factory=session_factory,
            sudo_gate=sudo_gate,
            lexicon=lexicon,
            default_model=default_model,
            services=services,
        )
        await _safe_edit(callback.message, text, kb)
        await callback.answer(toast)


def _register_side_question_fsm(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    agent_runner: AgentRunnerPort,
) -> None:
    """Registers `OpsTopicState.await_side_question` handler invoking `fork_side_question`."""

    @router.message(OpsTopicState.await_side_question, F.text)
    async def fsm_side_question(message: Message, state: FSMContext) -> None:
        if message.from_user is None or message.from_user.id != owner_id:
            return
        data = await state.get_data()
        await state.clear()
        question = (message.text if message.text is not None else "").strip()
        if not question:
            return
        tid_raw = data.get("side_topic_id")
        cid_raw = data.get("side_chat_id")
        tid = int(tid_raw) if isinstance(tid_raw, int) else (message.message_thread_id or 0)
        chat_id = int(cid_raw) if isinstance(cid_raw, int) else message.chat.id
        async with session_factory() as session:
            topic = await TopicRepository(session).get_by_chat_topic(
                chat_id=chat_id,
                topic_id=tid,
            )
        conv_id = topic.agy_conversation_id if topic is not None else None
        if conv_id is None:
            await message.reply("💬 No active session in this topic yet to fork from.")
            return
        answer = await agent_runner.fork_side_question(
            topic_id=tid,
            conversation_id=conv_id,
            question=question,
        )
        rendered = markdown_to_telegram_html(answer)
        await message.reply(f"💬 <b>Side Answer</b>\n\n{rendered}")


def register_workspace_topic_handlers(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    coordinator: TopicCoordinator,
    agent_runner: AgentRunnerPort,
    sudo_gate: SudoGate,
    lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    on_turn: Callable[[TopicMessageBatch], Awaitable[None]],
    on_steer: Callable[[TopicKey, str], Awaitable[None]],
    evict_topic_fn: Callable[[int], Awaitable[None]] | None = None,
) -> None:
    """Attaches all full Workspace Topic callbacks and side-question FSM to `router`."""
    _register_topic_primary_callbacks(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        coordinator=coordinator,
        agent_runner=agent_runner,
        sudo_gate=sudo_gate,
        lexicon=lexicon,
        default_model=default_model,
        services=services,
        on_turn=on_turn,
        on_steer=on_steer,
        evict_topic_fn=evict_topic_fn,
    )
    _register_topic_arg_callbacks(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        sudo_gate=sudo_gate,
        lexicon=lexicon,
        default_model=default_model,
        services=services,
        evict_topic_fn=evict_topic_fn,
    )
    _register_side_question_fsm(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        agent_runner=agent_runner,
    )
