"""Telegram ops router: `/sudo`, `/hosts`, `/automations`, `/new`, `/cancel`, `/btw`, and topic turns.

Responsibility:
    Plugs cleanly into `tg-bot-template`'s `build_root_router(extra_routers=...)`
    extension point without modifying template core handlers:
    - Enforces single-owner access (`from_user.id == owner_telegram_id`).
    - Handles interactive sudo approval callbacks (`SudoDecisionCb`) and
      `/sudo` management controls (`SudoControlCb`, `/sudo [on|off|global on|global off]`).
    - Exposes `/hosts`, `/automations`, `/new`, `/cancel`, and `/btw <question>`.
    - Routes free-text forum topic messages into `TopicCoordinator` -> `AcpClient`
      -> `TurnRenderer` while persisting `agy_conversation_id` and `last_user_msg_id`.

Invariants:
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.
    - All user-facing strings come strictly from `OpsLexicon` (`locales/{lang}/ops.yaml`).
    - Every command and callback respects `tg-bot-template` HTML escaping and
      non-deleting screen ergonomics.

Dependencies:
    asyncio, dataclasses, html, pathlib, typing, aiogram, sqlalchemy.ext.asyncio,
    bot_core.*.
"""

from __future__ import annotations

import asyncio
import html
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from aiogram import F, Router
from aiogram.filters import Command, CommandObject
from aiogram.types import CallbackQuery, Message
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.sudo_cache import SudoGate, SudoGrantSnapshot
from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    TopicMessageBatch,
)
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.ops_ports import AgentRunnerPort
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.keyboards.ops_kb import sudo_panel_kb
from bot_core.presentation.messaging.turn_renderer import TurnRenderer
from bot_core.presentation.ops_callbacks import SudoControlCb, SudoDecisionCb
from bot_core.presentation.sudo_approver import TelegramSudoApprover

__all__: Final[tuple[str, ...]] = (
    "OpsRuntime",
    "build_ops_router",
    "format_sudo_status",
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


def format_sudo_status(
    *,
    topic_id: int,
    snapshot: SudoGrantSnapshot,
    lexicon: OpsLexicon,
) -> str:
    """Formats active sudo grants for `/sudo` panel display in Telegram HTML."""
    glob_txt = lexicon.sudo_state_global_on if snapshot.global_allow else lexicon.sudo_state_off
    topic_txt = (
        lexicon.sudo_state_topic_on if snapshot.topic_all_hosts else lexicon.sudo_state_off
    )
    hosts_txt = (
        ", ".join(f"<code>{html.escape(h)}</code>" for h in snapshot.active_host_aliases)
        if snapshot.active_host_aliases
        else lexicon.sudo_hosts_none
    )
    return lexicon.sudo_status.format(
        topic_id=topic_id,
        global_state=glob_txt,
        topic_state=topic_txt,
        hosts=hosts_txt,
    ).strip()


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


async def _execute_topic_turn(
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


def _apply_sudo_text_arg(
    gate: SudoGate,
    *,
    topic_id: int,
    raw_arg: str,
    lexicon: OpsLexicon,
) -> str | None:
    """Applies `/sudo <arg>` shortcuts; returns confirmation text or None for panel view."""
    arg = raw_arg.strip().lower()
    if not arg:
        return None
    if arg == "on":
        gate.grant_topic_all(topic_id=topic_id)
        return lexicon.sudo_notice_topic_on
    if arg == "off":
        gate.revoke(topic_id=topic_id, include_global=True)
        return lexicon.sudo_notice_off
    if arg == "global on":
        gate.set_global_allow(enabled=True)
        return lexicon.sudo_notice_global_on
    if arg == "global off":
        gate.set_global_allow(enabled=False)
        return lexicon.sudo_notice_global_off
    return None


def _register_sudo_handlers(router: Router, runtime: OpsRuntime) -> None:
    """Registers `/sudo` command and `SudoDecisionCb` / `SudoControlCb` callbacks."""
    lex = runtime.lexicon

    @router.message(Command("sudo"))
    async def cmd_sudo(message: Message, command: CommandObject) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        tid = _thread_id_of(message)
        notice = _apply_sudo_text_arg(
            runtime.sudo_gate,
            topic_id=tid,
            raw_arg=command.args or "",
            lexicon=lex,
        )
        snap = runtime.sudo_gate.describe_grants(topic_id=tid)
        body = format_sudo_status(topic_id=tid, snapshot=snap, lexicon=lex)
        text = f"{notice}\n\n{body}" if notice else body
        await message.answer(
            text,
            reply_markup=sudo_panel_kb(topic_id=tid, snapshot=snap, lexicon=lex),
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

    @router.callback_query(SudoControlCb.filter())
    async def cb_sudo_control(
        callback: CallbackQuery,
        callback_data: SudoControlCb,
    ) -> None:
        if not _is_owner_callback(callback, runtime.owner_telegram_id):
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        tid = callback_data.topic_id
        act = callback_data.act
        if act == "topic_on":
            runtime.sudo_gate.grant_topic_all(topic_id=tid)
        elif act == "glob_on":
            runtime.sudo_gate.set_global_allow(enabled=True)
        elif act == "glob_off":
            runtime.sudo_gate.set_global_allow(enabled=False)
        elif act == "revoke_all":
            runtime.sudo_gate.revoke(topic_id=tid, include_global=True)
        elif act == "revoke":
            runtime.sudo_gate.revoke(topic_id=tid, include_global=False)

        snap = runtime.sudo_gate.describe_grants(topic_id=tid)
        if isinstance(callback.message, Message):
            await callback.message.edit_text(
                format_sudo_status(topic_id=tid, snapshot=snap, lexicon=lex),
                reply_markup=sudo_panel_kb(topic_id=tid, snapshot=snap, lexicon=lex),
            )
        await callback.answer(lex.cb_updated)


def _register_info_commands(router: Router, runtime: OpsRuntime) -> None:
    """Registers read-only inventory commands (`/hosts`, `/automations`)."""
    lex = runtime.lexicon

    @router.message(Command("hosts"))
    async def cmd_hosts(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        async with runtime.session_factory() as session:
            hosts = await HostRepository(session).list_active()
        if not hosts:
            await message.answer(lex.hosts_empty)
            return
        lines = [
            f"• <code>{html.escape(h.alias)}</code> — {html.escape(h.username)}@"
            f"{html.escape(h.hostname)}:{h.port} ({html.escape(h.sudo_policy)})"
            for h in hosts
        ]
        await message.answer(f"{lex.hosts_header}\n" + "\n".join(lines))

    @router.message(Command("automations"))
    async def cmd_automations(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        async with runtime.session_factory() as session:
            autos = await AutomationRepository(session).list_active()
        if not autos:
            await message.answer(lex.automations_empty)
            return
        lines = [
            f"• <b>{html.escape(a.name)}</b> [{html.escape(a.kind)}] — "
            f"<code>{html.escape(a.cron_expr or f'{a.interval_sec}s')}</code>"
            for a in autos
        ]
        await message.answer(f"{lex.automations_header}\n" + "\n".join(lines))


def _register_session_commands(router: Router, runtime: OpsRuntime) -> None:
    """Registers topic lifecycle commands (`/new`, `/cancel`, `/btw`)."""
    lex = runtime.lexicon

    @router.message(Command("new"))
    async def cmd_new(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        tid = _thread_id_of(message)
        runtime.coordinator.bump_epoch(TopicKey(chat_id=message.chat.id, thread_id=tid))
        runtime.sudo_gate.revoke(topic_id=tid, include_global=False)
        async with runtime.session_factory() as session:
            repo = TopicRepository(session)
            topic = await repo.get_by_chat_topic(chat_id=message.chat.id, topic_id=tid)
            if topic is not None:
                await repo.update_conversation_id(topic.id, conversation_id=None)
                await session.commit()
        await message.answer(lex.session_reset)

    @router.message(Command("cancel"))
    async def cmd_cancel(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        tid = _thread_id_of(message)
        await runtime.agent_runner.cancel_turn(topic_id=tid)
        await message.answer(lex.turn_cancel_sent)

    @router.message(Command("btw"))
    async def cmd_btw(message: Message, command: CommandObject) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        question = (command.args or "").strip()
        if not question:
            await message.answer(lex.btw_usage)
            return
        tid = _thread_id_of(message)
        async with runtime.session_factory() as session:
            topic = await TopicRepository(session).get_by_chat_topic(
                chat_id=message.chat.id,
                topic_id=tid,
            )
        if topic is None or topic.agy_conversation_id is None:
            await message.answer(lex.btw_no_session)
            return
        answer = await runtime.agent_runner.fork_side_question(
            topic_id=tid,
            conversation_id=topic.agy_conversation_id,
            question=question,
        )
        await message.answer(f"💬 <b>/btw:</b>\n{html.escape(answer)}")


def build_ops_router(runtime: OpsRuntime) -> Router:
    """Builds the owner-only Antigravity Ops `Router` for `build_root_router(extra_routers=...)`."""
    router = Router(name="agy_ops")
    _register_sudo_handlers(router, runtime)
    _register_info_commands(router, runtime)
    _register_session_commands(router, runtime)

    @router.message(F.text)
    async def handle_topic_text(message: Message) -> None:
        if not _is_owner_message(message, runtime.owner_telegram_id):
            return
        text = (message.text or "").strip()
        if not text or text.startswith("/"):
            return
        tid = _thread_id_of(message)
        key = TopicKey(chat_id=message.chat.id, thread_id=tid)

        async def _on_turn(batch: TopicMessageBatch) -> None:
            await _execute_topic_turn(runtime, batch)

        async def _on_steer(steer_key: TopicKey, steer_text: str) -> None:
            await runtime.agent_runner.steer_turn(topic_id=steer_key.thread_id, text=steer_text)

        await runtime.coordinator.submit_message(
            key=key,
            text=text,
            message_id=message.message_id,
            on_turn=_on_turn,
            on_steer=_on_steer,
        )

    return router
