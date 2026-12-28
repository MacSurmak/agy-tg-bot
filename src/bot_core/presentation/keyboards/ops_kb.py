"""Inline keyboards for Antigravity Ops sudo approvals and `/sudo` controls.

Responsibility:
    Builds pure `InlineKeyboardMarkup` keyboards using typed `OpsLexicon` labels:
    - Interactive multi-host `sudo=True` approval prompts (`sudo_approval_kb`):
      1-time, per-host (1h), all hosts in current topic (until revoked),
      global auto-allow, or deny.
    - `/sudo` control panel (`sudo_panel_kb`) with 1-tap toggle and instant
      revocation (`revoke`).

Invariants:
    - Pure functions with zero I/O or global state.
    - Every callback payload fits strictly under Telegram's 64-byte limit.

Dependencies:
    typing, aiogram.types, bot_core.application.sudo_cache,
    bot_core.lexicon.schema, bot_core.presentation.ops_callbacks.
"""

from __future__ import annotations

from typing import Final

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from bot_core.application.sudo_cache import SudoGrantSnapshot
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.ops_callbacks import SudoControlCb, SudoDecisionCb

__all__: Final[tuple[str, ...]] = (
    "sudo_approval_kb",
    "sudo_panel_kb",
    "sudo_revoke_kb",
)


def sudo_approval_kb(
    *,
    request_token: str,
    host_alias: str,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the multi-scope approval keyboard for one pending sudo request."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_once,
                    callback_data=SudoDecisionCb(req=request_token, act="once").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_host.format(host=host_alias),
                    callback_data=SudoDecisionCb(req=request_token, act="host").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_topic,
                    callback_data=SudoDecisionCb(req=request_token, act="topic").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_global,
                    callback_data=SudoDecisionCb(req=request_token, act="glob").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_deny,
                    callback_data=SudoDecisionCb(req=request_token, act="deny").pack(),
                ),
            ],
        ],
    )


def sudo_revoke_kb(*, topic_id: int, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds a compact 1-tap revoke button attached after granting sudo."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_revoke,
                    callback_data=SudoControlCb(topic_id=topic_id, act="revoke").pack(),
                ),
            ],
        ],
    )


def sudo_panel_kb(
    *,
    topic_id: int,
    snapshot: SudoGrantSnapshot,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the `/sudo` interactive status and toggle keyboard."""
    topic_btn = InlineKeyboardButton(
        text=lexicon.btn_panel_topic_off
        if snapshot.topic_all_hosts
        else lexicon.btn_panel_topic_on,
        callback_data=SudoControlCb(
            topic_id=topic_id,
            act="revoke" if snapshot.topic_all_hosts else "topic_on",
        ).pack(),
    )
    global_btn = InlineKeyboardButton(
        text=lexicon.btn_panel_global_off
        if snapshot.global_allow
        else lexicon.btn_panel_global_on,
        callback_data=SudoControlCb(
            topic_id=topic_id,
            act="glob_off" if snapshot.global_allow else "glob_on",
        ).pack(),
    )
    revoke_btn = InlineKeyboardButton(
        text=lexicon.btn_panel_revoke_all,
        callback_data=SudoControlCb(topic_id=topic_id, act="revoke_all").pack(),
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [topic_btn],
            [global_btn],
            [revoke_btn],
        ],
    )
