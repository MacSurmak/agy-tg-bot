"""Inline keyboards for button-first Antigravity Ops Control Panel, topic menu, and sudo.

Responsibility:
    Builds pure `InlineKeyboardMarkup` keyboards using typed `OpsLexicon` labels:
    - Control Panel (`control_panel_kb`, `hosts_list_kb`, `host_card_kb`,
      `automations_panel_kb`) for managing host sudo policies and automations.
    - Workspace topic menu (`topic_menu_kb`) with 1-tap carte-blanche toggle and
      new-session reset, plus live turn stop (`live_progress_kb`).
    - Interactive sudo approval (`sudo_approval_kb`) with 4 clean buttons
      (1-time, deny, this host, all hosts carte-blanche) or 2 buttons on
      `ASK_ALWAYS` hosts, plus 1-tap post-grant revoke (`sudo_revoke_kb`).

Invariants:
    - Pure functions with zero I/O or global state.
    - Every callback payload fits strictly under Telegram's 64-byte limit.

Dependencies:
    typing, aiogram.types, bot_core.application.sudo_cache,
    bot_core.domain.ops_enums, bot_core.lexicon.schema,
    bot_core.presentation.ops_callbacks.
"""

from __future__ import annotations

from typing import Final

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from bot_core.application.sudo_cache import SudoGrantSnapshot
from bot_core.domain.ops_enums import SudoPolicy
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.ops_callbacks import (
    OpsPanelCb,
    OpsTopicCb,
    SudoDecisionCb,
)

__all__: Final[tuple[str, ...]] = (
    "automations_panel_kb",
    "control_panel_kb",
    "host_card_kb",
    "hosts_list_kb",
    "live_progress_kb",
    "policy_label",
    "sudo_approval_kb",
    "sudo_revoke_kb",
    "topic_menu_kb",
)

_HOST_COLS: Final[int] = 2


def policy_label(policy: SudoPolicy, lexicon: OpsLexicon) -> str:
    """Returns the localized badge for a host's `SudoPolicy`."""
    if policy is SudoPolicy.AUTO_ALLOW:
        return lexicon.policy_auto
    if policy is SudoPolicy.ASK_ALWAYS:
        return lexicon.policy_always
    return lexicon.policy_ask


def control_panel_kb(*, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the main Control Panel keyboard (General / DM)."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_new_topic,
                    callback_data=OpsPanelCb(act="new_topic", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_hosts,
                    callback_data=OpsPanelCb(act="hosts", target="").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_cp_automations,
                    callback_data=OpsPanelCb(act="autos", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_refresh,
                    callback_data=OpsPanelCb(act="home", target="").pack(),
                ),
            ],
        ],
    )


def hosts_list_kb(
    *,
    hosts: tuple[tuple[str, SudoPolicy], ...],
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds a 2-column host picker with sudo policy badges and Back button."""
    rows: list[list[InlineKeyboardButton]] = []
    current_row: list[InlineKeyboardButton] = []
    for alias, pol in hosts:
        badge = policy_label(pol, lexicon).split(" ", 1)[0]
        current_row.append(
            InlineKeyboardButton(
                text=f"{badge} {alias}",
                callback_data=OpsPanelCb(act="host", target=alias).pack(),
            ),
        )
        if len(current_row) == _HOST_COLS:
            rows.append(current_row)
            current_row = []
    if current_row:
        rows.append(current_row)
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_cp,
                callback_data=OpsPanelCb(act="home", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def host_card_kb(
    *,
    host_alias: str,
    policy: SudoPolicy,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the single-host card with a 1-tap sudo policy cycle button."""
    pol_text = policy_label(policy, lexicon)
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_host_sudo_cycle.format(policy=pol_text),
                    callback_data=OpsPanelCb(act="host_sudo", target=host_alias).pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_back_hosts,
                    callback_data=OpsPanelCb(act="hosts", target="").pack(),
                ),
            ],
        ],
    )


def automations_panel_kb(
    *,
    items: tuple[tuple[int, str], ...],
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the active automations list with 1-tap stop buttons."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=f"⏹ {name}",
                callback_data=OpsPanelCb(act="auto_stop", target=str(auto_id)).pack(),
            ),
        ]
        for auto_id, name in items
    ]
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_cp,
                callback_data=OpsPanelCb(act="home", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def topic_menu_kb(
    *,
    topic_id: int,
    snapshot: SudoGrantSnapshot,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the compact workspace topic menu card (zero slash commands)."""
    sudo_btn_text = (
        lexicon.btn_topic_sudo_on if snapshot.has_any_grant else lexicon.btn_topic_sudo_off
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_topic_new_session,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="new").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_cp_hosts,
                    callback_data=OpsPanelCb(act="hosts", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=sudo_btn_text,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="toggle_sudo").pack(),
                ),
            ],
        ],
    )


def live_progress_kb(*, topic_id: int, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the single Stop button attached to a live turn progress message."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_topic_stop_turn,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="cancel").pack(),
                ),
            ],
        ],
    )


def sudo_approval_kb(
    *,
    request_token: str,
    host_alias: str,
    lexicon: OpsLexicon,
    allow_persistent: bool = True,
) -> InlineKeyboardMarkup:
    """Builds the clean 2-row sudo prompt keyboard (or 1-row on ASK_ALWAYS hosts)."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=lexicon.btn_sudo_once,
                callback_data=SudoDecisionCb(req=request_token, act="once").pack(),
            ),
            InlineKeyboardButton(
                text=lexicon.btn_sudo_deny,
                callback_data=SudoDecisionCb(req=request_token, act="deny").pack(),
            ),
        ],
    ]
    if allow_persistent:
        rows.append(
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_host.format(host=host_alias),
                    callback_data=SudoDecisionCb(req=request_token, act="host").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_topic,
                    callback_data=SudoDecisionCb(req=request_token, act="topic").pack(),
                ),
            ],
        )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def sudo_revoke_kb(*, topic_id: int, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds a compact 1-tap revoke button attached after a persistent sudo grant."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_revoke,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="toggle_sudo").pack(),
                ),
            ],
        ],
    )
