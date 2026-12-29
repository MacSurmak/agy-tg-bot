"""Typed callback data schemas for button-first Antigravity Ops Telegram UI.

Responsibility:
    Defines compact `aiogram` `CallbackData` models (strictly under Telegram's
    64-byte `callback_data` limit) for:
    - Interactive sudo approval cards (`SudoDecisionCb`).
    - Workspace topic menu actions & parameterized topic actions (`OpsTopicCb`, `OpsTopicArgCb`).
    - Control Panel navigation (`OpsPanelCb`).
    - Google Accounts & OAuth hub (`OpsAccountCb`).
    - Hosts, SSH identities, and batch import (`OpsHostCb`).
    - Settings and 2-level default model picker (`OpsSettingCb`).

Invariants:
    - All prefixes are 2 characters to leave maximum budget for tokens/aliases.
    - Zero slash commands beyond `/start`: all ops controls flow through these callbacks.
    - Zero `Any`/`object`.

Dependencies:
    typing, aiogram.filters.callback_data.
"""

from __future__ import annotations

from typing import Final

from aiogram.filters.callback_data import CallbackData

__all__: Final[tuple[str, ...]] = (
    "OpsAccountCb",
    "OpsHostCb",
    "OpsPanelCb",
    "OpsSettingCb",
    "OpsTopicArgCb",
    "OpsTopicCb",
    "SudoDecisionCb",
)


class SudoDecisionCb(CallbackData, prefix="sd"):
    """Callback payload for a pending `SudoApprovalRequest` prompt button."""

    req: str
    act: str


class OpsTopicCb(CallbackData, prefix="ot"):
    """Callback payload for workspace topic menu & live-turn controls."""

    topic_id: int
    act: str


class OpsTopicArgCb(CallbackData, prefix="ta"):
    """Callback payload for parameterized workspace topic actions (model, account, session)."""

    topic_id: int
    act: str
    arg: str


class OpsPanelCb(CallbackData, prefix="op"):
    """Callback payload for Control Panel screens and automation controls."""

    act: str
    target: str


class OpsAccountCb(CallbackData, prefix="oa"):
    """Callback payload for Google Accounts & OAuth hub actions."""

    act: str
    target: str


class OpsHostCb(CallbackData, prefix="oh"):
    """Callback payload for Hosts, SSH identities, and batch import actions."""

    act: str
    target: str


class OpsSettingCb(CallbackData, prefix="os"):
    """Callback payload for Settings, language, and 2-level default model picker."""

    act: str
    target: str
