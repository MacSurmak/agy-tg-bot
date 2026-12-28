"""Typed callback data schemas for button-first Antigravity Ops Telegram UI.

Responsibility:
    Defines compact `aiogram` `CallbackData` models (strictly under Telegram's
    64-byte `callback_data` limit) for:
    - Interactive sudo approval cards (`SudoDecisionCb`).
    - Workspace topic menu actions & live stop button (`OpsTopicCb`).
    - Control Panel navigation, host sudo policy toggles, and automation stops (`OpsPanelCb`).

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
    "OpsPanelCb",
    "OpsTopicCb",
    "SudoDecisionCb",
)


class SudoDecisionCb(CallbackData, prefix="sd"):
    """Callback payload for a pending `SudoApprovalRequest` prompt button.

    `req` is the first 16 hex chars of the request UUID (64-bit random token)
    and `act` is a compact decision code (`once`, `host`, `topic`, `deny`).
    """

    req: str
    act: str


class OpsTopicCb(CallbackData, prefix="ot"):
    """Callback payload for workspace topic menu & live-turn controls.

    Actions: `toggle_sudo`, `new`, `cancel`, `refresh`.
    """

    topic_id: int
    act: str


class OpsPanelCb(CallbackData, prefix="op"):
    """Callback payload for Control Panel screens (`home`, `hosts`, `host`, `host_sudo`, `autos`, `auto_stop`)."""

    act: str
    target: str
