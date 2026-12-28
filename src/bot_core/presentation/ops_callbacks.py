"""Typed callback data schemas for Antigravity Ops Telegram interactions.

Responsibility:
    Defines compact `aiogram` `CallbackData` models (strictly under Telegram's
    64-byte `callback_data` limit) for interactive sudo approval cards and
    `/sudo` management panels.

Invariants:
    - All prefixes are 2 characters to leave maximum budget for UUID tokens.
    - Zero `Any`/`object`.

Dependencies:
    typing, aiogram.filters.callback_data.
"""

from __future__ import annotations

from typing import Final

from aiogram.filters.callback_data import CallbackData

__all__: Final[tuple[str, ...]] = (
    "SudoControlCb",
    "SudoDecisionCb",
)


class SudoDecisionCb(CallbackData, prefix="sd"):
    """Callback payload for a pending `SudoApprovalRequest` prompt button.

    `req` is the first 16 hex chars of the request UUID (64-bit random token)
    and `act` is a compact decision code (`once`, `host`, `topic`, `glob`, `deny`).
    """

    req: str
    act: str


class SudoControlCb(CallbackData, prefix="sc"):
    """Callback payload for `/sudo` panel controls (`topic_on`, `glob_on`, `glob_off`, `revoke`)."""

    topic_id: int
    act: str
