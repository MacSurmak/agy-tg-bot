"""Interactive Telegram `SudoApproverPort` adapter with UUID tokens and TTL expiry.

Responsibility:
    Bridges `SudoGate.authorize()` to Telegram inline buttons:
    - Renders the sanitized command (`html.escape`) with `sudo_approval_kb` into
      the active topic via an injectable `SudoPromptTransport`.
    - Awaits an `asyncio.Future[SudoApprovalDecision]` with strict `ttl_sec`
      timeout, returning `SudoApprovalDecision.EXPIRED` if the owner does not
      respond in time.
    - Resolves pending futures deterministically when `resolve_callback()` is
      invoked from the Telegram callback handler, updating the card text to
      reflect the final decision (with a 1-tap revoke button when a persistent
      grant was issued).

Invariants:
    - Zero `Any`/`object`, zero `nonlocal`, zero global mutable state.
    - Every pending request is cleaned up in `finally` to prevent Future leaks.
    - Unknown or already-resolved tokens return `False` cleanly.

Dependencies:
    asyncio, collections.abc, dataclasses, html, typing, aiogram.types,
    bot_core.domain.ops_enums, bot_core.domain.ops_ports,
    bot_core.lexicon.schema, bot_core.presentation.keyboards.ops_kb.
"""

from __future__ import annotations

import asyncio
import html
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final

from aiogram.types import InlineKeyboardMarkup

from bot_core.domain.ops_enums import SudoApprovalDecision
from bot_core.domain.ops_ports import SudoApprovalRequest
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.keyboards.ops_kb import sudo_approval_kb, sudo_revoke_kb

__all__: Final[tuple[str, ...]] = (
    "SudoPromptTransport",
    "TelegramSudoApprover",
    "decode_sudo_action",
)

_TOKEN_LEN: Final[int] = 16


@dataclass(frozen=True, slots=True)
class SudoPromptTransport:
    """Injectable Telegram send/edit callbacks decoupled from `aiogram.Bot`."""

    send_prompt: Callable[[int, int, str, InlineKeyboardMarkup], Awaitable[int]]
    edit_prompt: Callable[[int, int, str, InlineKeyboardMarkup | None], Awaitable[None]]


def decode_sudo_action(code: str) -> SudoApprovalDecision | None:
    """Maps a compact callback action code to `SudoApprovalDecision`."""
    match code:
        case "once":
            return SudoApprovalDecision.ALLOW_ONCE
        case "host":
            return SudoApprovalDecision.ALLOW_HOST
        case "topic":
            return SudoApprovalDecision.ALLOW_TOPIC_ALL
        case "glob":
            return SudoApprovalDecision.ALLOW_GLOBAL
        case "deny":
            return SudoApprovalDecision.DENY
        case _:
            return None


def _decision_label(decision: SudoApprovalDecision, lexicon: OpsLexicon) -> str:
    """Returns the localized label for a resolved `SudoApprovalDecision`."""
    labels: dict[SudoApprovalDecision, str] = {
        SudoApprovalDecision.ALLOW_ONCE: lexicon.sudo_decision_once,
        SudoApprovalDecision.ALLOW_HOST: lexicon.sudo_decision_host,
        SudoApprovalDecision.ALLOW_TOPIC_ALL: lexicon.sudo_decision_topic,
        SudoApprovalDecision.ALLOW_GLOBAL: lexicon.sudo_decision_global,
        SudoApprovalDecision.DENY: lexicon.sudo_decision_deny,
        SudoApprovalDecision.EXPIRED: lexicon.sudo_decision_expired,
    }
    return labels[decision]


class _PendingPrompt:
    """Internal record for one in-flight sudo approval Future."""

    __slots__ = ("chat_id", "future", "host_alias", "message_id", "topic_id")

    def __init__(
        self,
        *,
        chat_id: int,
        topic_id: int,
        host_alias: str,
        message_id: int,
        future: asyncio.Future[SudoApprovalDecision],
    ) -> None:
        self.chat_id = chat_id
        self.topic_id = topic_id
        self.host_alias = host_alias
        self.message_id = message_id
        self.future = future


class TelegramSudoApprover:
    """Implements `SudoApproverPort` over Telegram inline buttons with strict expiry."""

    def __init__(
        self,
        *,
        owner_chat_id: int,
        transport: SudoPromptTransport,
        lexicon: OpsLexicon,
    ) -> None:
        """Initializes approver bound to the owner's supergroup/chat ID."""
        self._owner_chat_id = owner_chat_id
        self._transport = transport
        self._lexicon = lexicon
        self._pending: dict[str, _PendingPrompt] = {}

    async def request_approval(
        self,
        request: SudoApprovalRequest,
    ) -> SudoApprovalDecision:
        """Sends an approval card to `request.topic_id` and waits up to `request.ttl_sec`."""
        token = request.request_id[:_TOKEN_LEN]
        host_esc = html.escape(request.host_alias)
        cmd_esc = html.escape(request.command)
        text = self._lexicon.sudo_prompt.format(
            host=host_esc,
            command=cmd_esc,
            ttl_sec=request.ttl_sec,
        ).strip()
        kb = sudo_approval_kb(
            request_token=token,
            host_alias=request.host_alias,
            lexicon=self._lexicon,
        )
        msg_id = await self._transport.send_prompt(
            self._owner_chat_id,
            request.topic_id,
            text,
            kb,
        )

        loop = asyncio.get_running_loop()
        future: asyncio.Future[SudoApprovalDecision] = loop.create_future()
        self._pending[token] = _PendingPrompt(
            chat_id=self._owner_chat_id,
            topic_id=request.topic_id,
            host_alias=request.host_alias,
            message_id=msg_id,
            future=future,
        )
        try:
            decision = await asyncio.wait_for(future, timeout=float(request.ttl_sec))
        except TimeoutError:
            decision = SudoApprovalDecision.EXPIRED
        finally:
            self._pending.pop(token, None)

        label = _decision_label(decision, self._lexicon)
        final_text = f"{label} · <code>{host_esc}</code>\n<pre>{cmd_esc}</pre>"
        post_kb = (
            sudo_revoke_kb(topic_id=request.topic_id, lexicon=self._lexicon)
            if decision
            in (
                SudoApprovalDecision.ALLOW_HOST,
                SudoApprovalDecision.ALLOW_TOPIC_ALL,
                SudoApprovalDecision.ALLOW_GLOBAL,
            )
            else None
        )
        await self._transport.edit_prompt(self._owner_chat_id, msg_id, final_text, post_kb)
        return decision

    def resolve_callback(self, *, request_token: str, action_code: str) -> bool:
        """Resolves a pending approval Future from a Telegram callback button press."""
        decision = decode_sudo_action(action_code)
        if decision is None:
            return False
        pending = self._pending.get(request_token)
        if pending is None or pending.future.done():
            return False
        pending.future.set_result(decision)
        return True
