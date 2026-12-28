"""Step 5 tests covering multi-host SudoGate use cases, TelegramSudoApprover, and ops keyboards.

Responsibility:
    Exercises all multi-host sudo scenarios explicitly requested by the owner:
    - Single topic touching 3+ hosts (`cranberry`, `ct104`, `ct119`) via `ALLOW_TOPIC_ALL`.
    - Global auto-allow across multiple topics (`ALLOW_GLOBAL` / `/sudo global on`).
    - Hard `SudoPolicy.ASK_ALWAYS` override on sensitive hosts even when topic/global is on.
    - Instant revocation (`revoke(..., include_global=True)`) restoring prompts immediately.
    - `TelegramSudoApprover` UUID token resolution, expiry -> `EXPIRED`, post-grant revoke KB.
    - Telegram 64-byte `callback_data` budget validation for all ops keyboards.
"""

from __future__ import annotations

import asyncio
from typing import Final

import pytest
from aiogram.types import InlineKeyboardMarkup

from bot_core.application.sudo_cache import SudoDeniedError, SudoGate
from bot_core.domain.ops_enums import SudoApprovalDecision, SudoPolicy
from bot_core.domain.ops_ports import SudoApprovalRequest
from bot_core.lexicon.loader import LexiconRegistry
from bot_core.presentation.handlers.ops import format_sudo_status
from bot_core.presentation.keyboards.ops_kb import (
    sudo_approval_kb,
    sudo_panel_kb,
    sudo_revoke_kb,
)
from bot_core.presentation.sudo_approver import (
    SudoPromptTransport,
    TelegramSudoApprover,
)

_MAX_CALLBACK_BYTES: Final[int] = 64
_OWNER_CHAT: Final[int] = -100555
_TOPIC_DEPLOY: Final[int] = 10
_TOPIC_OTHER: Final[int] = 20
_ONE_PROMPT: Final[int] = 1
_TWO_PROMPTS: Final[int] = 2


class _QueuedApprover:
    """Deterministic `SudoApproverPort` returning a sequence of owner decisions."""

    def __init__(self, decisions: list[SudoApprovalDecision]) -> None:
        self._decisions = list(decisions)
        self.seen_hosts: list[str] = []

    async def request_approval(self, request: SudoApprovalRequest) -> SudoApprovalDecision:
        """Records host and pops next scripted decision."""
        self.seen_hosts.append(request.host_alias)
        return self._decisions.pop(0)


@pytest.mark.asyncio
async def test_sudo_gate_multi_host_topic_global_override_and_instant_revoke() -> None:
    """Verifies 3-host topic grant, global auto-allow, ASK_ALWAYS override, and instant revoke."""
    approver = _QueuedApprover(
        [
            SudoApprovalDecision.ALLOW_TOPIC_ALL,
            SudoApprovalDecision.ALLOW_ONCE,
            SudoApprovalDecision.DENY,
        ],
    )
    gate = SudoGate(approver=approver, ttl_sec=3600.0)

    # 1. Task in Topic 10 touches 3 hosts: owner grants ALLOW_TOPIC_ALL on cranberry ->
    #    ct104 and ct119 proceed with ZERO extra prompts!
    await gate.authorize(
        topic_id=_TOPIC_DEPLOY,
        host_alias="cranberry",
        command="pct list",
        policy=SudoPolicy.ASK_WITH_TTL,
    )
    await gate.authorize(
        topic_id=_TOPIC_DEPLOY,
        host_alias="ct104",
        command="systemctl reload postgresql",
        policy=SudoPolicy.ASK_WITH_TTL,
    )
    await gate.authorize(
        topic_id=_TOPIC_DEPLOY,
        host_alias="ct119",
        command="docker compose up -d",
        policy=SudoPolicy.ASK_WITH_TTL,
    )
    assert approver.seen_hosts == ["cranberry"]

    # 2. Sensitive host with ASK_ALWAYS ALWAYS prompts even when topic-wide + global are active
    gate.set_global_allow(enabled=True)
    await gate.authorize(
        topic_id=_TOPIC_OTHER,
        host_alias="ct109",
        command="nvidia-smi",
        policy=SudoPolicy.ASK_WITH_TTL,
    )
    assert len(approver.seen_hosts) == _ONE_PROMPT

    await gate.authorize(
        topic_id=_TOPIC_DEPLOY,
        host_alias="keenetic",
        command="ndmc -c 'system reboot'",
        policy=SudoPolicy.ASK_ALWAYS,
    )
    assert len(approver.seen_hosts) == _TWO_PROMPTS
    assert approver.seen_hosts[-1] == "keenetic"

    # 3. Instant revocation (topic + global) forces next sudo to prompt and respects DENY
    removed = gate.revoke(topic_id=_TOPIC_DEPLOY, include_global=True)
    assert removed >= _TWO_PROMPTS
    with pytest.raises(SudoDeniedError):
        await gate.authorize(
            topic_id=_TOPIC_DEPLOY,
            host_alias="ct104",
            command="rm -rf /tmp/test",
            policy=SudoPolicy.ASK_WITH_TTL,
        )


@pytest.mark.asyncio
async def test_telegram_sudo_approver_callback_resolution_and_expiry(
    test_lexicon: LexiconRegistry,
) -> None:
    """Verifies TelegramSudoApprover Future resolution, post-grant revoke KB, and expiry."""
    sent_cards: list[tuple[int, int, str, InlineKeyboardMarkup]] = []
    edited_cards: list[tuple[int, int, str, InlineKeyboardMarkup | None]] = []

    async def _send(chat_id: int, topic_id: int, text: str, kb: InlineKeyboardMarkup) -> int:
        sent_cards.append((chat_id, topic_id, text, kb))
        return len(sent_cards)

    async def _edit(
        chat_id: int,
        msg_id: int,
        text: str,
        kb: InlineKeyboardMarkup | None,
    ) -> None:
        edited_cards.append((chat_id, msg_id, text, kb))

    approver = TelegramSudoApprover(
        owner_chat_id=_OWNER_CHAT,
        transport=SudoPromptTransport(send_prompt=_send, edit_prompt=_edit),
        lexicon=test_lexicon.get("ru").ops,
    )

    # 1. Owner taps "All hosts in topic" -> resolves immediately and attaches revoke button
    req = SudoApprovalRequest(
        request_id="0123456789abcdef9999999999999999",
        topic_id=_TOPIC_DEPLOY,
        host_alias="ct104",
        command="systemctl restart postgresql",
        ttl_sec=5,
    )
    waiter = asyncio.create_task(approver.request_approval(req))
    await asyncio.sleep(0.01)
    assert approver.resolve_callback(request_token="0123456789abcdef", action_code="topic") is True
    assert approver.resolve_callback(request_token="0123456789abcdef", action_code="deny") is False
    decision = await waiter
    assert decision is SudoApprovalDecision.ALLOW_TOPIC_ALL
    assert edited_cards[-1][3] is not None

    # 2. Unanswered prompt expires cleanly -> EXPIRED with no revoke button
    req_exp = SudoApprovalRequest(
        request_id="fedcba98765432100000000000000000",
        topic_id=_TOPIC_DEPLOY,
        host_alias="ct119",
        command="apt upgrade -y",
        ttl_sec=1,
    )
    decision_exp = await approver.request_approval(req_exp)
    assert decision_exp is SudoApprovalDecision.EXPIRED
    assert edited_cards[-1][3] is None


def test_ops_keyboards_callback_data_under_64_bytes_and_status_format(
    test_lexicon: LexiconRegistry,
) -> None:
    """Verifies every callback_data fits Telegram's 64-byte limit and status renders cleanly."""
    ru_ops = test_lexicon.get("ru").ops
    en_ops = test_lexicon.get("en").ops
    gate = SudoGate(approver=_QueuedApprover([]))
    gate.grant_topic_all(topic_id=_TOPIC_DEPLOY)
    snap = gate.describe_grants(topic_id=_TOPIC_DEPLOY)

    for kb in (
        sudo_approval_kb(
            request_token="0123456789abcdef",
            host_alias="cranberry-proxmox",
            lexicon=ru_ops,
        ),
        sudo_revoke_kb(topic_id=_TOPIC_DEPLOY, lexicon=ru_ops),
        sudo_panel_kb(topic_id=_TOPIC_DEPLOY, snapshot=snap, lexicon=ru_ops),
    ):
        for row in kb.inline_keyboard:
            for btn in row:
                assert btn.callback_data is not None
                assert len(btn.callback_data.encode("utf-8")) <= _MAX_CALLBACK_BYTES

    status_ru = format_sudo_status(topic_id=_TOPIC_DEPLOY, snapshot=snap, lexicon=ru_ops)
    status_en = format_sudo_status(topic_id=_TOPIC_DEPLOY, snapshot=snap, lexicon=en_ops)
    assert ru_ops.sudo_state_topic_on in status_ru
    assert en_ops.sudo_state_topic_on in status_en
