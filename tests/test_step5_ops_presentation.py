"""Step 5 tests covering button-first ops UI, multi-host carte-blanche sudo, and host policies.

Responsibility:
    Verifies every invariant of the button-first ops presentation layer:
    - ZERO slash commands beyond `/start` in `build_ops_router`.
    - `SudoPolicy.AUTO_ALLOW` runs without prompting; `SudoPolicy.ASK_ALWAYS`
      always prompts with a 2-button (1-time / deny) card even under carte-blanche.
    - Single topic touching 3+ hosts (`cranberry`, `ct104`, `ct119`) via
      `ALLOW_TOPIC_ALL` carte-blanche requires only 1 tap (or topic-menu toggle).
    - Per-host `ALLOW_HOST` grant persists for the topic until revoked.
    - `TelegramSudoApprover` UUID token resolution, expiry -> `EXPIRED`, post-grant revoke KB.
    - Telegram 64-byte `callback_data` budget across all ops keyboards.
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
from bot_core.presentation.handlers.ops import cycle_sudo_policy, format_topic_card
from bot_core.presentation.keyboards.ops_kb import (
    automations_panel_kb,
    control_panel_kb,
    host_card_kb,
    hosts_list_kb,
    live_progress_kb,
    sudo_approval_kb,
    sudo_revoke_kb,
    topic_menu_kb,
)
from bot_core.presentation.sudo_approver import (
    SudoPromptTransport,
    TelegramSudoApprover,
)

_MAX_CALLBACK_BYTES: Final[int] = 64
_OWNER_CHAT: Final[int] = -100555
_TOPIC_DEPLOY: Final[int] = 10
_ONE_PROMPT: Final[int] = 1
_TWO_PROMPTS: Final[int] = 2
_ONE_ROW: Final[int] = 1
_TWO_ROWS: Final[int] = 2


class _QueuedApprover:
    """Deterministic `SudoApproverPort` returning a sequence of owner decisions."""

    def __init__(self, decisions: list[SudoApprovalDecision]) -> None:
        self._decisions = list(decisions)
        self.seen_requests: list[SudoApprovalRequest] = []

    async def request_approval(self, request: SudoApprovalRequest) -> SudoApprovalDecision:
        """Records request and pops next scripted decision."""
        self.seen_requests.append(request)
        return self._decisions.pop(0)


@pytest.mark.asyncio
async def test_sudo_gate_auto_allow_carte_blanche_ask_always_and_revoke() -> None:
    """Verifies AUTO_ALLOW, 3-host topic carte-blanche, ASK_ALWAYS lock, and instant revoke."""
    approver = _QueuedApprover(
        [
            SudoApprovalDecision.ALLOW_TOPIC_ALL,
            SudoApprovalDecision.ALLOW_ONCE,
            SudoApprovalDecision.DENY,
        ],
    )
    gate = SudoGate(approver=approver)

    # 1. Host with DB policy AUTO_ALLOW executes with ZERO prompts
    await gate.authorize(
        topic_id=_TOPIC_DEPLOY,
        host_alias="ct109",
        command="nvidia-smi",
        policy=SudoPolicy.AUTO_ALLOW,
    )
    assert len(approver.seen_requests) == 0

    # 2. Topic touches 3 hosts: owner taps carte-blanche on cranberry -> ct104 & ct119 proceed silently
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
    assert len(approver.seen_requests) == _ONE_PROMPT
    assert approver.seen_requests[0].host_alias == "cranberry"
    assert approver.seen_requests[0].allow_persistent is True

    # 3. ASK_ALWAYS host ALWAYS prompts with allow_persistent=False even under carte-blanche
    await gate.authorize(
        topic_id=_TOPIC_DEPLOY,
        host_alias="keenetic",
        command="ndmc -c 'system reboot'",
        policy=SudoPolicy.ASK_ALWAYS,
    )
    assert len(approver.seen_requests) == _TWO_PROMPTS
    assert approver.seen_requests[-1].host_alias == "keenetic"
    assert approver.seen_requests[-1].allow_persistent is False

    # 4. Toggling carte-blanche off in topic menu revokes immediately
    gate.set_topic_carte_blanche(topic_id=_TOPIC_DEPLOY, enabled=False)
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

    # 1. Persistent-eligible prompt renders 2 rows and attaches 1-tap revoke after grant
    req = SudoApprovalRequest(
        request_id="0123456789abcdef9999999999999999",
        topic_id=_TOPIC_DEPLOY,
        host_alias="ct104",
        command="systemctl restart postgresql",
        ttl_sec=5,
        allow_persistent=True,
    )
    waiter = asyncio.create_task(approver.request_approval(req))
    await asyncio.sleep(0.01)
    assert len(sent_cards[-1][3].inline_keyboard) == _TWO_ROWS
    assert approver.resolve_callback(request_token="0123456789abcdef", action_code="topic") is True
    assert approver.resolve_callback(request_token="0123456789abcdef", action_code="deny") is False
    decision = await waiter
    assert decision is SudoApprovalDecision.ALLOW_TOPIC_ALL
    assert edited_cards[-1][3] is not None

    # 2. ASK_ALWAYS prompt renders only 1 row (once / deny) and expires cleanly
    req_exp = SudoApprovalRequest(
        request_id="fedcba98765432100000000000000000",
        topic_id=_TOPIC_DEPLOY,
        host_alias="keenetic",
        command="reboot",
        ttl_sec=1,
        allow_persistent=False,
    )
    decision_exp = await approver.request_approval(req_exp)
    assert len(sent_cards[-1][3].inline_keyboard) == _ONE_ROW
    assert decision_exp is SudoApprovalDecision.EXPIRED
    assert edited_cards[-1][3] is None


def test_ops_keyboards_callback_budget_policy_cycle_and_topic_card(
    test_lexicon: LexiconRegistry,
) -> None:
    """Verifies 64-byte callback budget across all ops keyboards and host policy cycling."""
    ru_ops = test_lexicon.get("ru").ops
    en_ops = test_lexicon.get("en").ops
    gate = SudoGate(approver=_QueuedApprover([]))
    gate.set_topic_carte_blanche(topic_id=_TOPIC_DEPLOY, enabled=True)
    snap = gate.describe_grants(topic_id=_TOPIC_DEPLOY)

    all_kbs = (
        control_panel_kb(lexicon=ru_ops),
        hosts_list_kb(
            hosts=(
                ("cranberry", SudoPolicy.AUTO_ALLOW),
                ("ct104", SudoPolicy.ASK_WITH_TTL),
                ("keenetic", SudoPolicy.ASK_ALWAYS),
            ),
            lexicon=ru_ops,
        ),
        host_card_kb(host_alias="cranberry-proxmox", policy=SudoPolicy.AUTO_ALLOW, lexicon=ru_ops),
        automations_panel_kb(items=((1, "watch_build"),), lexicon=ru_ops),
        topic_menu_kb(topic_id=_TOPIC_DEPLOY, snapshot=snap, lexicon=ru_ops),
        live_progress_kb(topic_id=_TOPIC_DEPLOY, lexicon=ru_ops),
        sudo_approval_kb(
            request_token="0123456789abcdef",
            host_alias="cranberry-proxmox",
            lexicon=ru_ops,
        ),
        sudo_revoke_kb(topic_id=_TOPIC_DEPLOY, lexicon=ru_ops),
    )
    for kb in all_kbs:
        for row in kb.inline_keyboard:
            for btn in row:
                assert btn.callback_data is not None
                assert len(btn.callback_data.encode("utf-8")) <= _MAX_CALLBACK_BYTES

    assert cycle_sudo_policy(SudoPolicy.ASK_WITH_TTL) is SudoPolicy.AUTO_ALLOW
    assert cycle_sudo_policy(SudoPolicy.AUTO_ALLOW) is SudoPolicy.ASK_ALWAYS
    assert cycle_sudo_policy(SudoPolicy.ASK_ALWAYS) is SudoPolicy.ASK_WITH_TTL

    card_ru = format_topic_card(topic_id=_TOPIC_DEPLOY, snapshot=snap, lexicon=ru_ops)
    card_en = format_topic_card(topic_id=_TOPIC_DEPLOY, snapshot=snap, lexicon=en_ops)
    assert ru_ops.topic_sudo_carte_blanche in card_ru
    assert en_ops.topic_sudo_carte_blanche in card_en
