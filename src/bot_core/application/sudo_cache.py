"""TTL-scoped sudo authorization cache and bidi/control-char display sanitizer.

Responsibility:
    Manages owner-approved sudo grants per `(topic_id, host_alias)` so heavy
    deploy sessions do not spam 500+ approval cards while still allowing instant
    denial or revocation at any time. Also sanitizes invisible Unicode/bidi
    control characters before rendering a command for owner approval.

Invariants:
    - Zero command regexes, zero allowlists/denylists (`tarides/sudo-proxy` G1).
    - Every approval request receives a unique UUID and strict expiry window.
    - Bidi/control characters (Cf/Cc except tab/newline) are visibly escaped so
      an attacker cannot visually spoof a command shown in Telegram.

Dependencies:
    time, unicodedata, uuid, collections.abc, typing, bot_core.domain.ops_enums,
    bot_core.domain.ops_ports.
"""

from __future__ import annotations

import time
import unicodedata
import uuid
from collections.abc import Callable
from typing import Final

from bot_core.domain.ops_enums import SudoApprovalDecision, SudoPolicy
from bot_core.domain.ops_ports import SudoApprovalRequest, SudoApproverPort

__all__: Final[tuple[str, ...]] = (
    "SudoDeniedError",
    "SudoGate",
    "sanitize_display_command",
)


class SudoDeniedError(PermissionError):
    """Raised when the owner denies or lets a sudo approval request expire."""


def sanitize_display_command(command: str) -> str:
    """Escapes invisible Unicode format/bidi and control chars for safe review."""
    out: list[str] = []
    for ch in command:
        if ch in ("\n", "\t"):
            out.append(ch)
            continue
        category = unicodedata.category(ch)
        if category in ("Cf", "Cc", "Cs"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


class SudoGate:
    """Enforces host sudo policy with optional per-(topic, host) TTL grant cache."""

    def __init__(
        self,
        *,
        approver: SudoApproverPort,
        ttl_sec: float = 900.0,
        approval_wait_sec: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initializes the gate with an approval UI adapter and TTL parameters."""
        if ttl_sec <= 0.0:
            msg = "ttl_sec must be positive"
            raise ValueError(msg)
        if approval_wait_sec <= 0:
            msg = "approval_wait_sec must be positive"
            raise ValueError(msg)
        self._approver = approver
        self._ttl_sec = ttl_sec
        self._approval_wait_sec = approval_wait_sec
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._grants: dict[tuple[int, str], float] = {}

    def has_active_grant(self, *, topic_id: int, host_alias: str) -> bool:
        """Returns True if an unexpired TTL grant exists for `(topic_id, host_alias)`."""
        key = (topic_id, host_alias)
        expires_at = self._grants.get(key)
        if expires_at is None:
            return False
        if self._clock() >= expires_at:
            self._grants.pop(key, None)
            return False
        return True

    def revoke(self, *, topic_id: int, host_alias: str | None = None) -> int:
        """Revokes active sudo TTL grants for a topic (or single host in that topic)."""
        if host_alias is not None:
            removed = self._grants.pop((topic_id, host_alias), None)
            return 1 if removed is not None else 0
        keys = [key for key in self._grants if key[0] == topic_id]
        for key in keys:
            self._grants.pop(key, None)
        return len(keys)

    async def authorize(
        self,
        *,
        topic_id: int,
        host_alias: str,
        command: str,
        policy: SudoPolicy,
    ) -> None:
        """Ensures owner authorization for a `sudo=True` operation or raises SudoDeniedError."""
        if policy is SudoPolicy.ASK_WITH_TTL and self.has_active_grant(
            topic_id=topic_id,
            host_alias=host_alias,
        ):
            return

        request = SudoApprovalRequest(
            request_id=uuid.uuid4().hex,
            topic_id=topic_id,
            host_alias=host_alias,
            command=sanitize_display_command(command),
            ttl_sec=self._approval_wait_sec,
        )
        decision = await self._approver.request_approval(request)
        if decision is SudoApprovalDecision.ALLOW_ONCE:
            return
        if decision is SudoApprovalDecision.ALLOW_TTL:
            self._grants[(topic_id, host_alias)] = self._clock() + self._ttl_sec
            return

        reason = "expired" if decision is SudoApprovalDecision.EXPIRED else "denied by owner"
        msg = f"sudo on '{host_alias}' {reason}"
        raise SudoDeniedError(msg)
