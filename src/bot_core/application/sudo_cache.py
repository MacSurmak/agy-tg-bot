"""Multi-host topic carte-blanche and per-host sudo authorization gate with bidi protection.

Responsibility:
    Enforces owner authorization for `sudo=True` operations with minimal UI
    friction and an instant kill switch in the topic menu:
    - `SudoPolicy.AUTO_ALLOW` (per-host DB setting): executes immediately with
      zero prompts.
    - `SudoPolicy.ASK_WITH_TTL` (default): checks topic carte-blanche
      (`ALLOW_TOPIC_ALL`) or per-host topic grant (`ALLOW_HOST`); prompts the
      owner otherwise.
    - `SudoPolicy.ASK_ALWAYS` (hard per-host safety lock): ALWAYS prompts for
      a one-time confirmation even when topic carte-blanche is enabled.
    - Sanitizes invisible Unicode/bidi control characters before display.

Invariants:
    - Zero command regexes, zero allowlists/denylists (`tarides/sudo-proxy` G1).
    - Every interactive prompt receives a unique UUID and strict expiry window.
    - Zero `Any`/`object`, all DTOs `frozen=True`.

Dependencies:
    dataclasses, time, unicodedata, uuid, collections.abc, typing,
    bot_core.domain.ops_enums, bot_core.domain.ops_ports.
"""

from __future__ import annotations

import time
import unicodedata
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from bot_core.domain.ops_enums import SudoApprovalDecision, SudoPolicy
from bot_core.domain.ops_ports import SudoApprovalRequest, SudoApproverPort

__all__: Final[tuple[str, ...]] = (
    "SudoDeniedError",
    "SudoGate",
    "SudoGrantSnapshot",
    "sanitize_display_command",
)


class SudoDeniedError(PermissionError):
    """Raised when the owner denies or lets a sudo approval request expire."""


@dataclass(frozen=True, slots=True)
class SudoGrantSnapshot:
    """Immutable view of active sudo grants for a topic."""

    topic_carte_blanche: bool
    active_host_aliases: tuple[str, ...]

    @property
    def has_any_grant(self) -> bool:
        """Returns True if carte-blanche or any per-host grant is active in the topic."""
        return self.topic_carte_blanche or bool(self.active_host_aliases)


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
    """Enforces host sudo policy with topic carte-blanche and per-host grants."""

    def __init__(
        self,
        *,
        approver: SudoApproverPort,
        ttl_sec: float | None = None,
        approval_wait_sec: int = 60,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initializes the gate with an approval UI adapter and optional per-host TTL."""
        if ttl_sec is not None and ttl_sec <= 0.0:
            msg = "ttl_sec must be positive when provided"
            raise ValueError(msg)
        if approval_wait_sec <= 0:
            msg = "approval_wait_sec must be positive"
            raise ValueError(msg)
        self._approver = approver
        self._ttl_sec = ttl_sec
        self._approval_wait_sec = approval_wait_sec
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._host_grants: dict[tuple[int, str], float | None] = {}
        self._topic_carte_blanche: set[int] = set()

    def _prune_expired(self) -> None:
        """Removes expired per-host TTL grants if an explicit TTL is configured."""
        now = self._clock()
        expired = [k for k, exp in self._host_grants.items() if exp is not None and now >= exp]
        for key in expired:
            self._host_grants.pop(key, None)

    def has_active_grant(self, *, topic_id: int, host_alias: str) -> bool:
        """Returns True if topic carte-blanche or an active per-host grant covers the target."""
        if topic_id in self._topic_carte_blanche:
            return True
        key = (topic_id, host_alias)
        if key not in self._host_grants:
            return False
        expires_at = self._host_grants[key]
        if expires_at is not None and self._clock() >= expires_at:
            self._host_grants.pop(key, None)
            return False
        return True

    def set_topic_carte_blanche(self, *, topic_id: int, enabled: bool) -> None:
        """Enables or disables topic-wide carte-blanche across all non-ASK_ALWAYS hosts."""
        if enabled:
            self._topic_carte_blanche.add(topic_id)
        else:
            self.revoke(topic_id=topic_id)

    def describe_grants(self, *, topic_id: int) -> SudoGrantSnapshot:
        """Returns an immutable snapshot of active sudo grants for `topic_id`."""
        self._prune_expired()
        hosts = tuple(
            sorted(alias for tid, alias in self._host_grants if tid == topic_id),
        )
        return SudoGrantSnapshot(
            topic_carte_blanche=topic_id in self._topic_carte_blanche,
            active_host_aliases=hosts,
        )

    def revoke(self, *, topic_id: int, host_alias: str | None = None) -> int:
        """Revokes sudo grants for a single host or the entire topic."""
        removed = 0
        if host_alias is not None:
            if self._host_grants.pop((topic_id, host_alias), None) is not None:
                removed += 1
            return removed

        if topic_id in self._topic_carte_blanche:
            self._topic_carte_blanche.discard(topic_id)
            removed += 1
        keys = [key for key in self._host_grants if key[0] == topic_id]
        for key in keys:
            self._host_grants.pop(key, None)
            removed += 1
        return removed

    async def authorize(
        self,
        *,
        topic_id: int,
        host_alias: str,
        command: str,
        policy: SudoPolicy,
    ) -> None:
        """Ensures owner authorization for a `sudo=True` operation or raises SudoDeniedError."""
        if policy is SudoPolicy.AUTO_ALLOW:
            return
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
            allow_persistent=policy is not SudoPolicy.ASK_ALWAYS,
        )
        decision = await self._approver.request_approval(request)
        if decision is SudoApprovalDecision.ALLOW_ONCE:
            return
        if decision is SudoApprovalDecision.ALLOW_HOST:
            expires_at = None if self._ttl_sec is None else self._clock() + self._ttl_sec
            self._host_grants[(topic_id, host_alias)] = expires_at
            return
        if decision is SudoApprovalDecision.ALLOW_TOPIC_ALL:
            self._topic_carte_blanche.add(topic_id)
            return

        reason = "expired" if decision is SudoApprovalDecision.EXPIRED else "denied by owner"
        msg = f"sudo on '{host_alias}' {reason}"
        raise SudoDeniedError(msg)
