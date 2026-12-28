"""Unit tests for Step 3: SudoGate (TTL/deny/bidi) and pure remote_ops_helpers."""

from __future__ import annotations

import pytest

from bot_core.application.remote_ops_helpers import (
    FileEditError,
    apply_exact_edit,
    build_remote_bash_command,
    cap_output,
    slice_lines,
)
from bot_core.application.sudo_cache import (
    SudoDeniedError,
    SudoGate,
    sanitize_display_command,
)
from bot_core.domain.ops_enums import SudoApprovalDecision, SudoPolicy
from bot_core.domain.ops_ports import SudoApprovalRequest


class _FakeApprover:
    """Deterministic fake approver returning a scripted sequence of decisions."""

    def __init__(self, decisions: list[SudoApprovalDecision]) -> None:
        self._decisions = list(decisions)
        self.requests: list[SudoApprovalRequest] = []

    async def request_approval(
        self,
        request: SudoApprovalRequest,
    ) -> SudoApprovalDecision:
        self.requests.append(request)
        return self._decisions.pop(0)


def test_sanitize_display_command_escapes_bidi_and_control_chars() -> None:
    """Verifies invisible RTL override and control chars are visibly escaped."""
    spoofed = "ls \u202erm -rf /\x07\n\techo ok"
    safe = sanitize_display_command(spoofed)
    assert "\\u202e" in safe
    assert "\\u0007" in safe
    assert "\n\techo ok" in safe


@pytest.mark.asyncio
async def test_sudo_gate_ttl_caching_revocation_and_denial() -> None:
    """Verifies ALLOW_TTL reuse, instant revoke, and DENY/EXPIRED failures."""
    now = [100.0]
    approver = _FakeApprover(
        [
            SudoApprovalDecision.ALLOW_HOST,
            SudoApprovalDecision.DENY,
            SudoApprovalDecision.EXPIRED,
        ]
    )
    gate = SudoGate(
        approver=approver,
        ttl_sec=900.0,
        approval_wait_sec=60,
        clock=lambda: now[0],
    )

    await gate.authorize(
        topic_id=10,
        host_alias="proxmox",
        command="systemctl status docker",
        policy=SudoPolicy.ASK_WITH_TTL,
    )
    assert len(approver.requests) == 1

    now[0] = 500.0
    await gate.authorize(
        topic_id=10,
        host_alias="proxmox",
        command="systemctl restart docker",
        policy=SudoPolicy.ASK_WITH_TTL,
    )
    assert len(approver.requests) == 1

    assert gate.revoke(topic_id=10, host_alias="proxmox") == 1
    with pytest.raises(SudoDeniedError, match="denied by owner"):
        await gate.authorize(
            topic_id=10,
            host_alias="proxmox",
            command="rm -rf /tmp/foo",
            policy=SudoPolicy.ASK_WITH_TTL,
        )

    with pytest.raises(SudoDeniedError, match="expired"):
        await gate.authorize(
            topic_id=10,
            host_alias="proxmox",
            command="apt update",
            policy=SudoPolicy.ASK_ALWAYS,
        )


def test_build_remote_bash_command_enforces_non_interactive_bash() -> None:
    """Verifies bash -c (never zsh), PSQL_PAGER=off, and sudo -S -p ''."""
    cmd = build_remote_bash_command(
        command="psql -c 'SELECT COUNT(*) FROM t;'",
        cwd="/opt/app",
        sudo=True,
    )
    assert cmd.startswith("sudo -S -p '' env ")
    assert "DEBIAN_FRONTEND=noninteractive" in cmd
    assert "PSQL_PAGER=off" in cmd
    assert "bash -c " in cmd
    assert "zsh" not in cmd


def test_apply_exact_edit_and_cap_output_and_slice_lines() -> None:
    """Verifies exact-match uniqueness, unified diff, byte cap, and line slicing."""
    original = "alpha\nbeta\ngamma\n"
    updated, diff = apply_exact_edit(
        original=original,
        old_text="beta",
        new_text="BETA",
        path="/etc/app.conf",
    )
    assert updated == "alpha\nBETA\ngamma\n"
    assert "-beta\n" in diff
    assert "+BETA\n" in diff

    with pytest.raises(FileEditError, match="not found"):
        apply_exact_edit(original=original, old_text="delta", new_text="x", path="/etc/app.conf")

    with pytest.raises(FileEditError, match="Expected 1 unique match"):
        apply_exact_edit(original="x\nx\n", old_text="x", new_text="y", path="/etc/app.conf")

    capped, truncated, total = cap_output("A" * 500 + "B" * 500, max_bytes=200)
    assert truncated is True
    assert total == 1000
    assert "800 bytes omitted" in capped

    sliced, s, e, n, line_trunc = slice_lines("1\n2\n3\n4\n5\n", start_line=2, end_line=4)
    assert (sliced, s, e, n, line_trunc) == ("2\n3\n4\n", 2, 4, 5, False)
