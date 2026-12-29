"""Tests for C2: model catalog parsing, quota parsing, failover selection, and profile isolation."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from bot_core.domain.ops_models import GoogleAccount
from bot_core.infrastructure.agy_runtime.cli_inspector import AgyCliInspector
from bot_core.infrastructure.agy_runtime.profile_manager import (
    AgyProfileManager,
    extract_email_from_blob,
)
from bot_core.infrastructure.agy_runtime.quota_parser import (
    is_valid_model_slug_syntax,
    parse_models_output,
    parse_usage_quota_output,
    select_failover_account,
)


def _setup_shared_gemini(tmp_path: Path) -> tuple[Path, Path, Path]:
    shared_gemini = tmp_path / "shared_home" / ".gemini"
    (shared_gemini / "skills").mkdir(parents=True)
    (shared_gemini / "agents").mkdir(parents=True)
    (shared_gemini / "GEMINI.md").write_text("# Core rules\n", encoding="utf-8")
    profiles_root = tmp_path / "profiles"
    workspaces_root = tmp_path / "workspaces"
    return shared_gemini, profiles_root, workspaces_root


def _verify_and_write_token(
    mgr: AgyProfileManager,
    acc_home: Path,
    acc_dir: Path,
) -> Path:
    assert acc_home.exists()
    assert (acc_home / ".gemini" / "AGENTS.md").is_symlink()
    assert (acc_home / ".gemini" / "antigravity-cli" / "brain").is_symlink()
    assert (acc_home / ".gemini" / "antigravity-cli" / "conversations").is_symlink()
    assert (acc_home / ".gemini" / "antigravity-cli" / "cache" / "onboarding.json").exists()

    acc_cli = mgr.account_cli_dir(acc_dir)
    token_file = acc_cli / "antigravity-oauth-token"
    token_file.write_text('{"email": "ops@example.com", "token": "secret"}', encoding="utf-8")
    return token_file


def _unlink_file(path: Path) -> None:
    path.unlink()


def _verify_restored_token(token_file: Path) -> None:
    assert token_file.exists()
    assert "secret" in token_file.read_text(encoding="utf-8")


def test_parse_models_output_extracts_valid_slugs_only() -> None:
    raw = """
    Available models:
      gemini-2.5-pro (default)
      claude-sonnet-4-6
      gpt-4o-mini
      Invalid_Slug
      x
    """
    models = parse_models_output(raw)
    assert "gemini-2.5-pro" in models
    assert "claude-sonnet-4-6" in models
    assert "gpt-4o-mini" in models
    assert "Invalid_Slug" not in models
    assert is_valid_model_slug_syntax("gemini-4-hydrogen-medium")
    assert not is_valid_model_slug_syntax("not a slug!")


def test_parse_usage_quota_output_json_and_text_formats() -> None:
    json_payload = json.dumps(
        {
            "account": "ops@example.com",
            "buckets": [
                {
                    "id": "gemini-5h",
                    "name": "Gemini Pro",
                    "window": "5h",
                    "remaining_fraction": 0.85,
                    "reset_time": "2h 15m",
                },
                {
                    "id": "claude-5h",
                    "name": "Claude",
                    "window": "5h",
                    "remaining_fraction": 0.12,
                    "reset_time": "45m",
                },
            ],
        },
    )
    report = parse_usage_quota_output(json_payload)
    assert report.detected_email == "ops@example.com"
    assert len(report.buckets) == 2
    assert report.min_remaining_pct == 12
    serialized = json.loads(report.to_json_str())
    assert serialized["min_remaining_pct"] == 12

    text_payload = (
        "Account: user@gmail.com\n"
        "Gemini Pro: 90% remaining (Refreshes in 1h 30m)\n"
    )
    text_report = parse_usage_quota_output(text_payload)
    assert text_report.detected_email == "user@gmail.com"
    assert text_report.min_remaining_pct == 90


def test_select_failover_account_prefers_highest_remaining_quota() -> None:
    acc_1 = GoogleAccount(
        id=1,
        slug="acc-1",
        email_label="a@example.com",
        xdg_data_dir="/tmp/a1",
        dbus_socket_path="/tmp/a1/bus",
        last_quota_json=json.dumps({"min_remaining_pct": 3}),
        is_enabled=True,
        priority=1,
    )
    acc_2 = GoogleAccount(
        id=2,
        slug="acc-2",
        email_label="b@example.com",
        xdg_data_dir="/tmp/a2",
        dbus_socket_path="/tmp/a2/bus",
        last_quota_json=json.dumps({"min_remaining_pct": 78}),
        is_enabled=True,
        priority=2,
    )
    acc_3 = GoogleAccount(
        id=3,
        slug="acc-3",
        email_label="c@example.com",
        xdg_data_dir="/tmp/a3",
        dbus_socket_path="/tmp/a3/bus",
        last_quota_json=json.dumps({"min_remaining_pct": 95}),
        is_enabled=False,
        priority=0,
    )
    best = select_failover_account(
        current_account_id=1,
        enabled_accounts=(acc_1, acc_2, acc_3),
        threshold_pct=5,
    )
    assert best is not None
    assert best.id == 2

    none_found = select_failover_account(
        current_account_id=1,
        enabled_accounts=(acc_1, acc_3),
        threshold_pct=5,
    )
    assert none_found is None


def test_extract_email_from_blob() -> None:
    assert extract_email_from_blob("prefix user.name+1@gmail.com suffix") == "user.name+1@gmail.com"
    assert extract_email_from_blob("no email here") is None


@pytest.mark.asyncio
async def test_profile_manager_isolated_home_and_fernet_backup(tmp_path: Path) -> None:
    shared_gemini, profiles_root, workspaces_root = await asyncio.to_thread(
        _setup_shared_gemini,
        tmp_path,
    )
    fernet = Fernet(Fernet.generate_key())
    backups: list[tuple[int, str]] = []
    emails: list[tuple[int, str]] = []

    async def on_backup(acc_id: int, encrypted: str) -> None:
        backups.append((acc_id, encrypted))

    async def on_email(acc_id: int, email: str) -> None:
        emails.append((acc_id, email))

    mgr = AgyProfileManager(
        agy_binary="/usr/local/bin/agy",
        agent_user=None,
        agy_home_dir=shared_gemini,
        workspaces_root_dir=workspaces_root,
        encrypt_fn=lambda plain: fernet.encrypt(plain.encode("utf-8")).decode("ascii"),
        decrypt_fn=lambda token: fernet.decrypt(token.encode("ascii")).decode("utf-8"),
        on_email_detected=on_email,
        on_token_backup=on_backup,
    )

    acc_dir = profiles_root / "acc-1"
    account = GoogleAccount(
        id=1,
        slug="acc-1",
        email_label="pending",
        xdg_data_dir=str(acc_dir),
        dbus_socket_path=str(acc_dir / "run" / "bus"),
        is_enabled=True,
        priority=1,
    )
    env = await mgr.ensure_account_env(account)
    acc_home = Path(env["HOME"])
    token_file = await asyncio.to_thread(_verify_and_write_token, mgr, acc_home, acc_dir)

    saved = await mgr.backup_account_token_to_db(account)
    assert saved is True
    assert len(backups) == 1
    assert emails == [(1, "ops@example.com")]
    encrypted_bundle = backups[0][1]

    await asyncio.to_thread(_unlink_file, token_file)
    account_with_backup = GoogleAccount(
        id=1,
        slug="acc-1",
        email_label="ops@example.com",
        xdg_data_dir=str(acc_dir),
        dbus_socket_path=str(acc_dir / "run" / "bus"),
        encrypted_token_backup=encrypted_bundle,
        is_enabled=True,
        priority=1,
    )
    await mgr.ensure_account_env(account_with_backup)
    await asyncio.to_thread(_verify_restored_token, token_file)


@pytest.mark.asyncio
async def test_cli_inspector_build_exec_argv_with_sudo(tmp_path: Path) -> None:
    shared_gemini, _, workspaces_root = await asyncio.to_thread(_setup_shared_gemini, tmp_path)
    mgr = AgyProfileManager(
        agy_binary="/usr/local/bin/agy",
        agent_user="agy-agent",
        agy_home_dir=shared_gemini,
        workspaces_root_dir=workspaces_root,
        encrypt_fn=lambda plain: plain,
        decrypt_fn=lambda token: token,
    )
    argv = mgr.build_exec_argv(("models",))
    assert argv[:4] == ("sudo", "-n", "-u", "agy-agent")
    assert argv[-2:] == ("/usr/local/bin/agy", "models")

    inspector = AgyCliInspector(
        profile_manager=mgr,
        workspaces_root_dir=workspaces_root,
    )
    assert inspector is not None
