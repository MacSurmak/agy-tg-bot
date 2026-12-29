"""Unit tests for C1 full MVP 3NF tables, extended repositories, and sudo inheritance."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.domain.base import Base
from bot_core.domain.ops_enums import (
    AutomationKind,
    AutomationStatus,
    HostArch,
    HostPrivilegeMode,
    NotifyPolicy,
    SensorTriggerCondition,
    SensorWakeMode,
    SudoPolicy,
    TopicKind,
)
from bot_core.infrastructure.db.repos.ops_extended_repos import (
    DEFAULT_MODEL_KEY,
    UI_LANGUAGE_KEY,
    AccountRepository,
    SessionRepository,
    SettingsRepository,
)
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)

_DASHBOARD_MSG_ID = 4242
_TURN_TOKENS = 1500
_UPDATED_PORT = 2222


@pytest_asyncio.fixture
async def db_session(tmp_path: Path) -> AsyncIterator[AsyncSession]:
    """Creates an isolated async SQLite database with all 3NF tables."""
    db_file = tmp_path / "c1_mvp_test.db"
    engine = create_async_engine(f"sqlite+aiosqlite:///{db_file}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    async with session_factory() as session:
        yield session
        await session.commit()
    await engine.dispose()


@pytest.mark.asyncio
async def test_settings_repository_seed_update_and_dashboard_msg(
    db_session: AsyncSession,
) -> None:
    """SettingsRepository seeds mandatory keys, validates updates, and stores dashboard ID."""
    repo = SettingsRepository(db_session)
    loaded = await repo.load_settings(
        fallback_language="ru",
        fallback_model="gemini-3.1-pro-high",
    )
    assert loaded.ui_language == "ru"
    assert loaded.default_model == "gemini-3.1-pro-high"
    assert loaded.dashboard_msg_id is None

    await repo.set_dashboard_msg_id(_DASHBOARD_MSG_ID)
    assert await repo.get_dashboard_msg_id() == _DASHBOARD_MSG_ID

    updated = await repo.update_setting(UI_LANGUAGE_KEY, value="EN")
    assert updated.ui_language == "en"
    assert updated.dashboard_msg_id == _DASHBOARD_MSG_ID

    updated_model = await repo.update_setting(DEFAULT_MODEL_KEY, value="claude-4.6-sonnet")
    assert updated_model.default_model == "claude-4.6-sonnet"

    with pytest.raises(ValueError, match="Unsupported ui_language"):
        await repo.update_setting(UI_LANGUAGE_KEY, value="de")

    views = await repo.list_all_with_descriptions()
    assert [view.key for view in views] == [DEFAULT_MODEL_KEY, UI_LANGUAGE_KEY]

    await repo.set_dashboard_msg_id(None)
    assert await repo.get_dashboard_msg_id() is None


@pytest.mark.asyncio
async def test_account_repository_lifecycle_and_safe_delete_reassignment(
    db_session: AsyncSession,
) -> None:
    """Deleting a default account reassigns topics, sessions, and default flag to fallback."""
    acc_repo = AccountRepository(db_session)
    topic_repo = TopicRepository(db_session)
    sess_repo = SessionRepository(db_session)

    acc1 = await acc_repo.create_account(
        slug="oauth_1",
        email_label="first@example.com",
        xdg_data_dir="/var/lib/agy-agent/profiles/1",
        dbus_socket_path="/run/agy/1.sock",
        encrypted_keyring_pass="enc-pass-1",
        is_default=True,
        priority=10,
    )
    acc2 = await acc_repo.create_account(
        slug="oauth_2",
        email_label="second@example.com",
        xdg_data_dir="/var/lib/agy-agent/profiles/2",
        dbus_socket_path="/run/agy/2.sock",
        encrypted_keyring_pass="enc-pass-2",
        is_default=False,
        priority=20,
    )

    renamed = await acc_repo.update_email_label(acc1.id, email_label="FIRST@EXAMPLE.COM")
    assert renamed.slug == "first@example.com"
    assert renamed.display_email == "first@example.com"

    await acc_repo.update_quota_snapshot(
        acc1.id,
        quota_json=json.dumps({"gemini_pro": {"remaining_pct": 85}}),
    )
    topic = await topic_repo.create(
        chat_id=-1001234,
        topic_id=77,
        title="Infra",
        model="gemini-3.1-pro-high",
        cwd_path="/var/lib/agy-agent/workspaces/topic_77",
        kind=TopicKind.PERMANENT_WORKSPACE,
        assigned_account_id=acc1.id,
        account_name=acc1.display_email,
        pinned_card_msg_id=999,
        sudo_carte_blanche=True,
    )
    await sess_repo.ensure_session_initialized(
        conversation_id="conv-uuid-1",
        topic_db_id=topic.id,
        account_id=acc1.id,
        workspace_path=topic.cwd_path,
    )
    updated_sess = await sess_repo.record_turn_completion(
        conversation_id="conv-uuid-1",
        account_id=acc1.id,
        turn_delta_tokens=_TURN_TOKENS,
        turn_delta_duration_sec=4.25,
    )
    assert updated_sess.turns_count == 1
    assert updated_sess.cumulative_tokens == _TURN_TOKENS

    deleted = await acc_repo.delete_account(acc1.id)
    assert deleted is True

    default_after = await acc_repo.get_default_account()
    assert default_after is not None
    assert default_after.id == acc2.id
    assert default_after.is_default is True

    reloaded_topic = await topic_repo.get_by_id(topic.id)
    assert reloaded_topic is not None
    assert reloaded_topic.assigned_account_id == acc2.id
    assert reloaded_topic.sudo_carte_blanche is True

    reloaded_sess = await sess_repo.get_session("conv-uuid-1")
    assert reloaded_sess is not None
    assert reloaded_sess.account_id == acc2.id


@pytest.mark.asyncio
async def test_host_repository_crud_and_sudo_password_inheritance(
    db_session: AsyncSession,
) -> None:
    """HostRepository supports full CRUD and resolves host override before identity default."""
    repo = HostRepository(db_session)
    ident = await repo.upsert_identity(
        name="homelab",
        username="macsurmak",
        private_key_path="/var/lib/agy-bot/.ssh/id_ed25519",
        public_key="ssh-ed25519 AAAA",
        default_sudo_password_enc="enc-ident-sudo",
    )
    assert len(await repo.list_identities()) == 1

    host = await repo.create_host(
        alias="cranberry",
        hostname="192.168.10.30",
        username="macsurmak",
        identity_id=ident.id,
        passport_path="/var/lib/agy-agent/infra-ssot/hosts/infra-cranberry.md",
        sudo_policy=SudoPolicy.ASK_WITH_TTL,
    )
    assert HostRepository.resolve_sudo_password_enc(host, ident) == "enc-ident-sudo"

    await repo.set_sudo_password_enc("cranberry", ciphertext="enc-host-override")
    reloaded = await repo.get_by_alias("cranberry")
    assert reloaded is not None
    assert HostRepository.resolve_sudo_password_enc(reloaded, ident) == "enc-host-override"

    probed = await repo.update_host_capabilities(
        "cranberry",
        privilege_mode=HostPrivilegeMode.SUDO_NOPASSWD,
        arch=HostArch.AARCH64,
    )
    assert probed.privilege_mode == HostPrivilegeMode.SUDO_NOPASSWD.value
    assert probed.arch == HostArch.AARCH64.value

    updated = await repo.update_host(
        "cranberry",
        hostname="192.168.10.31",
        port=_UPDATED_PORT,
        username="root",
        identity_id=ident.id,
        passport_path=host.passport_path,
        group_tag="proxmox",
    )
    assert updated.port == _UPDATED_PORT
    assert updated.group_tag == "proxmox"

    assert await repo.delete_host("cranberry") is True
    assert await repo.delete_identity("homelab") is True


@pytest.mark.asyncio
async def test_automation_repository_reflex_fields_and_triggers_count(
    db_session: AsyncSession,
) -> None:
    """AutomationRepository persists 0-token reflex columns and increments triggers_count."""
    topic_repo = TopicRepository(db_session)
    auto_repo = AutomationRepository(db_session)

    topic = await topic_repo.create(
        chat_id=-1001234,
        topic_id=88,
        title="Alerts",
        model="gemini-3.1-pro-high",
        cwd_path="/var/lib/agy-agent/workspaces/topic_88",
    )
    auto = await auto_repo.create(
        topic_db_id=topic.id,
        name="nginx-watch",
        kind=AutomationKind.STREAM_WATCH,
        prompt="Inspect nginx crash",
        reply_to_message_id=505,
        command="journalctl -u nginx -f",
        trigger_condition=SensorTriggerCondition.ON_REGEX_MATCH,
        match_pattern="emerg|crit",
        action_command="systemctl restart nginx",
        wake_mode=SensorWakeMode.ON_ACTION_FAILURE,
        cooldown_sec=120,
        one_shot=False,
        notify_policy=NotifyPolicy.ALERT_ONLY,
    )
    assert auto.triggers_count == 0
    assert auto.action_command == "systemctl restart nginx"
    assert auto.wake_mode == SensorWakeMode.ON_ACTION_FAILURE.value

    await auto_repo.record_fire(auto.id, status=AutomationStatus.ACTIVE)
    fired = await auto_repo.get_by_id(auto.id)
    assert fired is not None
    assert fired.triggers_count == 1
    assert fired.last_fired_at is not None
