"""Commit C7 tests: Full Button-First Control Panel UI, keyboards, parsers, and dashboard."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.domain.base import Base
from bot_core.domain.ops_enums import AutomationKind, AutomationStatus, SudoPolicy
from bot_core.domain.ops_ports import AcpTurnEvent, AcpWorkerSnapshot
from bot_core.infrastructure.db.repos.ops_extended_repos import AccountRepository
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)
from bot_core.lexicon.loader import LexiconRegistry, load_lexicon
from bot_core.presentation.handlers.ops_panel import (
    ControlPanelServices,
    parse_batch_host_lines,
    parse_identity_line,
    render_automations_screen,
    render_control_panel_dashboard,
    render_host_card_full,
    render_hosts_page,
)
from bot_core.presentation.keyboards.ops_kb import (
    AccountButtonItem,
    account_card_kb,
    accounts_hub_kb,
    control_panel_kb,
    default_model_groups_kb,
    default_model_variants_kb,
    group_models_by_family,
    oauth_url_kb,
)


class _StubRunner:
    """Minimal AgentRunnerPort-compatible stub for Control Panel tests."""

    def run_turn(
        self,
        *,
        topic_id: int,
        conversation_id: str | None,
        prompt: str,
        cwd_path: str,
        attachments: tuple[str, ...] = (),
        model_slug: str | None = None,
        account_env: dict[str, str] | None = None,
        account_slug: str | None = None,
        additional_dirs: tuple[str, ...] = (),
    ) -> AsyncIterator[AcpTurnEvent]:
        _ = (
            topic_id,
            conversation_id,
            prompt,
            cwd_path,
            attachments,
            model_slug,
            account_env,
            account_slug,
            additional_dirs,
        )

        async def _gen() -> AsyncIterator[AcpTurnEvent]:
            yield AcpTurnEvent(kind="done", text="")

        return _gen()

    async def steer_turn(self, *, topic_id: int, text: str) -> None:
        _ = (topic_id, text)

    async def cancel_turn(self, *, topic_id: int) -> None:
        _ = topic_id

    async def fork_side_question(
        self,
        *,
        topic_id: int,
        conversation_id: str,
        question: str,
    ) -> str:
        _ = (topic_id, conversation_id, question)
        return "ok"


async def _make_session_factory() -> async_sessionmaker[AsyncSession]:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    return async_sessionmaker(engine, expire_on_commit=False)


def _load_lexicons() -> LexiconRegistry:
    return load_lexicon(Path("locales"), languages=("ru", "en"), default_language="ru")


def test_group_models_by_family_and_callback_budget() -> None:
    """Verifies deterministic family grouping and 64-byte Telegram callback_data compliance."""
    models = (
        "gemini-3.1-pro-high",
        "gemini-3.1-pro-low",
        "claude-sonnet-4-6-thinking",
        "gpt-5",
    )
    groups = group_models_by_family(models)
    assert groups[0] == ("gemini-3.1-pro", ("gemini-3.1-pro-high", "gemini-3.1-pro-low"))
    assert groups[1] == ("claude-sonnet-4-6-thinking", ("claude-sonnet-4-6-thinking",))
    assert groups[2] == ("gpt-5", ("gpt-5",))

    lex = _load_lexicons().get("ru").ops
    kb_groups = default_model_groups_kb(
        models=models,
        current_model="gemini-3.1-pro-high",
        lexicon=lex,
    )
    kb_vars = default_model_variants_kb(
        variants=("gemini-3.1-pro-high", "gemini-3.1-pro-low"),
        current_model="gemini-3.1-pro-high",
        lexicon=lex,
    )
    for kb in (control_panel_kb(lexicon=lex), kb_groups, kb_vars):
        for row in kb.inline_keyboard:
            for btn in row:
                if btn.callback_data is not None:
                    assert len(btn.callback_data.encode("utf-8")) <= 64


def test_identity_and_batch_host_parsers() -> None:
    """Verifies SSH identity and batch host line parsers match old agy-bot semantics."""
    assert parse_identity_line("homelab macsurmak secret123") == (
        "homelab",
        "macsurmak",
        "secret123",
    )
    assert parse_identity_line("rootkey root") == ("rootkey", "root", None)
    assert parse_identity_line("invalid_single_token") is None

    raw = """
    # comment line
    pve01 192.168.10.30
    ct116 192.168.10.116 2222 pve01
    ct125 192.168.10.192 pve01
    """
    targets = parse_batch_host_lines(
        raw,
        username="macsurmak",
        private_key_path="/etc/agy-bot/id_ed25519",
    )
    assert len(targets) == 3
    assert targets[0].alias == "pve01"
    assert targets[0].ssh_port == 22
    assert targets[0].jump_host is None
    assert targets[1].ssh_port == 2222
    assert targets[1].jump_host == "pve01"
    assert targets[2].ssh_port == 22
    assert targets[2].jump_host == "pve01"


@pytest.mark.asyncio
async def test_control_panel_dashboard_hosts_and_automations_rendering() -> None:
    """Verifies live dashboard, full host card, accounts hub, and automations rendering."""
    factory = await _make_session_factory()
    registry = _load_lexicons()
    lex_ru = registry.get("ru").ops

    async with factory() as session:
        host_repo = HostRepository(session)
        ident = await host_repo.create_identity(
            name="homelab",
            username="macsurmak",
            private_key_path="/etc/agy-bot/id_ed25519",
            public_key="ssh-ed25519 AAAA",
            default_sudo_password_enc="enc_default_sudo",
        )
        await host_repo.create_host(
            alias="cranberry",
            hostname="192.168.10.30",
            username="macsurmak",
            identity_id=ident.id,
            passport_path="infra-cranberry.md",
            sudo_policy=SudoPolicy.ASK_WITH_TTL,
            group_tag="proxmox",
        )
        acc_repo = AccountRepository(session)
        acc = await acc_repo.create_account(
            slug="main",
            email_label="user@example.com",
            xdg_data_dir="/var/lib/agy-agent/profiles/main",
            dbus_socket_path="/var/lib/agy-agent/profiles/main/run/dbus.sock",
            encrypted_keyring_pass="enc",
            is_default=True,
        )
        await acc_repo.update_quota_snapshot(
            acc.id,
            quota_json=json.dumps({"min_remaining_pct": 85}),
        )
        topic = await TopicRepository(session).create(
            chat_id=-100123,
            topic_id=42,
            title="Ops",
            model="gemini-3.1-pro-high",
            cwd_path="/tmp/t42",
        )
        auto = await AutomationRepository(session).create(
            topic_db_id=topic.id,
            name="disk-check",
            kind=AutomationKind.POLL_COMMAND,
            prompt="Check disk",
        )
        await AutomationRepository(session).set_status(auto.id, status=AutomationStatus.PAUSED)
        await session.commit()

    async def _snapshots() -> tuple[AcpWorkerSnapshot, ...]:
        return (
            AcpWorkerSnapshot(
                topic_id=42,
                is_active=True,
                model_slug="gemini-3.1-pro-high",
                account_slug="main",
                session_id="sess-1",
            ),
        )

    dash_text, dash_kb = await render_control_panel_dashboard(
        session_factory=factory,
        agent_runner=_StubRunner(),
        fallback_lexicon=lex_ru,
        default_model="gemini-3.1-pro-high",
        services=ControlPanelServices(
            lexicon_registry=registry,
            get_pool_snapshots=_snapshots,
        ),
    )
    assert "min quota 85%" in dash_text
    assert "gemini-3.1-pro-high" in dash_text
    assert len(dash_kb.inline_keyboard) == 4

    hosts_text, hosts_kb = await render_hosts_page(session_factory=factory, lex=lex_ru, page=0)
    assert "1/1" in hosts_text
    assert len(hosts_kb.inline_keyboard) >= 3

    card_text, card_kb = await render_host_card_full(
        session_factory=factory,
        lex=lex_ru,
        alias="cranberry",
    )
    assert "cranberry" in card_text
    assert "proxmox" in card_text
    assert len(card_kb.inline_keyboard) == 3

    auto_text, auto_kb = await render_automations_screen(session_factory=factory, lex=lex_ru)
    assert "Автоматизации" in auto_text
    assert any("disk-check" in btn.text for row in auto_kb.inline_keyboard for btn in row)

    acc_kb = accounts_hub_kb(
        accounts=(
            AccountButtonItem(
                account_id=1,
                display_email="user@example.com",
                is_default=True,
                is_enabled=True,
                min_quota_pct=85,
            ),
        ),
        lexicon=lex_ru,
    )
    assert any("85%" in btn.text for row in acc_kb.inline_keyboard for btn in row)
    assert (
        len(
            account_card_kb(
                account_id=1,
                is_default=False,
                is_enabled=True,
                lexicon=lex_ru,
            ).inline_keyboard,
        )
        == 4
    )
    url_kb = oauth_url_kb(auth_url="https://accounts.google.com/o/oauth2/auth", lexicon=lex_ru)
    assert url_kb.inline_keyboard[0][0].url == "https://accounts.google.com/o/oauth2/auth"
