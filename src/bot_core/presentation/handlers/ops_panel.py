"""Full button-first Control Panel handlers: Dashboard, Accounts/OAuth, Hosts/SSH, Settings, Automations.

Responsibility:
    Ports all Control Panel screens and interactive flows from old `agy-bot`
    (`control_panel_ui.py`, `hosts_panel_ui.py`) to `aiogram 3.x` with ZERO
    slash commands beyond `/start`:
    - Live Dashboard: ACP workers (`get_pool_snapshots`), managed hosts,
      automations, Google accounts & min quota %, active default model & language.
    - Google Accounts & OAuth Hub: paginated list, account card, interactive PTY
      OAuth wizard (`AgyProfileManager` + `OpsPanelState.await_oauth_code`),
      single/all quota probe (`AgyCliInspector`), set default, enable/disable, delete.
    - Hosts & SSH Identities Hub: paginated hosts, full host card (endpoint, group,
      privilege, arch, sudo policy toggle, sync passport via `HostOnboardingService`,
      set host sudo password via FSM with immediate message deletion, delete host),
      SSH identities CRUD (`slug username [sudo_password]` with immediate message
      deletion), batch host import (`parse_batch_host_lines` + `probe_hosts_batch`),
      and Bot SSH Public Key viewer.
    - Settings Hub: UI language switch (`ru`/`en`) and 2-level family->variant
      default model picker (`group_models_by_family`).
    - Automations Manager: list active/paused automations, pause/resume, delete.

Invariants:
    - Strictly owner-only; zero slash commands beyond `/start`.
    - User messages containing passwords (`await_identity_input`,
      `await_host_sudo_password`) are deleted immediately before persistence.
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.

Dependencies:
    asyncio, contextlib, dataclasses, html, os, pathlib, secrets, shutil, typing,
    aiogram, sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import json
import os
import secrets
import shutil
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from aiogram import F, Router
from aiogram.exceptions import TelegramBadRequest
from aiogram.fsm.context import FSMContext
from aiogram.types import CallbackQuery, InlineKeyboardMarkup, Message
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.host_onboarding import HostOnboardingService
from bot_core.domain.ops_enums import AutomationStatus, SudoPolicy
from bot_core.domain.ops_models import GoogleAccount
from bot_core.domain.ops_ports import AcpWorkerSnapshot, AgentRunnerPort
from bot_core.infrastructure.agy_runtime.cli_inspector import AgyCliError, AgyCliInspector
from bot_core.infrastructure.agy_runtime.history_reader import AgyHistoryReader
from bot_core.infrastructure.agy_runtime.profile_manager import (
    AgyProfileManager,
    PendingOAuthSession,
)
from bot_core.infrastructure.db.repos.ops_extended_repos import (
    DEFAULT_MODEL_KEY,
    UI_LANGUAGE_KEY,
    AccountRepository,
    SettingsRepository,
)
from bot_core.infrastructure.db.repos.ops_repos import AutomationRepository, HostRepository
from bot_core.infrastructure.ssh.probe import SshProbeTarget, probe_hosts_batch
from bot_core.lexicon.loader import LexiconRegistry
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.keyboards.ops_kb import (
    AccountButtonItem,
    AutomationButtonItem,
    account_card_kb,
    accounts_hub_kb,
    automations_panel_kb,
    back_to_cp_kb,
    batch_identity_picker_kb,
    cancel_fsm_kb,
    control_panel_kb,
    default_model_groups_kb,
    default_model_variants_kb,
    group_models_by_family,
    host_card_kb,
    hosts_list_kb,
    identities_list_kb,
    language_picker_kb,
    oauth_url_kb,
    policy_label,
    settings_menu_kb,
)
from bot_core.presentation.ops_callbacks import (
    OpsAccountCb,
    OpsHostCb,
    OpsPanelCb,
    OpsSettingCb,
)
from bot_core.presentation.states import OpsPanelState

__all__: Final[tuple[str, ...]] = (
    "ControlPanelServices",
    "parse_batch_host_lines",
    "parse_identity_line",
    "register_control_panel_handlers",
    "render_automations_screen",
    "render_control_panel_dashboard",
    "render_host_card_full",
    "render_hosts_page",
)

_HOSTS_PAGE_SIZE: Final[int] = 6
_DEFAULT_SSH_PORT: Final[int] = 22
_MIN_IDENTITY_TOKENS: Final[int] = 2
_MAX_IDENTITY_TOKENS: Final[int] = 3
_MIN_HOST_LINE_TOKENS: Final[int] = 2
_HOST_LINE_WITH_PORT_TOKENS: Final[int] = 3
_HOST_LINE_WITH_JUMP_TOKENS: Final[int] = 4
_BATCH_PROBE_CONCURRENCY: Final[int] = 6
_ERROR_SUMMARY_MAX_CHARS: Final[int] = 260
_KEYRING_PASS_BYTES: Final[int] = 24


@dataclass(frozen=True, slots=True)
class ControlPanelServices:
    """Optional extended services injected into the Control Panel router."""

    profile_manager: AgyProfileManager | None = None
    cli_inspector: AgyCliInspector | None = None
    host_onboarding: HostOnboardingService | None = None
    lexicon_registry: LexiconRegistry | None = None
    encrypt_fn: Callable[[str], str] | None = None
    profiles_data_dir: Path | None = None
    default_ssh_key_path: Path | None = None
    get_pool_snapshots: Callable[[], Awaitable[tuple[AcpWorkerSnapshot, ...]]] | None = None
    history_reader: AgyHistoryReader | None = None


@dataclass(slots=True)
class _PendingOAuthStore:
    """Per-router in-memory holder for an active PTY OAuth flow."""

    session: PendingOAuthSession | None = None
    is_new_staged: bool = False


def parse_identity_line(raw_text: str) -> tuple[str, str, str | None] | None:
    """Parses `slug username [sudo_password]` into `(slug, username, password_or_none)`."""
    parts = raw_text.strip().split(maxsplit=2)
    if len(parts) < _MIN_IDENTITY_TOKENS:
        return None
    slug = parts[0].strip().lower()
    username = parts[1].strip()
    if not slug or not username:
        return None
    sudo_pass: str | None = None
    if len(parts) == _MAX_IDENTITY_TOKENS and parts[2].strip():
        sudo_pass = parts[2].strip()
    return (slug, username, sudo_pass)


def parse_batch_host_lines(
    raw_text: str,
    *,
    username: str,
    private_key_path: str,
) -> tuple[SshProbeTarget, ...]:
    """Parses lines of `alias hostname [port] [jump_host]` into `SshProbeTarget` items."""
    targets: list[SshProbeTarget] = []
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < _MIN_HOST_LINE_TOKENS:
            continue
        alias = parts[0].strip().lower()
        hostname = parts[1].strip()
        port = _DEFAULT_SSH_PORT
        jump_host: str | None = None
        if len(parts) >= _HOST_LINE_WITH_PORT_TOKENS:
            if parts[2].isdigit():
                port = int(parts[2])
                if len(parts) >= _HOST_LINE_WITH_JUMP_TOKENS:
                    jump_host = parts[3].strip()
            else:
                jump_host = parts[2].strip()
        targets.append(
            SshProbeTarget(
                alias=alias,
                hostname_or_ip=hostname,
                ssh_port=port,
                ssh_user=username,
                private_key_path=private_key_path,
                jump_host=jump_host,
            ),
        )
    return tuple(targets)


def _extract_min_quota(account: GoogleAccount) -> int | None:
    """Extracts integer `min_remaining_pct` from `account.last_quota_json` if present."""
    if account.last_quota_json is None:
        return None
    try:
        parsed = json.loads(account.last_quota_json)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    raw = parsed.get("min_remaining_pct")
    if isinstance(raw, int) and not isinstance(raw, bool):
        return raw
    return None


def _account_to_button(account: GoogleAccount) -> AccountButtonItem:
    return AccountButtonItem(
        account_id=account.id,
        display_email=account.display_email,
        is_default=account.is_default,
        is_enabled=account.is_enabled,
        min_quota_pct=_extract_min_quota(account),
    )


async def _resolve_lexicon(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    fallback_lexicon: OpsLexicon,
    registry: LexiconRegistry | None,
    default_model: str,
) -> tuple[OpsLexicon, str, str]:
    """Loads current `(OpsLexicon, ui_language, default_model)` from PostgreSQL."""
    async with session_factory() as session:
        dyn = await SettingsRepository(session).load_settings(
            fallback_model=default_model,
        )
        await session.commit()
    if registry is not None:
        return registry.get(dyn.ui_language).ops, dyn.ui_language, dyn.default_model
    return fallback_lexicon, dyn.ui_language, dyn.default_model


async def _safe_edit(
    message: Message,
    text: str,
    reply_markup: InlineKeyboardMarkup | None,
) -> None:
    """Edits a message suppressing Telegram's 'message is not modified' error."""
    with contextlib.suppress(TelegramBadRequest):
        await message.edit_text(text, reply_markup=reply_markup)


async def render_control_panel_dashboard(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    agent_runner: AgentRunnerPort,
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> tuple[str, InlineKeyboardMarkup]:
    """Renders the live Control Panel dashboard with workers, hosts, accounts, and settings."""
    lex, ui_lang, active_model = await _resolve_lexicon(
        session_factory=session_factory,
        fallback_lexicon=fallback_lexicon,
        registry=services.lexicon_registry,
        default_model=default_model,
    )
    async with session_factory() as session:
        hosts = await HostRepository(session).list_active()
        autos = await AutomationRepository(session).list_active()
        accounts = await AccountRepository(session).list_accounts()

    _ = agent_runner
    snapshots: tuple[AcpWorkerSnapshot, ...] = (
        await services.get_pool_snapshots() if services.get_pool_snapshots is not None else ()
    )
    workers_warm = sum(1 for s in snapshots if s.is_active)
    enabled_accs = [a for a in accounts if a.is_enabled]
    min_quotas = [q for a in enabled_accs if (q := _extract_min_quota(a)) is not None]
    if min_quotas:
        acc_summary = f"min quota {min(min_quotas)}%"
    elif enabled_accs:
        acc_summary = f"{len(enabled_accs)} active"
    else:
        acc_summary = "none"

    text = lex.cp_dashboard.format(
        workers_warm=workers_warm,
        workers_total=len(snapshots),
        hosts_count=len(hosts),
        autos_count=len(autos),
        accounts_count=len(accounts),
        accounts_summary=html.escape(acc_summary),
        default_model=html.escape(active_model),
        ui_language=html.escape(ui_lang),
    ).strip()
    return text, control_panel_kb(lexicon=lex)


async def _render_accounts_hub(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
    page: int,
    banner: str = "",
) -> tuple[str, InlineKeyboardMarkup]:
    async with session_factory() as session:
        accounts = await AccountRepository(session).list_accounts()
    items = tuple(_account_to_button(a) for a in accounts)
    header = lex.accounts_title.format(count=len(accounts)) if accounts else lex.accounts_empty
    text = f"{banner}\n\n{header}" if banner else header
    return text, accounts_hub_kb(accounts=items, page=page, lexicon=lex)


async def _render_account_card(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
    account_id: int,
) -> tuple[str, InlineKeyboardMarkup]:
    async with session_factory() as session:
        acc = await AccountRepository(session).get_by_id(account_id)
    if acc is None:
        return await _render_accounts_hub(session_factory=session_factory, lex=lex, page=0)
    role = lex.account_role_default if acc.is_default else lex.account_role_secondary
    status = lex.account_status_enabled if acc.is_enabled else lex.account_status_disabled
    min_q = _extract_min_quota(acc)
    quota_str = f"{min_q}%" if min_q is not None else "—"
    text = lex.account_card.format(
        email=html.escape(acc.display_email),
        role=role,
        status=status,
        quota=quota_str,
    ).strip()
    kb = account_card_kb(
        account_id=acc.id,
        is_default=acc.is_default,
        is_enabled=acc.is_enabled,
        lexicon=lex,
    )
    return text, kb


async def render_hosts_page(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
    page: int,
) -> tuple[str, InlineKeyboardMarkup]:
    async with session_factory() as session:
        hosts = await HostRepository(session).list_active()
    pairs = tuple((h.alias, SudoPolicy(h.sudo_policy)) for h in hosts)
    total = len(hosts)
    total_pages = max(1, (total - 1) // _HOSTS_PAGE_SIZE + 1) if total > 0 else 1
    curr_page = max(0, min(page, total_pages - 1))
    text = (
        lex.hosts_title.format(page=curr_page + 1, total_pages=total_pages, total=total)
        if hosts
        else lex.hosts_empty
    )
    return text, hosts_list_kb(hosts=pairs, page=curr_page, lexicon=lex)


async def render_host_card_full(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
    alias: str,
) -> tuple[str, InlineKeyboardMarkup]:
    async with session_factory() as session:
        repo = HostRepository(session)
        host = await repo.get_by_alias(alias)
        identity = (
            await repo.get_identity_by_id(host.identity_id) if host is not None else None
        )
    if host is None:
        return await render_hosts_page(session_factory=session_factory, lex=lex, page=0)
    policy = SudoPolicy(host.sudo_policy)
    target = f"{host.username}@{host.hostname}:{host.port}"
    has_pass = HostRepository.resolve_sudo_password_enc(host, identity) is not None
    group_val = host.group_tag if host.group_tag is not None else "—"
    text = lex.host_card_full.format(
        alias=html.escape(host.alias),
        target=html.escape(target),
        group=html.escape(group_val),
        privilege=html.escape(host.privilege_mode),
        arch=html.escape(host.arch),
        policy=policy_label(policy, lex),
        sudo_pass="✅" if has_pass else "—",
        passport=html.escape(host.passport_path),
    ).strip()
    return text, host_card_kb(host_alias=host.alias, policy=policy, lexicon=lex)


async def _render_identities_screen(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
    banner: str = "",
) -> tuple[str, InlineKeyboardMarkup]:
    async with session_factory() as session:
        identities = await HostRepository(session).list_identities()
    header = (
        lex.identities_title.format(count=len(identities))
        if identities
        else lex.identities_empty
    )
    lines: list[str] = [banner, "", header] if banner else [header]
    for ident in identities:
        user_s = ident.username if ident.username is not None else "—"
        sudo_s = "🔐" if ident.default_sudo_password_enc is not None else "—"
        lines.append(f"• <code>{html.escape(ident.name)}</code> ({html.escape(user_s)}) {sudo_s}")
    kb = identities_list_kb(
        identity_slugs=tuple(i.name for i in identities),
        lexicon=lex,
    )
    return "\n".join(lines), kb


async def render_automations_screen(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
) -> tuple[str, InlineKeyboardMarkup]:
    async with session_factory() as session:
        repo = AutomationRepository(session)
        active = await repo.list_active()
        paused = await repo.list_by_status(AutomationStatus.PAUSED)
    combined = (*active, *paused)
    detailed = tuple(
        AutomationButtonItem(
            automation_id=a.id,
            name=a.name,
            status=AutomationStatus(a.status),
        )
        for a in combined
    )
    text = lex.automations_title if combined else lex.automations_empty
    return text, automations_panel_kb(detailed_items=detailed, lexicon=lex)


async def _discard_staged_account(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    profile_manager: AgyProfileManager,
    account: GoogleAccount,
) -> None:
    await asyncio.to_thread(profile_manager.logout_account, account)
    async with session_factory() as session:
        await AccountRepository(session).delete_account(account.id)
        await session.commit()
    await asyncio.to_thread(shutil.rmtree, Path(account.xdg_data_dir), True)


async def _probe_single_account_quota(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    inspector: AgyCliInspector,
    profile_manager: AgyProfileManager | None,
    account: GoogleAccount,
) -> None:
    if profile_manager is not None:
        await profile_manager.backup_account_token_to_db(account)
    report = await inspector.fetch_account_quota(account)
    async with session_factory() as session:
        repo = AccountRepository(session)
        if report.detected_email:
            await repo.update_email_label(account.id, email_label=report.detected_email)
        quota_payload = json.dumps(
            {
                "min_remaining_pct": report.min_remaining_pct,
                "detected_email": report.detected_email,
                "parsed_percentages": list(report.parsed_percentages),
            },
        )
        await repo.update_quota_snapshot(account.id, quota_json=quota_payload)
        await session.commit()


async def _start_oauth_flow(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
    lex: OpsLexicon,
    account: GoogleAccount,
    is_new_staged: bool,
) -> None:
    profile_mgr = services.profile_manager
    if profile_mgr is None or not isinstance(callback.message, Message):
        await callback.answer(lex.oauth_unavailable, show_alert=True)
        return
    await _safe_edit(
        callback.message,
        lex.oauth_preparing.format(label=html.escape(account.display_email)),
        cancel_fsm_kb(lexicon=lex, back_cb=OpsAccountCb(act="cancel_oauth", target="").pack()),
    )
    pending, err_msg = await profile_mgr.try_start_remote_oauth_flow(account)
    if pending is None:
        if is_new_staged:
            await _discard_staged_account(
                session_factory=session_factory,
                profile_manager=profile_mgr,
                account=account,
            )
        banner = lex.oauth_failed.format(error=html.escape(err_msg[:_ERROR_SUMMARY_MAX_CHARS]))
        text, kb = await _render_accounts_hub(
            session_factory=session_factory,
            lex=lex,
            page=0,
            banner=banner,
        )
        await _safe_edit(callback.message, text, kb)
        return
    oauth_store.session = pending
    oauth_store.is_new_staged = is_new_staged
    await state.set_state(OpsPanelState.await_oauth_code)
    text = lex.oauth_instructions.format(label=html.escape(account.display_email)).strip()
    await _safe_edit(callback.message, text, oauth_url_kb(auth_url=pending.auth_url, lexicon=lex))


def _register_account_callbacks(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    agent_runner: AgentRunnerPort,
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
) -> None:
    """Registers `OpsAccountCb` callbacks for Google accounts, OAuth, and quota probing."""

    @router.callback_query(OpsAccountCb.filter())
    async def cb_account_action(
        callback: CallbackQuery,
        callback_data: OpsAccountCb,
        state: FSMContext,
    ) -> None:
        lex, _lang, _model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        if callback.from_user.id != owner_id:
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        act = callback_data.act
        target = callback_data.target
        if act == "noop":
            await callback.answer()
            return
        await _dispatch_account_action(
            callback=callback,
            state=state,
            act=act,
            target=target,
            session_factory=session_factory,
            agent_runner=agent_runner,
            fallback_lexicon=fallback_lexicon,
            default_model=default_model,
            services=services,
            oauth_store=oauth_store,
            lex=lex,
        )


async def _dispatch_account_action(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    act: str,
    target: str,
    session_factory: async_sessionmaker[AsyncSession],
    agent_runner: AgentRunnerPort,
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
    lex: OpsLexicon,
) -> None:
    if act == "cancel_oauth":
        await state.clear()
        if oauth_store.session is not None and services.profile_manager is not None:
            services.profile_manager.cancel_pending_oauth(oauth_store.session)
            if oauth_store.is_new_staged:
                await _discard_staged_account(
                    session_factory=session_factory,
                    profile_manager=services.profile_manager,
                    account=oauth_store.session.account,
                )
        oauth_store.session = None
        oauth_store.is_new_staged = False
        text, kb = await _render_accounts_hub(session_factory=session_factory, lex=lex, page=0)
        if isinstance(callback.message, Message):
            await _safe_edit(callback.message, text, kb)
        await callback.answer(lex.cb_oauth_canceled)
        return

    if act == "add":
        await _handle_add_oauth_account(
            callback=callback,
            state=state,
            session_factory=session_factory,
            services=services,
            oauth_store=oauth_store,
            lex=lex,
        )
        return

    if act == "probe_all":
        await callback.answer(lex.cb_probing_quotas)
        if services.cli_inspector is not None:
            async with session_factory() as session:
                enabled = await AccountRepository(session).list_enabled_accounts()
            for acc in enabled:
                with contextlib.suppress(AgyCliError):
                    await _probe_single_account_quota(
                        session_factory=session_factory,
                        inspector=services.cli_inspector,
                        profile_manager=services.profile_manager,
                        account=acc,
                    )
        text, kb = await render_control_panel_dashboard(
            session_factory=session_factory,
            agent_runner=agent_runner,
            fallback_lexicon=fallback_lexicon,
            default_model=default_model,
            services=services,
        )
        if isinstance(callback.message, Message):
            await _safe_edit(callback.message, text, kb)
        return

    await _dispatch_single_account_action(
        callback=callback,
        state=state,
        act=act,
        target=target,
        session_factory=session_factory,
        services=services,
        oauth_store=oauth_store,
        lex=lex,
    )


async def _handle_add_oauth_account(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
    lex: OpsLexicon,
) -> None:
    if (
        services.profile_manager is None
        or services.encrypt_fn is None
        or services.profiles_data_dir is None
    ):
        await callback.answer(lex.oauth_unavailable, show_alert=True)
        return
    slug = f"oauth_{secrets.token_hex(4)}"
    profile_root = (services.profiles_data_dir / slug).resolve()
    enc_pass = services.encrypt_fn(secrets.token_urlsafe(_KEYRING_PASS_BYTES))
    async with session_factory() as session:
        repo = AccountRepository(session)
        existing = await repo.list_accounts()
        staged = await repo.create_account(
            slug=slug,
            email_label="Pending Google Sign-In",
            xdg_data_dir=str(profile_root),
            dbus_socket_path=str((profile_root / "run" / "dbus.sock").resolve()),
            encrypted_keyring_pass=enc_pass,
            is_default=len(existing) == 0,
            priority=len(existing) + 1,
        )
        await session.commit()
    await callback.answer()
    await _start_oauth_flow(
        callback=callback,
        state=state,
        session_factory=session_factory,
        services=services,
        oauth_store=oauth_store,
        lex=lex,
        account=staged,
        is_new_staged=True,
    )


async def _dispatch_single_account_action(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    act: str,
    target: str,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
    lex: OpsLexicon,
) -> None:
    toast = lex.cb_updated
    if act == "list":
        page = int(target) if target.isdigit() else 0
        text, kb = await _render_accounts_hub(session_factory=session_factory, lex=lex, page=page)
    elif act == "view" and target.isdigit():
        text, kb = await _render_account_card(
            session_factory=session_factory,
            lex=lex,
            account_id=int(target),
        )
    elif act == "set_def" and target.isdigit():
        acc_id = int(target)
        async with session_factory() as session:
            await AccountRepository(session).set_default_account(acc_id)
            await session.commit()
        text, kb = await _render_account_card(
            session_factory=session_factory,
            lex=lex,
            account_id=acc_id,
        )
    elif act == "toggle" and target.isdigit():
        acc_id = int(target)
        async with session_factory() as session:
            repo = AccountRepository(session)
            acc = await repo.get_by_id(acc_id)
            if acc is not None:
                await repo.set_enabled(acc_id, enabled=not acc.is_enabled)
                await session.commit()
        text, kb = await _render_account_card(
            session_factory=session_factory,
            lex=lex,
            account_id=acc_id,
        )
    elif act == "quota" and target.isdigit():
        acc_id = int(target)
        if services.cli_inspector is not None:
            async with session_factory() as session:
                acc = await AccountRepository(session).get_by_id(acc_id)
            if acc is not None:
                with contextlib.suppress(AgyCliError):
                    await _probe_single_account_quota(
                        session_factory=session_factory,
                        inspector=services.cli_inspector,
                        profile_manager=services.profile_manager,
                        account=acc,
                    )
        text, kb = await _render_account_card(
            session_factory=session_factory,
            lex=lex,
            account_id=acc_id,
        )
    elif act == "reauth" and target.isdigit():
        async with session_factory() as session:
            acc = await AccountRepository(session).get_by_id(int(target))
        if acc is not None:
            await callback.answer()
            await _start_oauth_flow(
                callback=callback,
                state=state,
                session_factory=session_factory,
                services=services,
                oauth_store=oauth_store,
                lex=lex,
                account=acc,
                is_new_staged=False,
            )
            return
        text, kb = await _render_accounts_hub(session_factory=session_factory, lex=lex, page=0)
    elif act == "del" and target.isdigit():
        acc_id = int(target)
        async with session_factory() as session:
            repo = AccountRepository(session)
            acc = await repo.get_by_id(acc_id)
            if acc is not None:
                if services.profile_manager is not None:
                    await asyncio.to_thread(services.profile_manager.logout_account, acc)
                await repo.delete_account(acc_id)
                await session.commit()
                await asyncio.to_thread(shutil.rmtree, Path(acc.xdg_data_dir), True)
        toast = lex.cb_account_deleted
        text, kb = await _render_accounts_hub(session_factory=session_factory, lex=lex, page=0)
    else:
        text, kb = await _render_accounts_hub(session_factory=session_factory, lex=lex, page=0)

    if isinstance(callback.message, Message):
        await _safe_edit(callback.message, text, kb)
    await callback.answer(toast)


def _register_host_callbacks(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> None:
    """Registers `OpsHostCb` callbacks for SSH key, passport sync, sudo pass, identities, batch."""

    @router.callback_query(OpsHostCb.filter())
    async def cb_host_action(
        callback: CallbackQuery,
        callback_data: OpsHostCb,
        state: FSMContext,
    ) -> None:
        lex, _lang, _model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        if callback.from_user.id != owner_id:
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        await _dispatch_host_action(
            callback=callback,
            state=state,
            act=callback_data.act,
            target=callback_data.target,
            session_factory=session_factory,
            services=services,
            lex=lex,
        )


async def _delete_host_record(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    alias: str,
) -> None:
    if services.host_onboarding is not None:
        async with session_factory() as session:
            onboarding = HostOnboardingService(
                host_repo=HostRepository(session),
                infra_ssot_dir=services.host_onboarding.passport_path(alias).parent.parent,
                ssh_public_key_path=Path(
                    str(services.default_ssh_key_path) + ".pub"
                    if services.default_ssh_key_path is not None
                    else "/dev/null",
                ),
            )
            await onboarding.delete_host(alias)
            await session.commit()
        return
    async with session_factory() as session:
        await HostRepository(session).delete_host(alias)
        await session.commit()


async def _dispatch_identity_batch_action(
    *,
    state: FSMContext,
    act: str,
    target: str,
    session_factory: async_sessionmaker[AsyncSession],
    lex: OpsLexicon,
) -> tuple[str, InlineKeyboardMarkup]:
    if act == "ids":
        await state.clear()
        return await _render_identities_screen(session_factory=session_factory, lex=lex)
    if act == "id_add":
        await state.set_state(OpsPanelState.await_identity_input)
        return (
            lex.identity_add_prompt.strip(),
            cancel_fsm_kb(lexicon=lex, back_cb=OpsHostCb(act="ids", target="").pack()),
        )
    if act == "id_del" and target:
        async with session_factory() as session:
            await HostRepository(session).delete_identity(target)
            await session.commit()
        return await _render_identities_screen(session_factory=session_factory, lex=lex)
    if act == "batch":
        async with session_factory() as session:
            identities = await HostRepository(session).list_identities()
        pairs = tuple(
            (i.name, i.username if i.username is not None else "root") for i in identities
        )
        text = lex.batch_pick_identity_title if identities else lex.batch_no_identities
        return text, batch_identity_picker_kb(identities=pairs, lexicon=lex)
    if act == "batch_id" and target:
        async with session_factory() as session:
            ident = await HostRepository(session).get_identity_by_name(target)
        if ident is not None:
            await state.set_state(OpsPanelState.await_batch_hosts_input)
            await state.update_data(identity_slug=ident.name)
            user_s = ident.username if ident.username is not None else "root"
            text = lex.batch_hosts_prompt.format(
                slug=html.escape(ident.name),
                username=html.escape(user_s),
            ).strip()
            return text, cancel_fsm_kb(
                lexicon=lex,
                back_cb=OpsPanelCb(act="hosts", target="0").pack(),
            )
    return await render_hosts_page(session_factory=session_factory, lex=lex, page=0)


async def _dispatch_host_action(
    *,
    callback: CallbackQuery,
    state: FSMContext,
    act: str,
    target: str,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    lex: OpsLexicon,
) -> None:
    toast = lex.cb_updated
    if act == "ssh_key":
        text = lex.cp_ssh_key_missing
        if services.host_onboarding is not None:
            with contextlib.suppress(FileNotFoundError):
                pub_key = await services.host_onboarding.get_bot_ssh_public_key()
                text = lex.cp_ssh_key_card.format(pub_key=html.escape(pub_key)).strip()
        kb = back_to_cp_kb(lexicon=lex)
    elif act == "sync" and target:
        await _sync_host_passport(session_factory=session_factory, services=services, alias=target)
        toast = lex.cb_host_synced
        text, kb = await render_host_card_full(
            session_factory=session_factory,
            lex=lex,
            alias=target,
        )
    elif act == "sudo_pass" and target:
        await state.set_state(OpsPanelState.await_host_sudo_password)
        await state.update_data(host_alias=target)
        text = lex.host_sudo_pass_prompt.format(alias=html.escape(target)).strip()
        kb = cancel_fsm_kb(lexicon=lex, back_cb=OpsPanelCb(act="host", target=target).pack())
    elif act == "del" and target:
        await _delete_host_record(session_factory=session_factory, services=services, alias=target)
        toast = lex.cb_host_deleted
        text, kb = await render_hosts_page(session_factory=session_factory, lex=lex, page=0)
    else:
        text, kb = await _dispatch_identity_batch_action(
            state=state,
            act=act,
            target=target,
            session_factory=session_factory,
            lex=lex,
        )

    if isinstance(callback.message, Message):
        await _safe_edit(callback.message, text, kb)
    await callback.answer(toast)


async def _sync_host_passport(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    alias: str,
) -> None:
    if services.host_onboarding is None:
        return
    async with session_factory() as session:
        repo = HostRepository(session)
        host = await repo.get_by_alias(alias)
        if host is None:
            return
        ident = await repo.get_identity_by_id(host.identity_id)
        if ident is None:
            return
        onboarding = HostOnboardingService(
            host_repo=repo,
            infra_ssot_dir=services.host_onboarding.passport_path(alias).parent.parent,
            ssh_public_key_path=Path(
                str(services.default_ssh_key_path) + ".pub"
                if services.default_ssh_key_path is not None
                else "/dev/null",
            ),
        )
        await onboarding.register_host(
            alias=host.alias,
            hostname=host.hostname,
            port=host.port,
            identity_name=ident.name,
            group_tag=host.group_tag if host.group_tag is not None else "default",
            probe_env=dict(os.environ),
        )
        await session.commit()


def _register_setting_callbacks(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> None:
    """Registers `OpsSettingCb` callbacks for Settings, UI language, and 2-level model picker."""

    @router.callback_query(OpsSettingCb.filter())
    async def cb_setting_action(
        callback: CallbackQuery,
        callback_data: OpsSettingCb,
    ) -> None:
        lex, ui_lang, active_model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        if callback.from_user.id != owner_id:
            await callback.answer(lex.cb_owner_only, show_alert=True)
            return
        act = callback_data.act
        target = callback_data.target
        toast = lex.cb_updated

        if act == "lang_menu":
            text = lex.settings_select_lang
            kb = language_picker_kb(current_lang=ui_lang, lexicon=lex)
        elif act == "set_lang" and target in ("ru", "en"):
            async with session_factory() as session:
                updated = await SettingsRepository(session).update_setting(
                    UI_LANGUAGE_KEY,
                    value=target,
                )
                await session.commit()
            lex = (
                services.lexicon_registry.get(updated.ui_language).ops
                if services.lexicon_registry is not None
                else lex
            )
            text = lex.settings_title.format(
                ui_language=html.escape(updated.ui_language),
                default_model=html.escape(updated.default_model),
            ).strip()
            kb = settings_menu_kb(lexicon=lex)
        elif act == "model_groups":
            models = await _load_available_models(
                session_factory=session_factory,
                services=services,
            )
            if not models:
                await callback.answer(lex.models_unavailable, show_alert=True)
                return
            text = lex.settings_select_model.format(current_model=html.escape(active_model))
            kb = default_model_groups_kb(
                models=models,
                current_model=active_model,
                lexicon=lex,
            )
        elif act == "mgrp" and target.isdigit():
            models = await _load_available_models(
                session_factory=session_factory,
                services=services,
            )
            groups = group_models_by_family(models)
            idx = int(target)
            if not (0 <= idx < len(groups)):
                await callback.answer(lex.cb_expired)
                return
            family, variants = groups[idx]
            text = lex.settings_select_variant.format(family=html.escape(family))
            kb = default_model_variants_kb(
                variants=variants,
                current_model=active_model,
                lexicon=lex,
            )
        elif act == "set_model" and target:
            async with session_factory() as session:
                updated = await SettingsRepository(session).update_setting(
                    DEFAULT_MODEL_KEY,
                    value=target,
                )
                await session.commit()
            toast = lex.cb_model_updated.format(model=target)
            text = lex.settings_title.format(
                ui_language=html.escape(updated.ui_language),
                default_model=html.escape(updated.default_model),
            ).strip()
            kb = settings_menu_kb(lexicon=lex)
        else:
            text = lex.settings_title.format(
                ui_language=html.escape(ui_lang),
                default_model=html.escape(active_model),
            ).strip()
            kb = settings_menu_kb(lexicon=lex)

        if isinstance(callback.message, Message):
            await _safe_edit(callback.message, text, kb)
        await callback.answer(toast)


async def _load_available_models(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
) -> tuple[str, ...]:
    if services.cli_inspector is None:
        return ()
    async with session_factory() as session:
        default_acc = await AccountRepository(session).get_default_account()
    if default_acc is None:
        return ()
    try:
        return await services.cli_inspector.list_available_models(default_acc)
    except AgyCliError:
        return ()


def _register_oauth_and_identity_fsm(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
) -> None:
    """Registers FSM text handlers for OAuth code, SSH identity, sudo pass, and batch hosts."""

    @router.message(OpsPanelState.await_oauth_code, F.text)
    async def fsm_oauth_code(message: Message, state: FSMContext) -> None:
        if message.from_user is None or message.from_user.id != owner_id:
            return
        await state.clear()
        lex, _lang, _model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        pending = oauth_store.session
        is_new = oauth_store.is_new_staged
        oauth_store.session = None
        oauth_store.is_new_staged = False
        if pending is None or services.profile_manager is None:
            await message.answer(lex.oauth_unavailable, reply_markup=back_to_cp_kb(lexicon=lex))
            return
        code = (message.text if message.text is not None else "").strip()
        ok, err_msg = await services.profile_manager.try_complete_remote_oauth_flow(pending, code)
        if not ok:
            if is_new:
                await _discard_staged_account(
                    session_factory=session_factory,
                    profile_manager=services.profile_manager,
                    account=pending.account,
                )
            banner = lex.oauth_failed.format(error=html.escape(err_msg[:_ERROR_SUMMARY_MAX_CHARS]))
            text, kb = await _render_accounts_hub(
                session_factory=session_factory,
                lex=lex,
                page=0,
                banner=banner,
            )
            await message.answer(text, reply_markup=kb)
            return
        if services.cli_inspector is not None:
            with contextlib.suppress(AgyCliError):
                await _probe_single_account_quota(
                    session_factory=session_factory,
                    inspector=services.cli_inspector,
                    profile_manager=services.profile_manager,
                    account=pending.account,
                )
        async with session_factory() as session:
            updated = await AccountRepository(session).get_by_id(pending.account.id)
        email = updated.display_email if updated is not None else pending.account.display_email
        banner = lex.oauth_success.format(email=html.escape(email))
        text, kb = await _render_accounts_hub(
            session_factory=session_factory,
            lex=lex,
            page=0,
            banner=banner,
        )
        await message.answer(text, reply_markup=kb)

    @router.message(OpsPanelState.await_identity_input, F.text)
    async def fsm_identity_input(message: Message, state: FSMContext) -> None:
        if message.from_user is None or message.from_user.id != owner_id:
            return
        raw_text = message.text if message.text is not None else ""
        with contextlib.suppress(TelegramBadRequest):
            await message.delete()
        await state.clear()
        lex, _lang, _model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        parsed = parse_identity_line(raw_text)
        if parsed is None:
            text, kb = await _render_identities_screen(
                session_factory=session_factory,
                lex=lex,
                banner=lex.identity_invalid_format,
            )
            await message.answer(text, reply_markup=kb)
            return
        slug, username, sudo_pass = parsed
        sudo_enc = (
            services.encrypt_fn(sudo_pass)
            if sudo_pass is not None and services.encrypt_fn is not None
            else None
        )
        key_path = (
            str(services.default_ssh_key_path)
            if services.default_ssh_key_path is not None
            else "/etc/agy-bot/id_ed25519"
        )
        async with session_factory() as session:
            await HostRepository(session).upsert_identity(
                name=slug,
                username=username,
                private_key_path=key_path,
                public_key="",
                default_sudo_password_enc=sudo_enc,
            )
            await session.commit()
        banner = lex.identity_saved.format(slug=html.escape(slug), username=html.escape(username))
        text, kb = await _render_identities_screen(
            session_factory=session_factory,
            lex=lex,
            banner=banner,
        )
        await message.answer(text, reply_markup=kb)



def _register_host_and_batch_fsm(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> None:
    """Registers FSM text handlers for host sudo password and batch host import."""

    @router.message(OpsPanelState.await_host_sudo_password, F.text)
    async def fsm_host_sudo_password(message: Message, state: FSMContext) -> None:
        if message.from_user is None or message.from_user.id != owner_id:
            return
        raw_pass = (message.text if message.text is not None else "").strip()
        with contextlib.suppress(TelegramBadRequest):
            await message.delete()
        data = await state.get_data()
        await state.clear()
        lex, _lang, _model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        alias = data.get("host_alias")
        if not isinstance(alias, str) or not alias or services.encrypt_fn is None:
            text, kb = await render_hosts_page(session_factory=session_factory, lex=lex, page=0)
            await message.answer(text, reply_markup=kb)
            return
        ciphertext = services.encrypt_fn(raw_pass) if raw_pass else None
        async with session_factory() as session:
            await HostRepository(session).set_sudo_password_enc(alias, ciphertext=ciphertext)
            await session.commit()
        card_text, card_kb = await render_host_card_full(
            session_factory=session_factory,
            lex=lex,
            alias=alias,
        )
        banner = lex.host_sudo_pass_saved.format(alias=html.escape(alias))
        await message.answer(f"{banner}\n\n{card_text}", reply_markup=card_kb)

    @router.message(OpsPanelState.await_batch_hosts_input, F.text)
    async def fsm_batch_hosts_input(message: Message, state: FSMContext) -> None:
        if message.from_user is None or message.from_user.id != owner_id:
            return
        raw_text = message.text if message.text is not None else ""
        data = await state.get_data()
        await state.clear()
        lex, _lang, _model = await _resolve_lexicon(
            session_factory=session_factory,
            fallback_lexicon=fallback_lexicon,
            registry=services.lexicon_registry,
            default_model=default_model,
        )
        slug = data.get("identity_slug")
        if not isinstance(slug, str) or not slug:
            await message.answer(lex.batch_no_identities, reply_markup=back_to_cp_kb(lexicon=lex))
            return
        receipt = await _process_batch_hosts(
            session_factory=session_factory,
            services=services,
            identity_slug=slug,
            raw_text=raw_text,
            lex=lex,
        )
        await message.answer(receipt, reply_markup=back_to_cp_kb(lexicon=lex))


def _register_panel_fsm_handlers(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
    oauth_store: _PendingOAuthStore,
) -> None:
    """Registers all Control Panel FSM text handlers."""
    _register_oauth_and_identity_fsm(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        fallback_lexicon=fallback_lexicon,
        default_model=default_model,
        services=services,
        oauth_store=oauth_store,
    )
    _register_host_and_batch_fsm(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        fallback_lexicon=fallback_lexicon,
        default_model=default_model,
        services=services,
    )

async def _process_batch_hosts(
    *,
    session_factory: async_sessionmaker[AsyncSession],
    services: ControlPanelServices,
    identity_slug: str,
    raw_text: str,
    lex: OpsLexicon,
) -> str:
    async with session_factory() as session:
        ident = await HostRepository(session).get_identity_by_name(identity_slug)
    if ident is None:
        return lex.batch_no_identities
    username = ident.username if ident.username is not None else "root"
    targets = parse_batch_host_lines(
        raw_text,
        username=username,
        private_key_path=ident.private_key_path,
    )
    if not targets:
        return lex.batch_hosts_invalid
    results = await probe_hosts_batch(
        targets,
        env=dict(os.environ),
        max_concurrency=_BATCH_PROBE_CONCURRENCY,
    )
    lines: list[str] = [lex.batch_hosts_receipt_title]
    for target, res in zip(targets, results, strict=True):
        if res.auth_ok:
            async with session_factory() as session:
                repo = HostRepository(session)
                existing = await repo.get_by_alias(target.alias)
                passport = f"infra-{target.alias}.md"
                if existing is None:
                    await repo.create_host(
                        alias=target.alias,
                        hostname=target.hostname_or_ip,
                        port=target.ssh_port,
                        username=target.ssh_user,
                        identity_id=ident.id,
                        passport_path=passport,
                        privilege_mode=res.privilege_mode,
                        arch=res.arch,
                    )
                else:
                    await repo.update_host(
                        target.alias,
                        hostname=target.hostname_or_ip,
                        port=target.ssh_port,
                        username=target.ssh_user,
                        identity_id=ident.id,
                        passport_path=passport,
                    )
                    await repo.update_host_capabilities(
                        target.alias,
                        privilege_mode=res.privilege_mode,
                        arch=res.arch,
                    )
                await session.commit()
            lines.append(
                f"✅ <code>{html.escape(target.alias)}</code> "
                f"({html.escape(res.privilege_mode.value)}, {html.escape(res.arch.value)})",
            )
        else:
            lines.append(
                f"❌ <code>{html.escape(target.alias)}</code>: {html.escape(res.detail[:80])}",
            )
    if services.host_onboarding is not None:
        async with session_factory() as session:
            onboarding = HostOnboardingService(
                host_repo=HostRepository(session),
                infra_ssot_dir=services.host_onboarding.passport_path("_").parent.parent,
                ssh_public_key_path=Path("/dev/null"),
            )
            await onboarding.sync_hosts_index()
    return "\n".join(lines)


def register_control_panel_handlers(
    *,
    router: Router,
    owner_id: int,
    session_factory: async_sessionmaker[AsyncSession],
    agent_runner: AgentRunnerPort,
    fallback_lexicon: OpsLexicon,
    default_model: str,
    services: ControlPanelServices,
) -> None:
    """Attaches all extended Control Panel callbacks and FSM input handlers to `router`."""
    oauth_store = _PendingOAuthStore()
    _register_account_callbacks(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        agent_runner=agent_runner,
        fallback_lexicon=fallback_lexicon,
        default_model=default_model,
        services=services,
        oauth_store=oauth_store,
    )
    _register_host_callbacks(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        fallback_lexicon=fallback_lexicon,
        default_model=default_model,
        services=services,
    )
    _register_setting_callbacks(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        fallback_lexicon=fallback_lexicon,
        default_model=default_model,
        services=services,
    )
    _register_panel_fsm_handlers(
        router=router,
        owner_id=owner_id,
        session_factory=session_factory,
        fallback_lexicon=fallback_lexicon,
        default_model=default_model,
        services=services,
        oauth_store=oauth_store,
    )
