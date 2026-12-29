"""Inline keyboards for button-first Antigravity Ops Control Panel, topic menu, and sudo.

Responsibility:
    Builds pure `InlineKeyboardMarkup` keyboards using typed `OpsLexicon` labels:
    - Control Panel (`control_panel_kb`, `accounts_hub_kb`, `account_card_kb`,
      `oauth_url_kb`, `hosts_list_kb`, `host_card_kb`, `identities_list_kb`,
      `batch_identity_picker_kb`, `settings_menu_kb`, `language_picker_kb`,
      `default_model_groups_kb`, `default_model_variants_kb`, `automations_panel_kb`).
    - Reusable 2-level deterministic model family grouper (`group_models_by_family`).
    - Workspace topic passport (`topic_menu_kb`, `topic_passport_kb`,
      `topic_model_groups_kb`, `topic_model_variants_kb`, `topic_accounts_kb`,
      `topic_sessions_kb`, `staged_media_kb`, `live_progress_kb`).
    - Interactive sudo approval (`sudo_approval_kb`, `sudo_revoke_kb`).

Invariants:
    - Pure functions with zero I/O or global state.
    - Every callback payload fits strictly under Telegram's 64-byte limit.

Dependencies:
    collections.abc, dataclasses, typing, aiogram.types,
    bot_core.application.sudo_cache, bot_core.domain.ops_enums,
    bot_core.lexicon.schema, bot_core.presentation.ops_callbacks.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup

from bot_core.application.sudo_cache import SudoGrantSnapshot
from bot_core.domain.ops_enums import AutomationStatus, SudoPolicy
from bot_core.lexicon.schema import OpsLexicon
from bot_core.presentation.ops_callbacks import (
    OpsAccountCb,
    OpsHostCb,
    OpsPanelCb,
    OpsSettingCb,
    OpsTopicArgCb,
    OpsTopicCb,
    SudoDecisionCb,
)

__all__: Final[tuple[str, ...]] = (
    "AccountButtonItem",
    "AutomationButtonItem",
    "SessionButtonItem",
    "account_card_kb",
    "accounts_hub_kb",
    "automations_panel_kb",
    "back_to_cp_kb",
    "batch_identity_picker_kb",
    "cancel_fsm_kb",
    "control_panel_kb",
    "default_model_groups_kb",
    "default_model_variants_kb",
    "group_models_by_family",
    "host_card_kb",
    "hosts_list_kb",
    "identities_list_kb",
    "language_picker_kb",
    "live_progress_kb",
    "oauth_url_kb",
    "policy_label",
    "settings_menu_kb",
    "staged_media_kb",
    "sudo_approval_kb",
    "sudo_revoke_kb",
    "topic_accounts_kb",
    "topic_menu_kb",
    "topic_model_groups_kb",
    "topic_model_variants_kb",
    "topic_passport_kb",
    "topic_sessions_kb",
)

_HOST_COLS: Final[int] = 2
_HOSTS_PAGE_SIZE: Final[int] = 6
_ACCOUNTS_PAGE_SIZE: Final[int] = 5
_MIN_FAMILY_GROUP_SIZE: Final[int] = 2
_SESSIONS_DISPLAY_LIMIT: Final[int] = 10
_SHORT_ID_CHARS: Final[int] = 8


@dataclass(frozen=True, slots=True)
class AccountButtonItem:
    """Compact account descriptor for paginated account keyboards."""

    account_id: int
    display_email: str
    is_default: bool
    is_enabled: bool
    min_quota_pct: int | None


@dataclass(frozen=True, slots=True)
class AutomationButtonItem:
    """Compact automation descriptor for the automations manager keyboard."""

    automation_id: int
    name: str
    status: AutomationStatus


@dataclass(frozen=True, slots=True)
class SessionButtonItem:
    """Compact session descriptor for the topic session history keyboard."""

    conversation_id: str
    turns_count: int
    cumulative_tokens: int
    is_active: bool


def policy_label(policy: SudoPolicy, lexicon: OpsLexicon) -> str:
    """Returns the localized badge for a host's `SudoPolicy`."""
    if policy is SudoPolicy.AUTO_ALLOW:
        return lexicon.policy_auto
    if policy is SudoPolicy.ASK_ALWAYS:
        return lexicon.policy_always
    return lexicon.policy_ask


def group_models_by_family(
    models: Sequence[str],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Deterministically groups models sharing a base prefix via `.rsplit('-', 1)`."""
    prefix_buckets: dict[str, list[str]] = {}
    for slug in models:
        base = slug.rsplit("-", 1)[0] if "-" in slug else slug
        if base not in prefix_buckets:
            prefix_buckets[base] = []
        prefix_buckets[base].append(slug)

    grouped: list[tuple[str, tuple[str, ...]]] = []
    emitted_bases: set[str] = set()
    for slug in models:
        base = slug.rsplit("-", 1)[0] if "-" in slug else slug
        bucket = prefix_buckets[base]
        if len(bucket) >= _MIN_FAMILY_GROUP_SIZE:
            if base not in emitted_bases:
                emitted_bases.add(base)
                grouped.append((base, tuple(bucket)))
        else:
            grouped.append((slug, (slug,)))
    return tuple(grouped)


def control_panel_kb(*, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the main Control Panel keyboard (General / DM)."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_refresh,
                    callback_data=OpsPanelCb(act="home", target="").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_cp_probe_quotas,
                    callback_data=OpsAccountCb(act="probe_all", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_new_topic,
                    callback_data=OpsPanelCb(act="new_topic", target="").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_cp_accounts,
                    callback_data=OpsAccountCb(act="list", target="0").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_hosts,
                    callback_data=OpsPanelCb(act="hosts", target="0").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_cp_automations,
                    callback_data=OpsPanelCb(act="autos", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cp_settings,
                    callback_data=OpsSettingCb(act="menu", target="").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_cp_ssh_key,
                    callback_data=OpsHostCb(act="ssh_key", target="").pack(),
                ),
            ],
        ],
    )


def back_to_cp_kb(*, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds a single Back-to-Control-Panel button keyboard."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_back_cp,
                    callback_data=OpsPanelCb(act="home", target="").pack(),
                ),
            ],
        ],
    )


def cancel_fsm_kb(*, lexicon: OpsLexicon, back_cb: str) -> InlineKeyboardMarkup:
    """Builds a single Cancel button returning to `back_cb`."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_cancel_action,
                    callback_data=back_cb,
                ),
            ],
        ],
    )


def accounts_hub_kb(
    *,
    accounts: Sequence[AccountButtonItem],
    page: int = 0,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the paginated Google Accounts & OAuth hub keyboard."""
    total = len(accounts)
    max_page = max(0, (total - 1) // _ACCOUNTS_PAGE_SIZE) if total > 0 else 0
    curr_page = max(0, min(page, max_page))
    start_idx = curr_page * _ACCOUNTS_PAGE_SIZE
    page_items = accounts[start_idx : start_idx + _ACCOUNTS_PAGE_SIZE]

    rows: list[list[InlineKeyboardButton]] = []
    for acc in page_items:
        prefix = "⭐ " if acc.is_default else ("👤 " if acc.is_enabled else "⏸ ")
        quota_suffix = f" ({acc.min_quota_pct}%)" if acc.min_quota_pct is not None else ""
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{prefix}{acc.display_email}{quota_suffix}",
                    callback_data=OpsAccountCb(act="view", target=str(acc.account_id)).pack(),
                ),
            ],
        )

    if total > _ACCOUNTS_PAGE_SIZE:
        nav_row: list[InlineKeyboardButton] = []
        if curr_page > 0:
            nav_row.append(
                InlineKeyboardButton(
                    text="⬅️",
                    callback_data=OpsAccountCb(act="list", target=str(curr_page - 1)).pack(),
                ),
            )
        nav_row.append(
            InlineKeyboardButton(
                text=f"{curr_page + 1}/{max_page + 1}",
                callback_data=OpsAccountCb(act="noop", target="").pack(),
            ),
        )
        if curr_page < max_page:
            nav_row.append(
                InlineKeyboardButton(
                    text="➡️",
                    callback_data=OpsAccountCb(act="list", target=str(curr_page + 1)).pack(),
                ),
            )
        rows.append(nav_row)

    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_acc_add_oauth,
                callback_data=OpsAccountCb(act="add", target="").pack(),
            ),
        ],
    )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_cp,
                callback_data=OpsPanelCb(act="home", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def account_card_kb(
    *,
    account_id: int,
    is_default: bool,
    is_enabled: bool,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the single Google Account management card keyboard."""
    rows: list[list[InlineKeyboardButton]] = []
    if not is_default:
        rows.append(
            [
                InlineKeyboardButton(
                    text=lexicon.btn_acc_make_default,
                    callback_data=OpsAccountCb(act="set_def", target=str(account_id)).pack(),
                ),
            ],
        )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_acc_check_quota,
                callback_data=OpsAccountCb(act="quota", target=str(account_id)).pack(),
            ),
            InlineKeyboardButton(
                text=lexicon.btn_acc_reauth,
                callback_data=OpsAccountCb(act="reauth", target=str(account_id)).pack(),
            ),
        ],
    )
    toggle_text = lexicon.btn_acc_disable if is_enabled else lexicon.btn_acc_enable
    rows.append(
        [
            InlineKeyboardButton(
                text=toggle_text,
                callback_data=OpsAccountCb(act="toggle", target=str(account_id)).pack(),
            ),
            InlineKeyboardButton(
                text=lexicon.btn_acc_delete,
                callback_data=OpsAccountCb(act="del", target=str(account_id)).pack(),
            ),
        ],
    )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_accounts,
                callback_data=OpsAccountCb(act="list", target="0").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def oauth_url_kb(*, auth_url: str, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the OAuth browser launch URL button and Cancel button."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text=lexicon.btn_oauth_open_url, url=auth_url)],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_oauth_cancel,
                    callback_data=OpsAccountCb(act="cancel_oauth", target="").pack(),
                ),
            ],
        ],
    )


def hosts_list_kb(
    *,
    hosts: tuple[tuple[str, SudoPolicy], ...],
    lexicon: OpsLexicon,
    page: int = 0,
    show_management_row: bool = True,
) -> InlineKeyboardMarkup:
    """Builds a paginated 2-column host picker with SSH identities & batch import."""
    total = len(hosts)
    max_page = max(0, (total - 1) // _HOSTS_PAGE_SIZE) if total > 0 else 0
    curr_page = max(0, min(page, max_page))
    start_idx = curr_page * _HOSTS_PAGE_SIZE
    page_hosts = hosts[start_idx : start_idx + _HOSTS_PAGE_SIZE]

    rows: list[list[InlineKeyboardButton]] = []
    current_row: list[InlineKeyboardButton] = []
    for alias, pol in page_hosts:
        badge = policy_label(pol, lexicon).split(" ", 1)[0]
        current_row.append(
            InlineKeyboardButton(
                text=f"{badge} {alias}",
                callback_data=OpsPanelCb(act="host", target=alias).pack(),
            ),
        )
        if len(current_row) == _HOST_COLS:
            rows.append(current_row)
            current_row = []
    if current_row:
        rows.append(current_row)

    if total > _HOSTS_PAGE_SIZE:
        nav_row: list[InlineKeyboardButton] = []
        if curr_page > 0:
            nav_row.append(
                InlineKeyboardButton(
                    text="⬅️",
                    callback_data=OpsPanelCb(act="hosts", target=str(curr_page - 1)).pack(),
                ),
            )
        nav_row.append(
            InlineKeyboardButton(
                text=f"{curr_page + 1}/{max_page + 1}",
                callback_data=OpsAccountCb(act="noop", target="").pack(),
            ),
        )
        if curr_page < max_page:
            nav_row.append(
                InlineKeyboardButton(
                    text="➡️",
                    callback_data=OpsPanelCb(act="hosts", target=str(curr_page + 1)).pack(),
                ),
            )
        rows.append(nav_row)

    if show_management_row:
        rows.append(
            [
                InlineKeyboardButton(
                    text=lexicon.btn_hosts_identities,
                    callback_data=OpsHostCb(act="ids", target="").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_hosts_batch_add,
                    callback_data=OpsHostCb(act="batch", target="").pack(),
                ),
            ],
        )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_cp,
                callback_data=OpsPanelCb(act="home", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def host_card_kb(
    *,
    host_alias: str,
    policy: SudoPolicy,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the single-host card with sudo policy cycle, passport sync, sudo pass, and delete."""
    pol_text = policy_label(policy, lexicon)
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_host_sudo_cycle.format(policy=pol_text),
                    callback_data=OpsPanelCb(act="host_sudo", target=host_alias).pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_host_sync_passport,
                    callback_data=OpsHostCb(act="sync", target=host_alias).pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_host_set_sudo_pass,
                    callback_data=OpsHostCb(act="sudo_pass", target=host_alias).pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_host_delete,
                    callback_data=OpsHostCb(act="del", target=host_alias).pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_back_hosts,
                    callback_data=OpsPanelCb(act="hosts", target="0").pack(),
                ),
            ],
        ],
    )


def identities_list_kb(
    *,
    identity_slugs: Sequence[str],
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the SSH identities list keyboard with delete, add, and back buttons."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=lexicon.btn_id_delete.format(slug=slug),
                callback_data=OpsHostCb(act="id_del", target=slug).pack(),
            ),
        ]
        for slug in identity_slugs
    ]
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_id_add,
                callback_data=OpsHostCb(act="id_add", target="").pack(),
            ),
        ],
    )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_hosts,
                callback_data=OpsPanelCb(act="hosts", target="0").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def batch_identity_picker_kb(
    *,
    identities: Sequence[tuple[str, str]],
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the SSH identity picker for batch host import."""
    rows: list[list[InlineKeyboardButton]] = []
    if not identities:
        rows.append(
            [
                InlineKeyboardButton(
                    text=lexicon.btn_id_add,
                    callback_data=OpsHostCb(act="id_add", target="").pack(),
                ),
            ],
        )
    else:
        for slug, username in identities:
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"🔑 {slug} ({username})",
                        callback_data=OpsHostCb(act="batch_id", target=slug).pack(),
                    ),
                ],
            )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_hosts,
                callback_data=OpsPanelCb(act="hosts", target="0").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def settings_menu_kb(*, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the Settings hub keyboard (UI language & default model)."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_set_language,
                    callback_data=OpsSettingCb(act="lang_menu", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_set_default_model,
                    callback_data=OpsSettingCb(act="model_groups", target="").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_back_cp,
                    callback_data=OpsPanelCb(act="home", target="").pack(),
                ),
            ],
        ],
    )


def language_picker_kb(
    *,
    current_lang: str,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the UI language selector keyboard."""
    ru_mark = "✅ " if current_lang == "ru" else ""
    en_mark = "✅ " if current_lang == "en" else ""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"{ru_mark}{lexicon.btn_lang_ru}",
                    callback_data=OpsSettingCb(act="set_lang", target="ru").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=f"{en_mark}{lexicon.btn_lang_en}",
                    callback_data=OpsSettingCb(act="set_lang", target="en").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_back_settings,
                    callback_data=OpsSettingCb(act="menu", target="").pack(),
                ),
            ],
        ],
    )


def default_model_groups_kb(
    *,
    models: Sequence[str],
    current_model: str,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the level-1 family picker for Control Panel default model."""
    rows: list[list[InlineKeyboardButton]] = []
    for idx, (family_label, variants) in enumerate(group_models_by_family(models)):
        if len(variants) == 1:
            slug = variants[0]
            mark = "✅ " if slug == current_model else ""
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{mark}🧠 {slug}",
                        callback_data=OpsSettingCb(act="set_model", target=slug).pack(),
                    ),
                ],
            )
        else:
            mark = "✅ " if current_model in variants else "📂 "
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{mark}{family_label} ({len(variants)})",
                        callback_data=OpsSettingCb(act="mgrp", target=str(idx)).pack(),
                    ),
                ],
            )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_settings,
                callback_data=OpsSettingCb(act="menu", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def default_model_variants_kb(
    *,
    variants: Sequence[str],
    current_model: str,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the level-2 variant picker for Control Panel default model."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=f"{'✅ ' if slug == current_model else ''}{slug}",
                callback_data=OpsSettingCb(act="set_model", target=slug).pack(),
            ),
        ]
        for slug in variants
    ]
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_model_groups,
                callback_data=OpsSettingCb(act="model_groups", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def automations_panel_kb(
    *,
    items: tuple[tuple[int, str], ...] = (),
    detailed_items: Sequence[AutomationButtonItem] | None = None,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the automations manager keyboard (pause/resume + delete)."""
    rows: list[list[InlineKeyboardButton]] = []
    if detailed_items is not None:
        for item in detailed_items:
            is_paused = item.status is AutomationStatus.PAUSED
            toggle_act = "auto_resume" if is_paused else "auto_stop"
            toggle_icon = lexicon.btn_auto_resume if is_paused else lexicon.btn_auto_pause
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{toggle_icon} {item.name}",
                        callback_data=OpsPanelCb(
                            act=toggle_act,
                            target=str(item.automation_id),
                        ).pack(),
                    ),
                    InlineKeyboardButton(
                        text=lexicon.btn_auto_delete,
                        callback_data=OpsPanelCb(
                            act="auto_del",
                            target=str(item.automation_id),
                        ).pack(),
                    ),
                ],
            )
    else:
        for auto_id, name in items:
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"⏹ {name}",
                        callback_data=OpsPanelCb(act="auto_stop", target=str(auto_id)).pack(),
                    ),
                ],
            )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_cp,
                callback_data=OpsPanelCb(act="home", target="").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def topic_menu_kb(
    *,
    topic_id: int,
    snapshot: SudoGrantSnapshot,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the compact workspace topic menu card (zero slash commands)."""
    sudo_btn_text = (
        lexicon.btn_topic_sudo_on if snapshot.has_any_grant else lexicon.btn_topic_sudo_off
    )
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_topic_new_session,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="new").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_topic_sessions,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="sessions").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_topic_model,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="models").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_topic_account,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="accounts").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=sudo_btn_text,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="toggle_sudo").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_topic_side_question,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="btw").pack(),
                ),
            ],
            [
                InlineKeyboardButton(
                    text=lexicon.btn_topic_archive,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="archive").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_topic_refresh,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="refresh").pack(),
                ),
            ],
        ],
    )


def topic_passport_kb(
    *,
    topic_id: int,
    snapshot: SudoGrantSnapshot,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Alias for the full workspace topic passport inline keyboard."""
    return topic_menu_kb(topic_id=topic_id, snapshot=snapshot, lexicon=lexicon)


def topic_model_groups_kb(
    *,
    topic_id: int,
    models: Sequence[str],
    current_model: str,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the level-1 model family selector for a workspace topic."""
    rows: list[list[InlineKeyboardButton]] = []
    for idx, (family_label, variants) in enumerate(group_models_by_family(models)):
        if len(variants) == 1:
            slug = variants[0]
            mark = "✅ " if slug == current_model else ""
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{mark}🧠 {slug}",
                        callback_data=OpsTopicArgCb(
                            topic_id=topic_id,
                            act="set_model",
                            arg=slug,
                        ).pack(),
                    ),
                ],
            )
        else:
            mark = "✅ " if current_model in variants else "📂 "
            rows.append(
                [
                    InlineKeyboardButton(
                        text=f"{mark}{family_label} ({len(variants)})",
                        callback_data=OpsTopicArgCb(
                            topic_id=topic_id,
                            act="mgrp",
                            arg=str(idx),
                        ).pack(),
                    ),
                ],
            )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_topic_back_card,
                callback_data=OpsTopicCb(topic_id=topic_id, act="refresh").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def topic_model_variants_kb(
    *,
    topic_id: int,
    variants: Sequence[str],
    current_model: str,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the level-2 model variant selector for a workspace topic."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=f"{'✅ ' if slug == current_model else ''}{slug}",
                callback_data=OpsTopicArgCb(
                    topic_id=topic_id,
                    act="set_model",
                    arg=slug,
                ).pack(),
            ),
        ]
        for slug in variants
    ]
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_back_model_groups,
                callback_data=OpsTopicCb(topic_id=topic_id, act="models").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def topic_accounts_kb(
    *,
    topic_id: int,
    accounts: Sequence[AccountButtonItem],
    active_account_id: int | None,
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the Google account switcher for a workspace topic."""
    rows: list[list[InlineKeyboardButton]] = []
    for acc in accounts:
        mark = "✅ " if acc.account_id == active_account_id else ""
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{mark}👤 {acc.display_email}",
                    callback_data=OpsTopicArgCb(
                        topic_id=topic_id,
                        act="set_acc",
                        arg=str(acc.account_id),
                    ).pack(),
                ),
            ],
        )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_topic_back_card,
                callback_data=OpsTopicCb(topic_id=topic_id, act="refresh").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def topic_sessions_kb(
    *,
    topic_id: int,
    sessions: Sequence[SessionButtonItem],
    lexicon: OpsLexicon,
) -> InlineKeyboardMarkup:
    """Builds the session history switcher for a workspace topic."""
    rows: list[list[InlineKeyboardButton]] = []
    for sess in sessions[:_SESSIONS_DISPLAY_LIMIT]:
        mark = "🟢 " if sess.is_active else ""
        short_id = sess.conversation_id[:_SHORT_ID_CHARS]
        tok_k = sess.cumulative_tokens / 1000.0
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"{mark}{short_id} ({sess.turns_count}t · {tok_k:.1f}k)",
                    callback_data=OpsTopicArgCb(
                        topic_id=topic_id,
                        act="resume",
                        arg=sess.conversation_id[:36],
                    ).pack(),
                ),
            ],
        )
    rows.append(
        [
            InlineKeyboardButton(
                text=lexicon.btn_topic_back_card,
                callback_data=OpsTopicCb(topic_id=topic_id, act="refresh").pack(),
            ),
        ],
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def staged_media_kb(*, topic_id: int, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the Send/Clear inline buttons for staged media without caption."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_staged_send,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="flush_files").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_staged_clear,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="clear_files").pack(),
                ),
            ],
        ],
    )


def live_progress_kb(*, topic_id: int, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds the single Stop button attached to a live turn progress message."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_topic_stop_turn,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="cancel").pack(),
                ),
            ],
        ],
    )


def sudo_approval_kb(
    *,
    request_token: str,
    host_alias: str,
    lexicon: OpsLexicon,
    allow_persistent: bool = True,
) -> InlineKeyboardMarkup:
    """Builds the clean 2-row sudo prompt keyboard (or 1-row on ASK_ALWAYS hosts)."""
    rows: list[list[InlineKeyboardButton]] = [
        [
            InlineKeyboardButton(
                text=lexicon.btn_sudo_once,
                callback_data=SudoDecisionCb(req=request_token, act="once").pack(),
            ),
            InlineKeyboardButton(
                text=lexicon.btn_sudo_deny,
                callback_data=SudoDecisionCb(req=request_token, act="deny").pack(),
            ),
        ],
    ]
    if allow_persistent:
        rows.append(
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_host.format(host=host_alias),
                    callback_data=SudoDecisionCb(req=request_token, act="host").pack(),
                ),
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_topic,
                    callback_data=SudoDecisionCb(req=request_token, act="topic").pack(),
                ),
            ],
        )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def sudo_revoke_kb(*, topic_id: int, lexicon: OpsLexicon) -> InlineKeyboardMarkup:
    """Builds a compact 1-tap revoke button attached after a persistent sudo grant."""
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=lexicon.btn_sudo_revoke,
                    callback_data=OpsTopicCb(topic_id=topic_id, act="toggle_sudo").pack(),
                ),
            ],
        ],
    )
