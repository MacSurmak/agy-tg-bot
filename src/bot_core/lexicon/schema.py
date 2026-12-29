"""Pydantic v2 schema defining every UI string key across all supported languages.

Responsibility:
    Serves as the typed Single Source of Truth (SSOT) for the presentation layer:
    every user-facing text, button label, and command description must be declared
    as a field on one of these frozen models.

Invariants:
    - `extra="forbid"` rejects undeclared or misspelled YAML keys at boot time.
    - All fields are non-empty strings.

Dependencies:
    pydantic.

Extension Point:
    Add a new frozen section model (e.g. `WeatherLexicon`) and attach it to
    `LexiconSchema`, then add `locales/{lang}/weather.yaml` for each language.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class _LexiconSection(BaseModel):
    """Base frozen section rejecting extra keys."""

    model_config = ConfigDict(frozen=True, extra="forbid")


class CommonLexicon(_LexiconSection):
    """Core user-facing commands, menus, timezone selector, and navigation buttons."""

    cmd_start_desc: str = Field(min_length=1)
    cmd_help_desc: str = Field(min_length=1)
    cmd_lang_desc: str = Field(min_length=1)
    cmd_cancel_desc: str = Field(min_length=1)
    cmd_admin_desc: str = Field(min_length=1)

    main_menu_title: str = Field(min_length=1)
    invite_activated: str = Field(min_length=1)
    invite_invalid: str = Field(min_length=1)
    help_text: str = Field(min_length=1)
    lang_choose: str = Field(min_length=1)
    lang_updated: str = Field(min_length=1)
    cancel_done: str = Field(min_length=1)
    cancel_nothing: str = Field(min_length=1)
    fallback_hint: str = Field(min_length=1)

    btn_help: str = Field(min_length=1)
    btn_lang: str = Field(min_length=1)
    btn_admin: str = Field(min_length=1)
    btn_back_main: str = Field(min_length=1)
    btn_cancel: str = Field(min_length=1)
    btn_lang_ru: str = Field(min_length=1)
    btn_lang_en: str = Field(min_length=1)


class AdminLexicon(_LexiconSection):
    """Administrator panel texts, user management, search, invites, broadcast, and alerts."""

    panel_title: str = Field(min_length=1)
    users_title: str = Field(min_length=1)
    users_empty: str = Field(min_length=1)
    user_search_prompt: str = Field(min_length=1)
    user_search_empty: str = Field(min_length=1)
    user_search_results: str = Field(min_length=1)
    user_card: str = Field(min_length=1)
    user_toggled: str = Field(min_length=1)
    user_ban_updated: str = Field(min_length=1)
    invites_title: str = Field(min_length=1)
    invites_empty: str = Field(min_length=1)
    invite_created: str = Field(min_length=1)
    invite_revoked: str = Field(min_length=1)
    broadcast_prompt: str = Field(min_length=1)
    broadcast_confirm: str = Field(min_length=1)
    broadcast_done: str = Field(min_length=1)
    alert_error_title: str = Field(min_length=1)

    btn_users: str = Field(min_length=1)
    btn_invites: str = Field(min_length=1)
    btn_invite: str = Field(min_length=1)
    btn_broadcast: str = Field(min_length=1)
    btn_search_user: str = Field(min_length=1)
    btn_ban: str = Field(min_length=1)
    btn_unban: str = Field(min_length=1)
    btn_grant_access: str = Field(min_length=1)
    btn_revoke_access: str = Field(min_length=1)
    btn_back_users: str = Field(min_length=1)
    btn_confirm_send: str = Field(min_length=1)
    btn_back_admin: str = Field(min_length=1)
    status_active: str = Field(min_length=1)
    status_blocked: str = Field(min_length=1)
    status_banned: str = Field(min_length=1)
    status_unbanned: str = Field(min_length=1)
    status_yes: str = Field(min_length=1)
    status_no: str = Field(min_length=1)


class ErrorsLexicon(_LexiconSection):
    """Access control, ban, rate-limit, and unexpected error messages."""

    access_denied: str = Field(min_length=1)
    access_denied_alert: str = Field(min_length=1)
    user_banned: str = Field(min_length=1)
    user_banned_alert: str = Field(min_length=1)
    throttling_warning: str = Field(min_length=1)
    callback_locked: str = Field(min_length=1)
    unexpected_error: str = Field(min_length=1)


class OpsLexicon(_LexiconSection):
    """Button-first Antigravity Ops UI texts (Control Panel, accounts, hosts, settings, topics)."""

    # Control Panel main buttons
    btn_cp_new_topic: str = Field(min_length=1)
    btn_cp_hosts: str = Field(min_length=1)
    btn_cp_automations: str = Field(min_length=1)
    btn_cp_refresh: str = Field(min_length=1)
    btn_cp_accounts: str = Field(min_length=1)
    btn_cp_probe_quotas: str = Field(min_length=1)
    btn_cp_settings: str = Field(min_length=1)
    btn_cp_ssh_key: str = Field(min_length=1)
    btn_back_cp: str = Field(min_length=1)
    btn_back_hosts: str = Field(min_length=1)
    btn_back_accounts: str = Field(min_length=1)
    btn_back_settings: str = Field(min_length=1)
    btn_back_model_groups: str = Field(min_length=1)
    btn_cancel_action: str = Field(min_length=1)

    # Accounts & OAuth buttons
    btn_acc_add_oauth: str = Field(min_length=1)
    btn_acc_make_default: str = Field(min_length=1)
    btn_acc_reauth: str = Field(min_length=1)
    btn_acc_check_quota: str = Field(min_length=1)
    btn_acc_enable: str = Field(min_length=1)
    btn_acc_disable: str = Field(min_length=1)
    btn_acc_delete: str = Field(min_length=1)
    btn_oauth_open_url: str = Field(min_length=1)
    btn_oauth_cancel: str = Field(min_length=1)

    # Hosts & SSH Identities buttons
    btn_host_sudo_cycle: str = Field(min_length=1)
    btn_host_sync_passport: str = Field(min_length=1)
    btn_host_set_sudo_pass: str = Field(min_length=1)
    btn_host_delete: str = Field(min_length=1)
    btn_hosts_identities: str = Field(min_length=1)
    btn_hosts_batch_add: str = Field(min_length=1)
    btn_id_add: str = Field(min_length=1)
    btn_id_delete: str = Field(min_length=1)

    # Settings buttons
    btn_set_language: str = Field(min_length=1)
    btn_set_default_model: str = Field(min_length=1)
    btn_lang_ru: str = Field(min_length=1)
    btn_lang_en: str = Field(min_length=1)

    # Automations buttons
    btn_auto_pause: str = Field(min_length=1)
    btn_auto_resume: str = Field(min_length=1)
    btn_auto_delete: str = Field(min_length=1)

    # Workspace Topic buttons
    btn_topic_new_session: str = Field(min_length=1)
    btn_topic_sessions: str = Field(min_length=1)
    btn_topic_model: str = Field(min_length=1)
    btn_topic_account: str = Field(min_length=1)
    btn_topic_sudo_off: str = Field(min_length=1)
    btn_topic_sudo_on: str = Field(min_length=1)
    btn_topic_side_question: str = Field(min_length=1)
    btn_topic_archive: str = Field(min_length=1)
    btn_topic_refresh: str = Field(min_length=1)
    btn_topic_back_card: str = Field(min_length=1)
    btn_topic_stop_turn: str = Field(min_length=1)
    btn_staged_send: str = Field(min_length=1)
    btn_staged_clear: str = Field(min_length=1)

    # Sudo approval buttons & policies
    btn_sudo_once: str = Field(min_length=1)
    btn_sudo_host: str = Field(min_length=1)
    btn_sudo_topic: str = Field(min_length=1)
    btn_sudo_deny: str = Field(min_length=1)
    btn_sudo_revoke: str = Field(min_length=1)

    policy_auto: str = Field(min_length=1)
    policy_ask: str = Field(min_length=1)
    policy_always: str = Field(min_length=1)

    # Control Panel screens
    cp_title: str = Field(min_length=1)
    cp_dashboard: str = Field(min_length=1)
    cp_ssh_key_card: str = Field(min_length=1)
    cp_ssh_key_missing: str = Field(min_length=1)

    # Accounts screens
    accounts_title: str = Field(min_length=1)
    accounts_empty: str = Field(min_length=1)
    account_card: str = Field(min_length=1)
    account_role_default: str = Field(min_length=1)
    account_role_secondary: str = Field(min_length=1)
    account_status_enabled: str = Field(min_length=1)
    account_status_disabled: str = Field(min_length=1)
    oauth_preparing: str = Field(min_length=1)
    oauth_instructions: str = Field(min_length=1)
    oauth_success: str = Field(min_length=1)
    oauth_failed: str = Field(min_length=1)
    oauth_unavailable: str = Field(min_length=1)

    # Hosts & Identities screens
    hosts_title: str = Field(min_length=1)
    hosts_empty: str = Field(min_length=1)
    host_card: str = Field(min_length=1)
    host_card_full: str = Field(min_length=1)
    host_sudo_pass_prompt: str = Field(min_length=1)
    host_sudo_pass_saved: str = Field(min_length=1)
    identities_title: str = Field(min_length=1)
    identities_empty: str = Field(min_length=1)
    identity_add_prompt: str = Field(min_length=1)
    identity_invalid_format: str = Field(min_length=1)
    identity_saved: str = Field(min_length=1)
    batch_pick_identity_title: str = Field(min_length=1)
    batch_no_identities: str = Field(min_length=1)
    batch_hosts_prompt: str = Field(min_length=1)
    batch_hosts_invalid: str = Field(min_length=1)
    batch_hosts_receipt_title: str = Field(min_length=1)

    # Settings screens
    settings_title: str = Field(min_length=1)
    settings_select_lang: str = Field(min_length=1)
    settings_select_model: str = Field(min_length=1)
    settings_select_variant: str = Field(min_length=1)
    models_unavailable: str = Field(min_length=1)

    # Automations screens
    automations_title: str = Field(min_length=1)
    automations_empty: str = Field(min_length=1)

    # Workspace Topic screens
    topic_card: str = Field(min_length=1)
    topic_passport: str = Field(min_length=1)
    topic_sudo_carte_blanche: str = Field(min_length=1)
    topic_sudo_hosts: str = Field(min_length=1)
    topic_sudo_prompt: str = Field(min_length=1)
    topic_sessions_title: str = Field(min_length=1)
    topic_sessions_empty: str = Field(min_length=1)
    topic_accounts_title: str = Field(min_length=1)
    topic_side_question_prompt: str = Field(min_length=1)
    topic_staged_media_card: str = Field(min_length=1)
    topic_staged_default_prompt: str = Field(min_length=1)

    # Sudo prompts
    sudo_prompt: str = Field(min_length=1)
    sudo_decision_once: str = Field(min_length=1)
    sudo_decision_host: str = Field(min_length=1)
    sudo_decision_topic: str = Field(min_length=1)
    sudo_decision_deny: str = Field(min_length=1)
    sudo_decision_expired: str = Field(min_length=1)

    # Toasts & misc
    cb_owner_only: str = Field(min_length=1)
    cb_accepted: str = Field(min_length=1)
    cb_expired: str = Field(min_length=1)
    cb_updated: str = Field(min_length=1)
    cb_session_reset: str = Field(min_length=1)
    cb_session_resumed: str = Field(min_length=1)
    cb_turn_stopped: str = Field(min_length=1)
    cb_auto_paused: str = Field(min_length=1)
    cb_auto_resumed: str = Field(min_length=1)
    cb_auto_deleted: str = Field(min_length=1)
    cb_probing_quotas: str = Field(min_length=1)
    cb_oauth_canceled: str = Field(min_length=1)
    cb_account_deleted: str = Field(min_length=1)
    cb_host_synced: str = Field(min_length=1)
    cb_host_deleted: str = Field(min_length=1)
    cb_model_updated: str = Field(min_length=1)
    cb_account_switched: str = Field(min_length=1)
    cb_topic_archived: str = Field(min_length=1)
    cb_staged_cleared: str = Field(min_length=1)
    cb_action_canceled: str = Field(min_length=1)
    new_topic_default_title: str = Field(min_length=1)
    cb_topic_created: str = Field(min_length=1)
    cb_topic_forum_only: str = Field(min_length=1)


class LexiconSchema(_LexiconSection):
    """Complete typed UI string bundle for a single language."""

    common: CommonLexicon
    admin: AdminLexicon
    errors: ErrorsLexicon
    ops: OpsLexicon
