"""Extended SQLAlchemy 2.x repositories for Google accounts, topic sessions, and settings.

Responsibility:
    Ports the remaining stateful persistence repositories from old `agy-bot`
    (`AccountRepository`, `SessionRepository`, `SettingsRepository`) with strict
    static typing (zero `Any`), fail-fast invariants, and transactional safety.

Invariants:
    - Operates strictly on the injected `AsyncSession`.
    - Deleting a `GoogleAccount` safely reassigns referencing `WorkspaceTopic`
      and `TopicSession` rows to the highest-priority remaining account (or NULL
      if none remain) and transfers `is_default` cleanly.
    - `SettingsRepository` validates `ui_language` and `default_model` strictly.

Dependencies:
    datetime, json, sqlalchemy, bot_core.domain.ops_models, bot_core.domain.ops_ports.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bot_core.domain.ops_models import (
    GoogleAccount,
    SystemSetting,
    TopicSession,
    WorkspaceTopic,
)
from bot_core.domain.ops_ports import DynamicOpsSettings, SystemSettingView

__all__: Final[tuple[str, ...]] = (
    "DASHBOARD_MSG_ID_KEY",
    "DEFAULT_MODEL_KEY",
    "SUPPORTED_UI_LANGUAGES",
    "UI_LANGUAGE_KEY",
    "AccountRepository",
    "SessionRepository",
    "SettingsRepository",
)

UI_LANGUAGE_KEY: Final[str] = "ui_language"
DEFAULT_MODEL_KEY: Final[str] = "default_model"
DASHBOARD_MSG_ID_KEY: Final[str] = "dashboard_msg_id"
SUPPORTED_UI_LANGUAGES: Final[frozenset[str]] = frozenset({"ru", "en"})
_PUBLIC_SETTING_KEYS: Final[tuple[str, ...]] = (UI_LANGUAGE_KEY, DEFAULT_MODEL_KEY)


class SettingsRepository:
    """Manages dynamic runtime settings stored in `system_settings`."""

    def __init__(self, session: AsyncSession) -> None:
        """Binds the repository to an active AsyncSession."""
        self._session = session

    async def load_settings(
        self,
        *,
        fallback_language: str = "ru",
        fallback_model: str = "gemini-3.1-pro-high",
    ) -> DynamicOpsSettings:
        """Loads and validates runtime settings, seeding missing mandatory keys."""
        stmt = select(SystemSetting)
        rows = (await self._session.scalars(stmt)).all()
        raw_map: dict[str, str] = {row.key: row.value_json for row in rows}
        now = datetime.now(tz=UTC)

        if UI_LANGUAGE_KEY not in raw_map:
            encoded_lang = json.dumps(fallback_language)
            self._session.add(
                SystemSetting(
                    key=UI_LANGUAGE_KEY,
                    value_json=encoded_lang,
                    description="Telegram UI language (ru / en).",
                    updated_at=now,
                ),
            )
            raw_map[UI_LANGUAGE_KEY] = encoded_lang

        if DEFAULT_MODEL_KEY not in raw_map:
            encoded_model = json.dumps(fallback_model)
            self._session.add(
                SystemSetting(
                    key=DEFAULT_MODEL_KEY,
                    value_json=encoded_model,
                    description="Default LLM model slug for new workspace topics.",
                    updated_at=now,
                ),
            )
            raw_map[DEFAULT_MODEL_KEY] = encoded_model

        await self._session.flush()
        return self._parse_settings(raw_map)

    async def list_all_with_descriptions(self) -> tuple[SystemSettingView, ...]:
        """Lists user-editable settings with descriptions ordered by key."""
        stmt = (
            select(SystemSetting)
            .where(SystemSetting.key.in_(_PUBLIC_SETTING_KEYS))
            .order_by(SystemSetting.key.asc())
        )
        rows = (await self._session.scalars(stmt)).all()
        return tuple(
            SystemSettingView(
                key=row.key,
                value_raw=row.value_json,
                description=row.description,
                updated_at=row.updated_at,
            )
            for row in rows
        )

    async def get_dashboard_msg_id(self) -> int | None:
        """Returns the persisted Control Panel pinned dashboard message ID, or None."""
        row = await self._session.get(SystemSetting, DASHBOARD_MSG_ID_KEY)
        if row is None:
            return None
        parsed = json.loads(row.value_json)
        if isinstance(parsed, int) and not isinstance(parsed, bool):
            return parsed
        return None

    async def set_dashboard_msg_id(self, msg_id: int | None) -> None:
        """Stores or clears the Control Panel pinned dashboard message ID."""
        row = await self._session.get(SystemSetting, DASHBOARD_MSG_ID_KEY)
        if msg_id is None:
            if row is not None:
                await self._session.delete(row)
                await self._session.flush()
            return
        now = datetime.now(tz=UTC)
        encoded = json.dumps(msg_id)
        if row is not None:
            row.value_json = encoded
            row.updated_at = now
        else:
            self._session.add(
                SystemSetting(
                    key=DASHBOARD_MSG_ID_KEY,
                    value_json=encoded,
                    description="Internal Control-Panel active dashboard message ID.",
                    updated_at=now,
                ),
            )
        await self._session.flush()

    async def update_setting(self, key: str, *, value: str) -> DynamicOpsSettings:
        """Validates and updates a public runtime setting key."""
        if key not in _PUBLIC_SETTING_KEYS:
            msg = f"Unsupported system setting key: '{key}'"
            raise KeyError(msg)
        row = await self._session.get(SystemSetting, key)
        if row is None:
            msg = f"System setting key '{key}' does not exist."
            raise KeyError(msg)
        cleaned = self._validate_setting_value(key, value)
        row.value_json = json.dumps(cleaned)
        row.updated_at = datetime.now(tz=UTC)
        await self._session.flush()

        all_rows = (await self._session.scalars(select(SystemSetting))).all()
        return self._parse_settings({item.key: item.value_json for item in all_rows})

    @staticmethod
    def _validate_setting_value(key: str, value: str) -> str:
        stripped = value.strip()
        if key == UI_LANGUAGE_KEY:
            normalized = stripped.lower()
            if normalized not in SUPPORTED_UI_LANGUAGES:
                msg = f"Unsupported ui_language '{value}'."
                raise ValueError(msg)
            return normalized
        if key == DEFAULT_MODEL_KEY:
            if not stripped:
                msg = "default_model cannot be empty."
                raise ValueError(msg)
            return stripped
        msg = f"Unsupported setting key '{key}'."
        raise KeyError(msg)

    @classmethod
    def _parse_settings(cls, raw_map: dict[str, str]) -> DynamicOpsSettings:
        raw_lang = json.loads(raw_map[UI_LANGUAGE_KEY])
        raw_model = json.loads(raw_map[DEFAULT_MODEL_KEY])
        if not isinstance(raw_lang, str) or not isinstance(raw_model, str):
            msg = "Corrupted system_settings JSON payload."
            raise ValueError(msg)
        ui_language = cls._validate_setting_value(UI_LANGUAGE_KEY, raw_lang)
        default_model = cls._validate_setting_value(DEFAULT_MODEL_KEY, raw_model)
        dashboard_msg_id: int | None = None
        if DASHBOARD_MSG_ID_KEY in raw_map:
            raw_dash = json.loads(raw_map[DASHBOARD_MSG_ID_KEY])
            if isinstance(raw_dash, int) and not isinstance(raw_dash, bool):
                dashboard_msg_id = raw_dash
        return DynamicOpsSettings(
            ui_language=ui_language,
            default_model=default_model,
            dashboard_msg_id=dashboard_msg_id,
        )


class AccountRepository:
    """SQLAlchemy async repository for isolated `google_accounts` OAuth profiles."""

    def __init__(self, session: AsyncSession) -> None:
        """Binds the repository to an active AsyncSession."""
        self._session = session

    async def list_accounts(self) -> tuple[GoogleAccount, ...]:
        """Lists all Google accounts ordered by priority then ID."""
        stmt = select(GoogleAccount).order_by(
            GoogleAccount.priority.asc(),
            GoogleAccount.id.asc(),
        )
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

    async def list_enabled_accounts(self) -> tuple[GoogleAccount, ...]:
        """Lists enabled Google accounts ordered by priority then ID."""
        stmt = (
            select(GoogleAccount)
            .where(GoogleAccount.is_enabled.is_(True))
            .order_by(GoogleAccount.priority.asc(), GoogleAccount.id.asc())
        )
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

    async def get_by_id(self, account_id: int) -> GoogleAccount | None:
        """Returns a GoogleAccount by primary key, or None."""
        return await self._session.get(GoogleAccount, account_id)

    async def get_by_slug(self, slug: str) -> GoogleAccount | None:
        """Returns a GoogleAccount by unique slug, or None."""
        stmt = select(GoogleAccount).where(GoogleAccount.slug == slug)
        return await self._session.scalar(stmt)

    async def get_default_account(self) -> GoogleAccount | None:
        """Returns the default enabled account (or highest-priority enabled account)."""
        stmt = (
            select(GoogleAccount)
            .where(GoogleAccount.is_enabled.is_(True))
            .order_by(
                GoogleAccount.is_default.desc(),
                GoogleAccount.priority.asc(),
                GoogleAccount.id.asc(),
            )
        )
        return await self._session.scalar(stmt)

    async def create_account(
        self,
        *,
        slug: str,
        email_label: str,
        xdg_data_dir: str,
        dbus_socket_path: str,
        encrypted_keyring_pass: str,
        is_default: bool = False,
        priority: int = 100,
    ) -> GoogleAccount:
        """Registers a new Google OAuth profile, demoting prior default if needed."""
        if is_default:
            await self._session.execute(update(GoogleAccount).values(is_default=False))
        row = GoogleAccount(
            slug=slug,
            email_label=email_label,
            xdg_data_dir=xdg_data_dir,
            dbus_socket_path=dbus_socket_path,
            encrypted_keyring_pass=encrypted_keyring_pass,
            encrypted_token_backup=None,
            is_enabled=True,
            is_default=is_default,
            priority=priority,
            last_quota_json=None,
            last_quota_check_at=None,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def set_default_account(self, account_id: int) -> GoogleAccount:
        """Marks `account_id` as the sole default and enables it."""
        target = await self.get_by_id(account_id)
        if target is None:
            msg = f"GoogleAccount id={account_id} does not exist."
            raise KeyError(msg)
        await self._session.execute(update(GoogleAccount).values(is_default=False))
        target.is_default = True
        target.is_enabled = True
        await self._session.flush()
        return target

    async def set_enabled(self, account_id: int, *, enabled: bool) -> GoogleAccount:
        """Enables or disables a Google account for rotation."""
        target = await self.get_by_id(account_id)
        if target is None:
            msg = f"GoogleAccount id={account_id} does not exist."
            raise KeyError(msg)
        target.is_enabled = enabled
        await self._session.flush()
        return target

    async def delete_account(self, account_id: int) -> bool:
        """Deletes a Google account, safely reassigning topics and sessions to a fallback."""
        stmt = select(GoogleAccount).order_by(
            GoogleAccount.is_default.desc(),
            GoogleAccount.priority.asc(),
            GoogleAccount.id.asc(),
        )
        all_rows = list((await self._session.scalars(stmt)).all())
        target = next((row for row in all_rows if row.id == account_id), None)
        if target is None:
            return False

        remaining = [row for row in all_rows if row.id != account_id]
        if remaining:
            fallback = remaining[0]
            await self._session.execute(
                update(WorkspaceTopic)
                .where(WorkspaceTopic.assigned_account_id == account_id)
                .values(assigned_account_id=fallback.id, account_name=fallback.display_email),
            )
            await self._session.execute(
                update(TopicSession)
                .where(TopicSession.account_id == account_id)
                .values(account_id=fallback.id),
            )
            if target.is_default:
                fallback.is_default = True
        else:
            await self._session.execute(
                update(WorkspaceTopic)
                .where(WorkspaceTopic.assigned_account_id == account_id)
                .values(assigned_account_id=None, account_name=None),
            )
            await self._session.execute(
                update(TopicSession)
                .where(TopicSession.account_id == account_id)
                .values(account_id=None),
            )

        await self._session.execute(delete(GoogleAccount).where(GoogleAccount.id == account_id))
        await self._session.flush()
        return True

    async def update_email_label(
        self,
        account_id: int,
        *,
        email_label: str,
    ) -> GoogleAccount:
        """Updates email label and promotes slug to email if no conflict exists."""
        row = await self.get_by_id(account_id)
        if row is None:
            msg = f"GoogleAccount id={account_id} does not exist."
            raise KeyError(msg)
        cleaned = email_label.strip().lower()
        row.email_label = cleaned
        if "@" in cleaned and row.slug != cleaned:
            conflict = await self._session.scalar(
                select(GoogleAccount).where(
                    GoogleAccount.slug == cleaned,
                    GoogleAccount.id != account_id,
                ),
            )
            if conflict is None:
                row.slug = cleaned
        await self._session.flush()
        return row

    async def update_token_backup(
        self,
        account_id: int,
        *,
        encrypted_token: str,
    ) -> GoogleAccount:
        """Persists Fernet-encrypted OAuth token backup for keyring recovery."""
        row = await self.get_by_id(account_id)
        if row is None:
            msg = f"GoogleAccount id={account_id} does not exist."
            raise KeyError(msg)
        row.encrypted_token_backup = encrypted_token
        await self._session.flush()
        return row

    async def update_quota_snapshot(
        self,
        account_id: int,
        *,
        quota_json: str,
    ) -> GoogleAccount:
        """Stores latest serialized quota snapshot and timestamp."""
        row = await self.get_by_id(account_id)
        if row is None:
            msg = f"GoogleAccount id={account_id} does not exist."
            raise KeyError(msg)
        row.last_quota_json = quota_json
        row.last_quota_check_at = datetime.now(tz=UTC)
        await self._session.flush()
        return row


class SessionRepository:
    """SQLAlchemy async repository for `topic_sessions` turn and token telemetry."""

    def __init__(self, session: AsyncSession) -> None:
        """Binds the repository to an active AsyncSession."""
        self._session = session

    async def get_session(self, conversation_id: str) -> TopicSession | None:
        """Fetches a TopicSession by `agy` conversation UUID string."""
        return await self._session.get(TopicSession, conversation_id)

    async def list_topic_sessions(
        self,
        topic_db_id: int,
        *,
        limit: int = 10,
    ) -> tuple[TopicSession, ...]:
        """Lists recent sessions for a topic ordered by most recent turn first."""
        stmt = (
            select(TopicSession)
            .where(TopicSession.topic_db_id == topic_db_id)
            .order_by(TopicSession.last_turn_at.desc())
            .limit(limit)
        )
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

    async def ensure_session_initialized(
        self,
        *,
        conversation_id: str,
        topic_db_id: int,
        account_id: int | None,
        workspace_path: str,
    ) -> TopicSession:
        """Creates a new TopicSession row or updates account/timestamp if already present."""
        now = datetime.now(tz=UTC)
        existing = await self._session.get(TopicSession, conversation_id)
        if existing is not None:
            existing.account_id = account_id
            existing.last_turn_at = now
            await self._session.flush()
            return existing

        row = TopicSession(
            conversation_id=conversation_id,
            topic_db_id=topic_db_id,
            account_id=account_id,
            workspace_path=workspace_path,
            turns_count=0,
            cumulative_tokens=0,
            cumulative_duration_sec=0.0,
            last_turn_at=now,
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def record_turn_completion(
        self,
        *,
        conversation_id: str,
        account_id: int | None,
        turn_delta_tokens: int,
        turn_delta_duration_sec: float,
    ) -> TopicSession:
        """Increments turn count, cumulative tokens, and duration for a completed turn."""
        row = await self._session.get(TopicSession, conversation_id)
        if row is None:
            msg = f"TopicSession conversation_id='{conversation_id}' does not exist."
            raise KeyError(msg)
        row.account_id = account_id
        row.turns_count += 1
        row.cumulative_tokens += max(0, turn_delta_tokens)
        row.cumulative_duration_sec += max(0.0, turn_delta_duration_sec)
        row.last_turn_at = datetime.now(tz=UTC)
        await self._session.flush()
        return row
