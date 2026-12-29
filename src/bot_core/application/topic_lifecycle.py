"""Forum Topic lifecycle service: creation, session reset, resume, mode/model/account switching, archiving.

Responsibility:
    Ports `TopicLifecycleService` from old `agy-bot/application/topic_lifecycle.py`:
    - Creates Telegram Forum topics with DB persistence, default model/mode/account binding.
    - Resets active conversation without deleting any Telegram history.
    - Resumes past conversation sessions from `topic_sessions`.
    - Toggles execution mode (`FULL_ACCESS` <-> `READ_ONLY`) and sudo carte blanche.
    - Switches model slug and Google account per topic, evicting warm ACP workers.
    - Renames and archives topics cleanly in both Telegram and PostgreSQL.

Invariants:
    - Zero `Any`/`object`, zero unawaited orphan tasks (tracked in `_bg_tasks` + `close()`).
    - Never deletes Telegram messages during session reset or archive.
    - Fail-fast on missing topic or Telegram gateway errors.

Dependencies:
    asyncio, pathlib, typing, loguru,
    bot_core.domain.ops_enums, bot_core.domain.ops_models,
    bot_core.infrastructure.db.repos.ops_extended_repos,
    bot_core.infrastructure.db.repos.ops_repos.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Final, Protocol

from loguru import logger

from bot_core.domain.ops_enums import TopicKind
from bot_core.domain.ops_models import WorkspaceTopic
from bot_core.infrastructure.db.repos.ops_extended_repos import (
    AccountRepository,
    SettingsRepository,
)
from bot_core.infrastructure.db.repos.ops_repos import TopicRepository

__all__: Final[tuple[str, ...]] = (
    "ForumTopicGateway",
    "TopicLifecycleService",
    "WorkerEvictorPort",
)

_DEFAULT_TOPIC_TITLE_MAX_CHARS: Final[int] = 128
_ARCHIVE_EMOJI_PREFIX: Final[str] = "🗄 "


def _resolve_workspace_path(raw_path: str) -> str:
    return str(Path(raw_path).expanduser().resolve())


class ForumTopicGateway(Protocol):
    """Telegram Forum supergroup adapter for topic creation, renaming, and closing."""

    async def create_forum_topic(self, *, title: str) -> int:
        """Creates a new Telegram Forum topic and returns its `message_thread_id`."""

    async def rename_forum_topic(
        self,
        *,
        topic_id: int,
        new_title: str,
        icon_emoji: str | None = None,
    ) -> None:
        """Renames an existing Telegram Forum topic (and optionally updates its icon)."""

    async def close_and_rename_forum_topic(
        self,
        *,
        topic_id: int,
        new_title: str,
    ) -> None:
        """Closes and renames an archived Telegram Forum topic."""


class WorkerEvictorPort(Protocol):
    """Evicts an active/warm ACP worker process for a given topic ID."""

    async def evict_topic(self, *, topic_id: int) -> None:
        """Terminates any active ACP subprocess bound to `topic_id`."""


class TopicLifecycleService:
    """Manages creation, session reset, resume, mode/model/account switching, and archiving."""

    def __init__(
        self,
        *,
        forum_chat_id: int,
        forum_gateway: ForumTopicGateway,
        worker_evictor: WorkerEvictorPort,
        settings_repo: SettingsRepository,
        topic_repo: TopicRepository,
        account_repo: AccountRepository,
        topic_title_max_chars: int = _DEFAULT_TOPIC_TITLE_MAX_CHARS,
    ) -> None:
        """Initializes lifecycle service with explicit chat ID, gateway, evictor, and repos."""
        self._forum_chat_id = forum_chat_id
        self._forum_gateway = forum_gateway
        self._evictor = worker_evictor
        self._settings_repo = settings_repo
        self._topic_repo = topic_repo
        self._account_repo = account_repo
        self._topic_title_max_chars = topic_title_max_chars
        self._bg_tasks: set[asyncio.Task[None]] = set()

    def _on_bg_task_done(self, task: asyncio.Task[None]) -> None:
        self._bg_tasks.discard(task)
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logger.opt(exception=exc).error(
                    "TopicLifecycleService background task failed",
                )

    def _evict_worker_in_background(self, topic_id: int) -> None:
        task = asyncio.create_task(self._evictor.evict_topic(topic_id=topic_id))
        self._bg_tasks.add(task)
        task.add_done_callback(self._on_bg_task_done)

    async def _require_topic(self, topic_id: int) -> WorkspaceTopic:
        topic = await self._topic_repo.get_by_chat_topic(
            chat_id=self._forum_chat_id,
            topic_id=topic_id,
        )
        if topic is None:
            msg = f"WorkspaceTopic not found for chat_id={self._forum_chat_id} topic_id={topic_id}"
            raise LookupError(msg)
        return topic

    async def create_forum_topic_with_card(
        self,
        *,
        title: str,
        kind: TopicKind,
        workspace_path: str,
    ) -> WorkspaceTopic:
        """Creates a Telegram Forum topic and persists its `WorkspaceTopic` record in PostgreSQL."""
        settings = await self._settings_repo.load_settings()
        default_account = await self._account_repo.get_default_account()
        resolved_workspace = await asyncio.to_thread(_resolve_workspace_path, workspace_path)
        clean_title = title.strip()[: self._topic_title_max_chars]

        topic_id = await self._forum_gateway.create_forum_topic(title=clean_title)
        assigned_account_id = default_account.id if default_account is not None else None
        account_name = default_account.email_label if default_account is not None else None

        topic = await self._topic_repo.create(
            chat_id=self._forum_chat_id,
            topic_id=topic_id,
            title=clean_title,
            cwd_path=resolved_workspace,
            model=settings.default_model,
            kind=kind,
            assigned_account_id=assigned_account_id,
            account_name=account_name,
        )
        logger.info("Created new Telegram Forum topic id={} title={}", topic_id, clean_title)
        return topic

    async def reset_topic_session(self, topic_id: int) -> WorkspaceTopic:
        """Clears active conversation ID without deleting any Telegram messages and evicts worker."""
        topic = await self._require_topic(topic_id)
        await self._topic_repo.update_conversation_id(topic.id, conversation_id=None)
        self._evict_worker_in_background(topic_id)
        return await self._require_topic(topic_id)

    async def resume_past_session(
        self,
        topic_id: int,
        conversation_id: str,
    ) -> WorkspaceTopic:
        """Switches active conversation ID to an archived session and evicts warm worker."""
        topic = await self._require_topic(topic_id)
        await self._topic_repo.update_conversation_id(topic.id, conversation_id=conversation_id)
        self._evict_worker_in_background(topic_id)
        return await self._require_topic(topic_id)

    async def toggle_sudo_carte_blanche(self, topic_id: int) -> WorkspaceTopic:
        """Toggles topic-scoped persistent sudo approval."""
        topic = await self._require_topic(topic_id)
        await self._topic_repo.set_sudo_carte_blanche(
            topic.id,
            enabled=not topic.sudo_carte_blanche,
        )
        return await self._require_topic(topic_id)

    async def set_sudo_carte_blanche(
        self,
        topic_id: int,
        *,
        enabled: bool,
    ) -> WorkspaceTopic:
        """Explicitly sets topic-scoped persistent sudo approval."""
        topic = await self._require_topic(topic_id)
        await self._topic_repo.set_sudo_carte_blanche(topic.id, enabled=enabled)
        return await self._require_topic(topic_id)

    async def change_model(self, topic_id: int, model_slug: str) -> WorkspaceTopic:
        """Changes topic model slug and evicts warm ACP worker."""
        topic = await self._require_topic(topic_id)
        await self._topic_repo.update_model(topic.id, model=model_slug)
        self._evict_worker_in_background(topic_id)
        return await self._require_topic(topic_id)

    async def switch_topic_account(
        self,
        topic_id: int,
        account_id: int,
    ) -> WorkspaceTopic:
        """Rebinds topic to a different Google account and evicts warm ACP worker."""
        topic = await self._require_topic(topic_id)
        account = await self._account_repo.get_by_id(account_id)
        if account is None:
            msg = f"GoogleAccount id={account_id} not found"
            raise LookupError(msg)
        await self._topic_repo.update_assigned_account(
            topic.id,
            account_id=account.id,
            account_name=account.email_label,
        )
        self._evict_worker_in_background(topic_id)
        return await self._require_topic(topic_id)

    async def _bg_rename_forum_topic(
        self,
        topic_id: int,
        clean_title: str,
        icon_emoji: str | None,
    ) -> None:
        await self._forum_gateway.rename_forum_topic(
            topic_id=topic_id,
            new_title=clean_title,
            icon_emoji=icon_emoji,
        )

    async def rename_topic(
        self,
        topic_id: int,
        new_title: str,
        *,
        icon_emoji: str | None = None,
    ) -> WorkspaceTopic:
        """Updates topic title in PostgreSQL and schedules Telegram forum topic rename."""
        topic = await self._require_topic(topic_id)
        clean_title = new_title.strip()[: self._topic_title_max_chars]
        if not clean_title:
            return topic
        await self._topic_repo.update_title(topic.id, title=clean_title)
        rename_task = asyncio.create_task(
            self._bg_rename_forum_topic(topic_id, clean_title, icon_emoji),
        )
        self._bg_tasks.add(rename_task)
        rename_task.add_done_callback(self._on_bg_task_done)
        return await self._require_topic(topic_id)

    async def archive_topic(
        self,
        topic_id: int,
        *,
        archive_prefix: str = _ARCHIVE_EMOJI_PREFIX,
    ) -> WorkspaceTopic:
        """Evicts active worker, closes & renames Telegram topic, and marks it archived."""
        topic = await self._require_topic(topic_id)
        await self._evictor.evict_topic(topic_id=topic_id)

        archived_title = (
            topic.title
            if topic.title.startswith("🗄")
            else f"{archive_prefix}{topic.title}"
        )[: self._topic_title_max_chars]

        await self._forum_gateway.close_and_rename_forum_topic(
            topic_id=topic_id,
            new_title=archived_title,
        )
        await self._topic_repo.update_title(topic.id, title=archived_title)
        await self._topic_repo.set_archived(topic.id, is_archived=True)
        return await self._require_topic(topic_id)

    async def close(self) -> None:
        """Awaits completion of any pending background lifecycle tasks."""
        if not self._bg_tasks:
            return
        pending = tuple(self._bg_tasks)
        await asyncio.gather(*pending, return_exceptions=True)
