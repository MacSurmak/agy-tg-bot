"""Transactional SQLAlchemy 2.x repositories for Antigravity Ops core tables.

Responsibility:
    Encapsulates all queries and mutations for:
    - `HostRepository`: `ssh_identities` and flat equal `hosts` (including
      cycle-safe `ProxyJump` hop-chain resolution).
    - `TopicRepository`: `workspace_topics` (`chat_id`, `topic_id`,
      `agy_conversation_id`, `last_user_msg_id`).
    - `AutomationRepository`: unified `automations` table for zero-token
      sensors (`POLL_COMMAND`, `STREAM_WATCH`) and scheduled timers.

Invariants:
    - Operates strictly on the injected `AsyncSession`.
    - Zero raw SQL string interpolation; 100% SQLAlchemy ORM expressions.
    - Fail-fast on circular `proxy_jump_host_id` references.

Dependencies:
    datetime, sqlalchemy, bot_core.domain.ops_enums, bot_core.domain.ops_models.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Final

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from bot_core.domain.ops_enums import AutomationKind, AutomationStatus, SudoPolicy
from bot_core.domain.ops_models import Automation, Host, SshIdentity, WorkspaceTopic

__all__: Final[tuple[str, ...]] = (
    "AutomationRepository",
    "HostRepository",
    "ProxyJumpCycleError",
    "TopicRepository",
)


class ProxyJumpCycleError(ValueError):
    """Raised when `hosts.proxy_jump_host_id` forms a cycle."""


class HostRepository:
    """SQLAlchemy async repository for `ssh_identities` and `hosts`."""

    def __init__(self, session: AsyncSession) -> None:
        """Binds the repository to an active AsyncSession."""
        self._session = session

    async def get_identity_by_name(self, name: str) -> SshIdentity | None:
        """Returns an SSH identity by unique name, or None."""
        stmt = select(SshIdentity).where(SshIdentity.name == name)
        return await self._session.scalar(stmt)

    async def get_identity_by_id(self, identity_id: int) -> SshIdentity | None:
        """Returns an SSH identity by primary key, or None."""
        stmt = select(SshIdentity).where(SshIdentity.id == identity_id)
        return await self._session.scalar(stmt)

    async def create_identity(
        self,
        *,
        name: str,
        private_key_path: str,
        public_key: str,
        passphrase_enc: str | None = None,
    ) -> SshIdentity:
        """Persists and flushes a new SSH identity."""
        identity = SshIdentity(
            name=name,
            private_key_path=private_key_path,
            public_key=public_key,
            passphrase_enc=passphrase_enc,
        )
        self._session.add(identity)
        await self._session.flush()
        return identity

    async def get_by_alias(self, alias: str) -> Host | None:
        """Returns an active or inactive host by unique alias."""
        stmt = select(Host).where(Host.alias == alias)
        return await self._session.scalar(stmt)

    async def get_by_id(self, host_id: int) -> Host | None:
        """Returns a host by primary key."""
        stmt = select(Host).where(Host.id == host_id)
        return await self._session.scalar(stmt)

    async def list_active(self, *, group_tag: str | None = None) -> tuple[Host, ...]:
        """Returns all active hosts ordered alphabetically by alias."""
        stmt = select(Host).where(Host.is_active.is_(True))
        if group_tag is not None:
            stmt = stmt.where(Host.group_tag == group_tag)
        stmt = stmt.order_by(Host.alias.asc())
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

    async def create_host(
        self,
        *,
        alias: str,
        hostname: str,
        port: int = 22,
        username: str,
        identity_id: int,
        passport_path: str,
        proxy_jump_host_id: int | None = None,
        sudo_password_enc: str | None = None,
        sudo_policy: SudoPolicy = SudoPolicy.ASK_WITH_TTL,
        group_tag: str | None = None,
    ) -> Host:
        """Creates and flushes a new equal SSH host record."""
        host = Host(
            alias=alias,
            hostname=hostname,
            port=port,
            username=username,
            identity_id=identity_id,
            proxy_jump_host_id=proxy_jump_host_id,
            sudo_password_enc=sudo_password_enc,
            sudo_policy=sudo_policy.value,
            group_tag=group_tag,
            passport_path=passport_path,
            is_active=True,
        )
        self._session.add(host)
        await self._session.flush()
        return host

    async def set_sudo_policy(self, alias: str, *, policy: SudoPolicy) -> None:
        """Updates the host's sudo authorization policy."""
        stmt = update(Host).where(Host.alias == alias).values(sudo_policy=policy.value)
        await self._session.execute(stmt)

    async def set_sudo_password_enc(self, alias: str, *, ciphertext: str | None) -> None:
        """Stores or clears the Fernet-encrypted sudo password for a host."""
        stmt = update(Host).where(Host.alias == alias).values(sudo_password_enc=ciphertext)
        await self._session.execute(stmt)

    async def resolve_jump_chain(self, alias: str) -> tuple[Host, ...]:
        """Returns ordered SSH hops from outermost bastion to target host.

        Raises:
            KeyError: If `alias` or any intermediate jump host is missing.
            ProxyJumpCycleError: If a cycle is detected in `proxy_jump_host_id`.
        """
        target = await self.get_by_alias(alias)
        if target is None or not target.is_active:
            msg = f"Active host not found: '{alias}'"
            raise KeyError(msg)

        chain: list[Host] = []
        visited_ids: set[int] = set()
        current: Host | None = target
        while current is not None:
            if current.id in visited_ids:
                msg = f"ProxyJump cycle detected at host '{current.alias}'"
                raise ProxyJumpCycleError(msg)
            visited_ids.add(current.id)
            chain.append(current)
            if current.proxy_jump_host_id is None:
                break
            next_hop = await self.get_by_id(current.proxy_jump_host_id)
            if next_hop is None or not next_hop.is_active:
                msg = (
                    f"ProxyJump hop id={current.proxy_jump_host_id} for host "
                    f"'{current.alias}' not found or inactive"
                )
                raise KeyError(msg)
            current = next_hop

        chain.reverse()
        return tuple(chain)


class TopicRepository:
    """SQLAlchemy async repository for `workspace_topics`."""

    def __init__(self, session: AsyncSession) -> None:
        """Binds the repository to an active AsyncSession."""
        self._session = session

    async def get_by_chat_topic(
        self,
        *,
        chat_id: int,
        topic_id: int,
    ) -> WorkspaceTopic | None:
        """Fetches a topic binding by Telegram `(chat_id, topic_id)`."""
        stmt = select(WorkspaceTopic).where(
            WorkspaceTopic.chat_id == chat_id,
            WorkspaceTopic.topic_id == topic_id,
        )
        return await self._session.scalar(stmt)

    async def get_by_id(self, topic_db_id: int) -> WorkspaceTopic | None:
        """Fetches a topic binding by surrogate primary key."""
        stmt = select(WorkspaceTopic).where(WorkspaceTopic.id == topic_db_id)
        return await self._session.scalar(stmt)

    async def list_active(self, *, chat_id: int | None = None) -> tuple[WorkspaceTopic, ...]:
        """Lists non-archived workspace topics ordered by most recently updated."""
        stmt = select(WorkspaceTopic).where(WorkspaceTopic.is_archived.is_(False))
        if chat_id is not None:
            stmt = stmt.where(WorkspaceTopic.chat_id == chat_id)
        stmt = stmt.order_by(WorkspaceTopic.updated_at.desc())
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

    async def create(
        self,
        *,
        chat_id: int,
        topic_id: int,
        title: str,
        model: str,
        cwd_path: str,
        agy_conversation_id: str | None = None,
        last_user_msg_id: int | None = None,
        account_name: str | None = None,
    ) -> WorkspaceTopic:
        """Creates and flushes a new WorkspaceTopic record."""
        topic = WorkspaceTopic(
            chat_id=chat_id,
            topic_id=topic_id,
            title=title,
            agy_conversation_id=agy_conversation_id,
            last_user_msg_id=last_user_msg_id,
            model=model,
            account_name=account_name,
            cwd_path=cwd_path,
            is_archived=False,
        )
        self._session.add(topic)
        await self._session.flush()
        return topic

    async def update_conversation_id(
        self,
        topic_db_id: int,
        *,
        conversation_id: str,
    ) -> None:
        """Binds an `agy` conversation UUID to the topic."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(agy_conversation_id=conversation_id)
        )
        await self._session.execute(stmt)

    async def update_last_user_msg_id(
        self,
        topic_db_id: int,
        *,
        message_id: int,
    ) -> None:
        """Persists the latest user message ID so wake turns reply cleanly."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(last_user_msg_id=message_id)
        )
        await self._session.execute(stmt)

    async def update_title(self, topic_db_id: int, *, title: str) -> None:
        """Updates the cached topic title."""
        stmt = update(WorkspaceTopic).where(WorkspaceTopic.id == topic_db_id).values(title=title)
        await self._session.execute(stmt)

    async def set_archived(self, topic_db_id: int, *, is_archived: bool) -> None:
        """Marks a topic archived or active."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(is_archived=is_archived)
        )
        await self._session.execute(stmt)


class AutomationRepository:
    """SQLAlchemy async repository for unified `automations` (sensors & timers)."""

    def __init__(self, session: AsyncSession) -> None:
        """Binds the repository to an active AsyncSession."""
        self._session = session

    async def create(
        self,
        *,
        topic_db_id: int,
        name: str,
        kind: AutomationKind,
        prompt: str,
        host_id: int | None = None,
        command: str | None = None,
        match_pattern: str | None = None,
        interval_sec: int | None = None,
        cron_expr: str | None = None,
        next_run_at: datetime | None = None,
    ) -> Automation:
        """Persists a new active sensor or timer."""
        automation = Automation(
            topic_db_id=topic_db_id,
            host_id=host_id,
            name=name,
            kind=kind.value,
            status=AutomationStatus.ACTIVE.value,
            command=command,
            match_pattern=match_pattern,
            interval_sec=interval_sec,
            cron_expr=cron_expr,
            next_run_at=next_run_at,
            prompt=prompt,
            error_count=0,
        )
        self._session.add(automation)
        await self._session.flush()
        return automation

    async def get_by_id(self, automation_id: int) -> Automation | None:
        """Fetches an automation by primary key."""
        stmt = select(Automation).where(Automation.id == automation_id)
        return await self._session.scalar(stmt)

    async def list_active(self, *, topic_db_id: int | None = None) -> tuple[Automation, ...]:
        """Lists all active sensors and timers, optionally scoped to a topic."""
        stmt = select(Automation).where(Automation.status == AutomationStatus.ACTIVE.value)
        if topic_db_id is not None:
            stmt = stmt.where(Automation.topic_db_id == topic_db_id)
        stmt = stmt.order_by(Automation.id.asc())
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

    async def set_status(self, automation_id: int, *, status: AutomationStatus) -> None:
        """Updates lifecycle status of an automation."""
        stmt = (
            update(Automation)
            .where(Automation.id == automation_id)
            .values(status=status.value)
        )
        await self._session.execute(stmt)

    async def record_fire(
        self,
        automation_id: int,
        *,
        status: AutomationStatus,
        next_run_at: datetime | None = None,
    ) -> None:
        """Records a trigger execution timestamp, clears errors, and updates next run."""
        stmt = (
            update(Automation)
            .where(Automation.id == automation_id)
            .values(
                status=status.value,
                last_fired_at=datetime.now(tz=UTC),
                next_run_at=next_run_at,
                error_count=0,
            )
        )
        await self._session.execute(stmt)

    async def record_error(self, automation_id: int, *, max_errors: int) -> int:
        """Increments consecutive error count and marks FAILED if threshold reached."""
        row = await self.get_by_id(automation_id)
        if row is None:
            msg = f"Automation not found: id={automation_id}"
            raise KeyError(msg)
        new_count = row.error_count + 1
        new_status = (
            AutomationStatus.FAILED.value if new_count >= max_errors else row.status
        )
        stmt = (
            update(Automation)
            .where(Automation.id == automation_id)
            .values(error_count=new_count, status=new_status)
        )
        await self._session.execute(stmt)
        return new_count
