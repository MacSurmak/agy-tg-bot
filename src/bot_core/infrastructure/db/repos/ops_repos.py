"""Transactional SQLAlchemy 2.x repositories for Antigravity Ops core tables.

Responsibility:
    Encapsulates all queries and mutations for:
    - `HostRepository`: `ssh_identities` and flat equal `hosts` (full CRUD,
      3NF sudo-password inheritance, and cycle-safe `ProxyJump` hop resolution).
    - `TopicRepository`: `workspace_topics` (`chat_id`, `topic_id`, `kind`,
      `agy_conversation_id`, `pinned_card_msg_id`, `assigned_account_id`,
      `sudo_carte_blanche`, `last_user_msg_id`).
    - `AutomationRepository`: unified `automations` table for zero-token
      sensors (`POLL_COMMAND`, `STREAM_WATCH`, reflex `action_command`) and timers.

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

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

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

    async def list_identities(self) -> tuple[SshIdentity, ...]:
        """Returns all SSH identities ordered alphabetically by name."""
        stmt = select(SshIdentity).order_by(SshIdentity.name.asc())
        rows = (await self._session.scalars(stmt)).all()
        return tuple(rows)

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
        username: str | None = None,
        passphrase_enc: str | None = None,
        default_sudo_password_enc: str | None = None,
    ) -> SshIdentity:
        """Persists and flushes a new SSH identity."""
        identity = SshIdentity(
            name=name,
            username=username,
            private_key_path=private_key_path,
            public_key=public_key,
            passphrase_enc=passphrase_enc,
            default_sudo_password_enc=default_sudo_password_enc,
        )
        self._session.add(identity)
        await self._session.flush()
        return identity

    async def upsert_identity(
        self,
        *,
        name: str,
        private_key_path: str,
        public_key: str,
        username: str | None = None,
        passphrase_enc: str | None = None,
        default_sudo_password_enc: str | None = None,
    ) -> SshIdentity:
        """Creates or updates an SSH identity by unique name."""
        existing = await self.get_identity_by_name(name)
        if existing is not None:
            existing.username = username
            existing.private_key_path = private_key_path
            existing.public_key = public_key
            existing.passphrase_enc = passphrase_enc
            existing.default_sudo_password_enc = default_sudo_password_enc
            await self._session.flush()
            return existing
        return await self.create_identity(
            name=name,
            private_key_path=private_key_path,
            public_key=public_key,
            username=username,
            passphrase_enc=passphrase_enc,
            default_sudo_password_enc=default_sudo_password_enc,
        )

    async def update_identity_sudo_password(
        self,
        name: str,
        *,
        ciphertext: str | None,
    ) -> None:
        """Sets or clears the default Fernet-encrypted sudo password for an identity."""
        stmt = (
            update(SshIdentity)
            .where(SshIdentity.name == name)
            .values(default_sudo_password_enc=ciphertext)
        )
        await self._session.execute(stmt)

    async def delete_identity(self, name: str) -> bool:
        """Deletes an SSH identity by name. Returns True if a row was removed."""
        existing = await self.get_identity_by_name(name)
        if existing is None:
            return False
        await self._session.execute(delete(SshIdentity).where(SshIdentity.name == name))
        await self._session.flush()
        return True

    @staticmethod
    def resolve_sudo_password_enc(
        host: Host,
        identity: SshIdentity | None,
    ) -> str | None:
        """Resolves effective encrypted sudo password: host override first, then identity default."""
        if host.sudo_password_enc is not None:
            return host.sudo_password_enc
        if identity is not None:
            return identity.default_sudo_password_enc
        return None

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
        privilege_mode: HostPrivilegeMode | None = None,
        arch: HostArch = HostArch.X86_64,
        group_tag: str | None = None,
    ) -> Host:
        """Creates and flushes a new equal SSH host record."""
        effective_priv = (
            privilege_mode
            if privilege_mode is not None
            else (
                HostPrivilegeMode.ROOT_DIRECT
                if username == "root"
                else HostPrivilegeMode.SUDO_PASSWORD
            )
        )
        host = Host(
            alias=alias,
            hostname=hostname,
            port=port,
            username=username,
            identity_id=identity_id,
            proxy_jump_host_id=proxy_jump_host_id,
            sudo_password_enc=sudo_password_enc,
            sudo_policy=sudo_policy.value,
            privilege_mode=effective_priv.value,
            arch=arch.value,
            group_tag=group_tag,
            passport_path=passport_path,
            is_active=True,
        )
        self._session.add(host)
        await self._session.flush()
        return host

    async def update_host(
        self,
        alias: str,
        *,
        hostname: str,
        port: int,
        username: str,
        identity_id: int,
        passport_path: str,
        proxy_jump_host_id: int | None = None,
        group_tag: str | None = None,
    ) -> Host:
        """Updates connection parameters of an existing host by alias."""
        host = await self.get_by_alias(alias)
        if host is None:
            msg = f"Host alias='{alias}' does not exist."
            raise KeyError(msg)
        host.hostname = hostname
        host.port = port
        host.username = username
        host.identity_id = identity_id
        host.passport_path = passport_path
        host.proxy_jump_host_id = proxy_jump_host_id
        host.group_tag = group_tag
        host.is_active = True
        await self._session.flush()
        return host

    async def update_host_capabilities(
        self,
        alias: str,
        *,
        privilege_mode: HostPrivilegeMode,
        arch: HostArch,
    ) -> Host:
        """Persists probed privilege escalation mode and CPU architecture."""
        host = await self.get_by_alias(alias)
        if host is None:
            msg = f"Host alias='{alias}' does not exist."
            raise KeyError(msg)
        host.privilege_mode = privilege_mode.value
        host.arch = arch.value
        await self._session.flush()
        return host

    async def set_host_identity(self, alias: str, *, identity_id: int) -> Host:
        """Reassigns the SSH identity FK on an existing host."""
        host = await self.get_by_alias(alias)
        if host is None:
            msg = f"Host alias='{alias}' does not exist."
            raise KeyError(msg)
        host.identity_id = identity_id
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

    async def delete_host(self, alias: str) -> bool:
        """Deletes a host by alias. Returns True if a row was removed."""
        existing = await self.get_by_alias(alias)
        if existing is None:
            return False
        await self._session.execute(delete(Host).where(Host.alias == alias))
        await self._session.flush()
        return True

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
        current: Host = target
        while True:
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
        kind: TopicKind = TopicKind.TASK_TOPIC,
        agy_conversation_id: str | None = None,
        last_user_msg_id: int | None = None,
        pinned_card_msg_id: int | None = None,
        assigned_account_id: int | None = None,
        account_name: str | None = None,
        sudo_carte_blanche: bool = False,
    ) -> WorkspaceTopic:
        """Creates and flushes a new WorkspaceTopic record."""
        topic = WorkspaceTopic(
            chat_id=chat_id,
            topic_id=topic_id,
            title=title,
            kind=kind.value,
            agy_conversation_id=agy_conversation_id,
            last_user_msg_id=last_user_msg_id,
            pinned_card_msg_id=pinned_card_msg_id,
            model=model,
            assigned_account_id=assigned_account_id,
            account_name=account_name,
            cwd_path=cwd_path,
            sudo_carte_blanche=sudo_carte_blanche,
            is_archived=False,
        )
        self._session.add(topic)
        await self._session.flush()
        return topic

    async def update_conversation_id(
        self,
        topic_db_id: int,
        *,
        conversation_id: str | None,
    ) -> None:
        """Binds or clears the `agy` conversation UUID on the topic."""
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

    async def set_pinned_card_msg_id(
        self,
        topic_db_id: int,
        *,
        msg_id: int | None,
    ) -> None:
        """Persists the pinned topic passport card message ID."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(pinned_card_msg_id=msg_id)
        )
        await self._session.execute(stmt)

    async def set_sudo_carte_blanche(
        self,
        topic_db_id: int,
        *,
        enabled: bool,
    ) -> None:
        """Persists the topic-level sudo carte-blanche toggle."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(sudo_carte_blanche=enabled)
        )
        await self._session.execute(stmt)

    async def update_model(self, topic_db_id: int, *, model: str) -> None:
        """Updates the assigned LLM model slug for the topic."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(model=model)
        )
        await self._session.execute(stmt)

    async def update_assigned_account(
        self,
        topic_db_id: int,
        *,
        account_id: int | None,
        account_name: str | None,
    ) -> None:
        """Binds a Google account to the topic."""
        stmt = (
            update(WorkspaceTopic)
            .where(WorkspaceTopic.id == topic_db_id)
            .values(assigned_account_id=account_id, account_name=account_name)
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
        reply_to_message_id: int | None = None,
        command: str | None = None,
        trigger_condition: SensorTriggerCondition = SensorTriggerCondition.ON_REGEX_MATCH,
        match_pattern: str | None = None,
        action_command: str | None = None,
        wake_mode: SensorWakeMode = SensorWakeMode.ALWAYS,
        interval_sec: int | None = None,
        cooldown_sec: int = 60,
        one_shot: bool = False,
        cron_expr: str | None = None,
        next_run_at: datetime | None = None,
        notify_policy: NotifyPolicy = NotifyPolicy.ALWAYS,
    ) -> Automation:
        """Persists a new active sensor or timer."""
        automation = Automation(
            topic_db_id=topic_db_id,
            host_id=host_id,
            reply_to_message_id=reply_to_message_id,
            name=name,
            kind=kind.value,
            status=AutomationStatus.ACTIVE.value,
            command=command,
            trigger_condition=trigger_condition.value,
            match_pattern=match_pattern,
            action_command=action_command,
            wake_mode=wake_mode.value,
            interval_sec=interval_sec,
            cooldown_sec=cooldown_sec,
            one_shot=one_shot,
            cron_expr=cron_expr,
            next_run_at=next_run_at,
            prompt=prompt,
            notify_policy=notify_policy.value,
            triggers_count=0,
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

    async def list_by_status(
        self,
        status: AutomationStatus,
        *,
        topic_db_id: int | None = None,
    ) -> tuple[Automation, ...]:
        """Lists automations matching a specific lifecycle status."""
        stmt = select(Automation).where(Automation.status == status.value)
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
        """Records trigger execution timestamp, increments triggers_count, and clears errors."""
        row = await self.get_by_id(automation_id)
        if row is None:
            msg = f"Automation not found: id={automation_id}"
            raise KeyError(msg)
        stmt = (
            update(Automation)
            .where(Automation.id == automation_id)
            .values(
                status=status.value,
                last_fired_at=datetime.now(tz=UTC),
                next_run_at=next_run_at,
                triggers_count=row.triggers_count + 1,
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
