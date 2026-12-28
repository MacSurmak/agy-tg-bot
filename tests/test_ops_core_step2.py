"""Unit and integration tests for Step 2: SecretRedactor, Ops Repos, AsyncSshPool, OpsSettings."""

from __future__ import annotations

import socket
from datetime import UTC, datetime

import asyncssh
import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.base import Base
from bot_core.domain.ops_enums import AutomationKind, AutomationStatus, SudoPolicy
from bot_core.domain.ops_models import Automation, Host, SshIdentity, WorkspaceTopic
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    ProxyJumpCycleError,
    TopicRepository,
)
from bot_core.infrastructure.secrets.redactor import SecretRedactor
from bot_core.infrastructure.ssh.asyncssh_pool import (
    AsyncSshPool,
    SshConnectionHandle,
    SshEndpoint,
    SshErrorKind,
    SshTransportError,
)


class _FakeSshConnection:
    """Deterministic in-memory stand-in for `asyncssh.SSHClientConnection`."""

    def __init__(self, alias: str, parent: SshConnectionHandle | None) -> None:
        self.alias = alias
        self.parent = parent
        self._closed = False

    def is_closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True

    async def wait_closed(self) -> None:
        self._closed = True


def test_secret_redactor_scrubs_headers_tokens_dsn_and_literals() -> None:
    """Verifies redaction of Immich API keys, Bearer headers, HF tokens, DSNs, and literals."""
    redactor = SecretRedactor(initial_secrets=("SuperSecretSudoPass!",))
    raw = (
        "curl -H 'x-api-key: 8ZvsbRr7Xp52kTZXS3kqaNVHMAZIuK0Z9hAx64lnCo' "
        "-H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig' "
        "HF=hf_AbCdEfGhIjKlMnOpQrStUvWxYz1234 "
        "postgresql+asyncpg://admin:MyDbPass99@192.168.40.104:5432/agy "
        "echo SuperSecretSudoPass!"
    )
    scrubbed = redactor.redact(raw)
    assert "8ZvsbRr7Xp52kTZXS3kqaNVHMAZIuK0Z9hAx64lnCo" not in scrubbed
    assert "eyJhbGciOiJIUzI1NiJ9" not in scrubbed
    assert "hf_AbCdEfGhIjKlMnOpQrStUvWxYz1234" not in scrubbed
    assert "MyDbPass99" not in scrubbed
    assert "SuperSecretSudoPass!" not in scrubbed
    assert scrubbed.count("[REDACTED]") >= 5


def test_ops_settings_rejects_default_timeout_above_max() -> None:
    """Fail-fast validation rejects default_exec_timeout_sec > max_exec_timeout_sec."""
    with pytest.raises(ValidationError):
        OpsSettings(
            agy_binary="/usr/local/bin/agy",
            agent_user="agy-agent",
            agent_name="ops",
            default_model="gemini-4-hydrogen-medium",
            infra_ssot_dir="/var/lib/agy-agent/infra-ssot",
            topics_root_dir="/var/lib/agy-agent/topics",
            mcp_bind_host="127.0.0.1",
            mcp_bind_port=8765,
            default_exec_timeout_sec=45,
            max_exec_timeout_sec=30,
            max_output_bytes=65536,
            sudo_ttl_sec=900,
            sudo_approval_wait_sec=60,
            ssh_idle_ttl_sec=300,
            ssh_connect_timeout_sec=10,
            burst_debounce_sec=1.5,
            automation_max_errors=5,
        )


@pytest.mark.asyncio
async def test_ops_repos_jump_chain_cycle_topics_and_automations() -> None:
    """Verifies HostRepository jump resolution, cycle detection, Topic & Automation repos."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(
            Base.metadata.create_all,
            tables=[
                SshIdentity.__table__,
                Host.__table__,
                WorkspaceTopic.__table__,
                Automation.__table__,
            ],
        )

    session_factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with session_factory() as session:
        host_repo = HostRepository(session)
        topic_repo = TopicRepository(session)
        auto_repo = AutomationRepository(session)

        ident = await host_repo.create_identity(
            name="primary",
            private_key_path="/etc/agy-bot/id_ed25519",
            public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest",
        )
        bastion = await host_repo.create_host(
            alias="bastion",
            hostname="172.16.6.1",
            username="user",
            identity_id=ident.id,
            passport_path="/var/lib/agy-agent/infra-ssot/hosts/bastion.md",
        )
        worker = await host_repo.create_host(
            alias="b650mt",
            hostname="172.16.6.6",
            username="user",
            identity_id=ident.id,
            proxy_jump_host_id=bastion.id,
            sudo_policy=SudoPolicy.ASK_WITH_TTL,
            passport_path="/var/lib/agy-agent/infra-ssot/hosts/b650mt.md",
        )

        chain = await host_repo.resolve_jump_chain("b650mt")
        assert tuple(h.alias for h in chain) == ("bastion", "b650mt")

        bastion.proxy_jump_host_id = worker.id
        await session.flush()
        with pytest.raises(ProxyJumpCycleError):
            await host_repo.resolve_jump_chain("b650mt")

        topic = await topic_repo.create(
            chat_id=-100123456,
            topic_id=4472,
            title="LLM-stack",
            model="gemini-4-hydrogen-medium",
            cwd_path="/var/lib/agy-agent/topics/topic_4472",
        )
        await topic_repo.update_last_user_msg_id(topic.id, message_id=7166)
        await topic_repo.update_conversation_id(topic.id, conversation_id="conv-uuid-1")
        loaded_topic = await topic_repo.get_by_chat_topic(chat_id=-100123456, topic_id=4472)
        assert loaded_topic is not None
        assert loaded_topic.last_user_msg_id == 7166
        assert loaded_topic.agy_conversation_id == "conv-uuid-1"

        sensor = await auto_repo.create(
            topic_db_id=topic.id,
            host_id=worker.id,
            name="slurm-watch",
            kind=AutomationKind.POLL_COMMAND,
            command="squeue -h | wc -l",
            match_pattern="^0$",
            interval_sec=60,
            prompt="Check finished Slurm jobs",
            next_run_at=datetime.now(tz=UTC),
        )
        assert await auto_repo.record_error(sensor.id, max_errors=2) == 1
        assert await auto_repo.record_error(sensor.id, max_errors=2) == 2
        failed_sensor = await auto_repo.get_by_id(sensor.id)
        assert failed_sensor is not None
        assert failed_sensor.status == AutomationStatus.FAILED.value

    await engine.dispose()


@pytest.mark.asyncio
async def test_asyncssh_pool_reuses_hops_protects_parents_and_classifies_errors() -> None:
    """Verifies ref-counted ProxyJump eviction protection and deterministic error mapping."""
    now = [100.0]
    opened: list[tuple[str, SshConnectionHandle | None]] = []

    async def _fake_connect(
        endpoint: SshEndpoint,
        parent: SshConnectionHandle | None,
        _timeout: float,
    ) -> SshConnectionHandle:
        conn = _FakeSshConnection(endpoint.alias, parent)
        opened.append((endpoint.alias, parent))
        return conn

    pool = AsyncSshPool(
        idle_ttl_sec=60.0,
        connect_timeout_sec=5.0,
        connect_fn=_fake_connect,
        clock=lambda: now[0],
    )
    bastion = SshEndpoint("bastion", "10.0.0.1", 22, "u", "/k")
    leaf = SshEndpoint("leaf", "10.0.0.2", 22, "u", "/k")

    async with pool.acquire((bastion, leaf)) as conn1:
        assert isinstance(conn1, _FakeSshConnection)
        assert conn1.alias == "leaf"
        assert conn1.parent is not None
        now[0] = 200.0
        assert await pool.evict_idle() == 0

    assert len(opened) == 2
    now[0] = 300.0
    assert await pool.evict_idle() == 1
    assert pool.active_aliases() == ("bastion",)
    assert await pool.evict_idle() == 1
    assert pool.active_aliases() == ()

    async def _fail_timeout(
        _ep: SshEndpoint,
        _parent: SshConnectionHandle | None,
        _timeout: float,
    ) -> SshConnectionHandle:
        raise TimeoutError

    async def _fail_auth(
        _ep: SshEndpoint,
        _parent: SshConnectionHandle | None,
        _timeout: float,
    ) -> SshConnectionHandle:
        raise asyncssh.PermissionDenied("bad key")

    async def _fail_dns(
        _ep: SshEndpoint,
        _parent: SshConnectionHandle | None,
        _timeout: float,
    ) -> SshConnectionHandle:
        raise socket.gaierror("name not resolved")

    for fn, expected_kind in (
        (_fail_timeout, SshErrorKind.TIMEOUT),
        (_fail_auth, SshErrorKind.AUTH_FAILED),
        (_fail_dns, SshErrorKind.DNS_FAILURE),
    ):
        err_pool = AsyncSshPool(connect_fn=fn)
        with pytest.raises(SshTransportError) as exc_info:
            async with err_pool.acquire((leaf,)):
                pytest.fail("Expected SshTransportError")
        assert exc_info.value.kind is expected_kind
