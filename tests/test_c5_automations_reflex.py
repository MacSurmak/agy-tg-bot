"""Tests for C5: 0-token reflex sensors, STREAM_WATCH, rising-edge/cooldown, and relative time."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.application.automation_runner import (
    AutomationRunner,
    evaluate_trigger_condition,
    parse_relative_or_iso_utc,
)
from bot_core.application.topic_coordinator import TopicCoordinator, TopicMessageBatch
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.base import Base
from bot_core.domain.ops_enums import (
    AutomationKind,
    NotifyPolicy,
    SensorTriggerCondition,
    SensorWakeMode,
)
from bot_core.domain.ops_ports import (
    BackgroundJobInfo,
    ExecRequest,
    ExecResult,
    FileEditResult,
    FileReadResult,
)
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)


class _RecordingExecutor:
    def __init__(self, responses: list[ExecResult]) -> None:
        self._responses = list(responses)
        self.commands: list[str] = []

    async def exec_command(self, request: ExecRequest) -> ExecResult:
        self.commands.append(request.command)
        return self._responses.pop(0)

    async def read_file(
        self,
        *,
        host_alias: str,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        sudo: bool = False,
    ) -> FileReadResult:
        _ = (host_alias, path, start_line, end_line, sudo)
        msg = "unused"
        raise NotImplementedError(msg)

    async def edit_file(
        self,
        *,
        host_alias: str,
        path: str,
        old_text: str,
        new_text: str,
        sudo: bool = False,
    ) -> FileEditResult:
        _ = (host_alias, path, old_text, new_text, sudo)
        msg = "unused"
        raise NotImplementedError(msg)

    async def write_file(
        self,
        *,
        host_alias: str,
        path: str,
        content: str,
        mode: int | None = None,
        sudo: bool = False,
    ) -> FileEditResult:
        _ = (host_alias, path, content, mode, sudo)
        msg = "unused"
        raise NotImplementedError(msg)

    async def manage_job(
        self,
        *,
        action: str,
        topic_id: int,
        job_id: str | None = None,
        tail_lines: int = 100,
    ) -> tuple[BackgroundJobInfo, ...]:
        _ = (action, topic_id, job_id, tail_lines)
        return ()


def _ops_settings(tmp_path: Path) -> OpsSettings:
    return OpsSettings(
        agy_binary="agy",
        agent_user="agy-agent",
        agent_name="ops",
        default_model="gemini-2.5-pro",
        infra_ssot_dir=str(tmp_path / "infra"),
        topics_root_dir=str(tmp_path / "topics"),
        mcp_bind_host="127.0.0.1",
        mcp_bind_port=8765,
        default_exec_timeout_sec=10,
        max_exec_timeout_sec=60,
        max_output_bytes=32768,
        sudo_ttl_sec=900,
        sudo_approval_wait_sec=60,
        ssh_idle_ttl_sec=300,
        ssh_connect_timeout_sec=10,
        burst_debounce_sec=0.05,
        automation_max_errors=5,
    )


def test_parse_relative_or_iso_utc_and_regex_condition() -> None:
    base = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    assert parse_relative_or_iso_utc("+5m", now=base) == datetime(2026, 12, 29, 12, 5, 0, tzinfo=UTC)
    assert parse_relative_or_iso_utc("2026-12-30T00:00:00Z", now=base) == datetime(
        2026,
        12,
        30,
        0,
        0,
        0,
        tzinfo=UTC,
    )

    res = ExecResult(
        host_alias="h1",
        exit_code=0,
        stdout="FATAL: OOM killer invoked",
        stderr="",
        duration_sec=0.1,
        truncated=False,
        total_output_bytes=25,
    )
    matched, _ = evaluate_trigger_condition(
        condition="on_regex_match",
        result=res,
        previous_digest=None,
        match_pattern=r"oom\s+killer",
    )
    assert matched is True


@pytest.mark.asyncio
async def test_zero_token_reflex_skips_llm_wake_on_action_success(tmp_path: Path) -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async with factory() as session:
        host_repo = HostRepository(session)
        ident = await host_repo.upsert_identity(
            name="homelab",
            username="root",
            private_key_path="/tmp/id",
            public_key="ssh-ed25519 AAAA",
        )
        host = await host_repo.create_host(
            alias="proxmox",
            hostname="192.168.10.30",
            port=22,
            username="root",
            identity_id=ident.id,
            passport_path="/tmp/infra-proxmox.md",
        )
        topic = await TopicRepository(session).create(
            chat_id=-1001,
            topic_id=10,
            title="Ops",
            model="gemini-2.5-pro",
            cwd_path=str(tmp_path),
        )
        await AutomationRepository(session).create(
            topic_db_id=topic.id,
            host_id=host.id,
            name="Restart nginx reflex",
            kind=AutomationKind.POLL_COMMAND,
            command="systemctl is-active nginx",
            trigger_condition=SensorTriggerCondition.ON_EXIT_NONZERO,
            action_command="systemctl restart nginx",
            wake_mode=SensorWakeMode.ON_ACTION_FAILURE,
            notify_policy=NotifyPolicy.ALWAYS,
            interval_sec=5,
            cooldown_sec=30,
            one_shot=True,
            prompt="Investigate nginx failure",
        )
        await session.commit()

    executor = _RecordingExecutor(
        [
            ExecResult(
                host_alias="proxmox",
                exit_code=3,
                stdout="inactive",
                stderr="",
                duration_sec=0.1,
                truncated=False,
                total_output_bytes=8,
            ),
            ExecResult(
                host_alias="proxmox",
                exit_code=0,
                stdout="restarted ok",
                stderr="",
                duration_sec=0.2,
                truncated=False,
                total_output_bytes=12,
            ),
        ],
    )
    woken: list[str] = []
    reflex_reports: list[tuple[int, int, str, str, int | None]] = []

    async def _on_wake(req: TopicMessageBatch) -> None:
        woken.append(req.text)

    async def _on_reflex(
        chat_id: int,
        thread_id: int,
        name: str,
        report: str,
        reply_id: int | None,
    ) -> None:
        reflex_reports.append((chat_id, thread_id, name, report, reply_id))

    coord = TopicCoordinator(debounce_sec=0.01)
    runner = AutomationRunner(
        session_factory=factory,
        executor=executor,
        coordinator=coord,
        on_wake_turn=_on_wake,
        on_reflex_report=_on_reflex,
        settings=_ops_settings(tmp_path),
    )

    summary = await runner.tick()
    assert summary.fired == 1
    assert executor.commands == ["systemctl is-active nginx", "systemctl restart nginx"]
    assert woken == []
    assert len(reflex_reports) == 1
    assert "restarted ok" in reflex_reports[0][3]

    await engine.dispose()


@pytest.mark.asyncio
async def test_stream_watch_triggers_and_completes_one_shot(tmp_path: Path) -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    async with factory() as session:
        host_repo = HostRepository(session)
        ident = await host_repo.upsert_identity(
            name="homelab",
            username="root",
            private_key_path="/tmp/id",
            public_key="ssh-ed25519 AAAA",
        )
        host = await host_repo.create_host(
            alias="proxmox",
            hostname="192.168.10.30",
            port=22,
            username="root",
            identity_id=ident.id,
            passport_path="/tmp/infra-proxmox.md",
        )
        topic = await TopicRepository(session).create(
            chat_id=-1001,
            topic_id=20,
            title="Logs",
            model="gemini-2.5-pro",
            cwd_path=str(tmp_path),
        )
        await AutomationRepository(session).create(
            topic_db_id=topic.id,
            host_id=host.id,
            name="Watch kernel panic",
            kind=AutomationKind.STREAM_WATCH,
            command="journalctl -f",
            match_pattern="PANIC",
            wake_mode=SensorWakeMode.NEVER,
            notify_policy=NotifyPolicy.ALWAYS,
            one_shot=True,
            prompt="Report panic",
        )
        await session.commit()

    reports: list[str] = []
    done_ev = asyncio.Event()

    async def _stream_starter(_host: str, _cmd: str) -> AsyncIterator[str]:
        yield "normal log line\n"
        yield "CRITICAL PANIC in module foo\n"
        yield "stack frame #1\n"

    async def _on_wake(_req: TopicMessageBatch) -> None:
        return None

    async def _on_reflex(
        _chat_id: int,
        _thread_id: int,
        _name: str,
        report: str,
        _reply_id: int | None,
    ) -> None:
        reports.append(report)
        done_ev.set()

    coord = TopicCoordinator(debounce_sec=0.01)
    runner = AutomationRunner(
        session_factory=factory,
        executor=_RecordingExecutor([]),
        coordinator=coord,
        on_wake_turn=_on_wake,
        on_reflex_report=_on_reflex,
        stream_starter=_stream_starter,
        settings=_ops_settings(tmp_path),
    )

    started = await runner.start_stream_watchers()
    assert started == 1
    await asyncio.wait_for(done_ev.wait(), timeout=2.0)
    await runner.stop_stream_watchers()
    assert len(reports) == 1
    assert "CRITICAL PANIC" in reports[0]
    assert "stack frame #1" in reports[0]

    await engine.dispose()
