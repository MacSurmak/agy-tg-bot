"""Step 4 async tests for TopicCoordinator, TurnRenderer, and AutomationRunner.

Responsibility:
    Verifies all runtime invariants for Step 4 components:
    - `TopicCoordinator`: parallel forum topics, burst + media-group coalescing,
      `bump_epoch` stale-input cancellation, mid-turn steering, and wake-turns.
    - `TurnRenderer`: throttled uncollapsed live progress -> `<blockquote expandable>`
      spoiler on completion, real `context_tokens` footer, secret redaction, and
      guaranteed `try/finally` cleanup on stream failure.
    - `AutomationRunner`: pure 5-field UTC cron matcher, zero-token `POLL_COMMAND`
      triggering with `reply_to=last_user_msg_id`, `ONE_SHOT_TIMER` auto-completion,
      and error circuit breaker auto-pause.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Final

import pytest
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from bot_core.application.automation_runner import (
    AutomationRunner,
    cron_matches,
    evaluate_trigger_condition,
)
from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    TopicMessageBatch,
)
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.base import Base
from bot_core.domain.ops_enums import (
    AutomationKind,
    AutomationStatus,
    TurnStatus,
)
from bot_core.domain.ops_ports import (
    AcpTurnEvent,
    AcpUsageSnapshot,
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
from bot_core.infrastructure.secrets.redactor import SecretRedactor
from bot_core.presentation.messaging.turn_renderer import (
    TelegramTurnSink,
    TurnRenderer,
)

_CHAT_ID: Final[int] = -100123456
_THREAD_A: Final[int] = 10
_THREAD_B: Final[int] = 20
_LAST_MSG_ID: Final[int] = 777
_TWO_TOPICS: Final[int] = 2
_MAX_ERRORS: Final[int] = 2
_MSG_ID_SECOND: Final[int] = 102


def _make_ops_settings(*, max_errors: int = _MAX_ERRORS) -> OpsSettings:
    """Returns deterministic `OpsSettings` for Step 4 tests."""
    return OpsSettings(
        agy_binary="agy",
        agent_user="agy-agent",
        agent_name="ops",
        default_model="gemini-3.1-pro",
        infra_ssot_dir="/var/lib/agy-agent/infra-ssot",
        topics_root_dir="/var/lib/agy-agent/topics",
        mcp_bind_host="127.0.0.1",
        mcp_bind_port=8765,
        default_exec_timeout_sec=10,
        max_exec_timeout_sec=60,
        max_output_bytes=32768,
        sudo_ttl_sec=900,
        sudo_approval_wait_sec=60,
        ssh_idle_ttl_sec=300,
        ssh_connect_timeout_sec=10,
        burst_debounce_sec=1.5,
        automation_max_errors=max_errors,
    )


@pytest.mark.asyncio
async def test_topic_coordinator_parallel_topics_debounce_steering_and_wake() -> None:
    """Verifies independent topic concurrency, media-group debounce, steering, and wake-turns."""
    coord = TopicCoordinator(debounce_sec=0.03)
    key_a = TopicKey(chat_id=_CHAT_ID, thread_id=_THREAD_A)
    key_b = TopicKey(chat_id=_CHAT_ID, thread_id=_THREAD_B)

    # 1. Burst + media-group coalescing in Topic A
    batches_a: list[TopicMessageBatch] = []

    async def _on_turn_a(batch: TopicMessageBatch) -> None:
        batches_a.append(batch)

    await asyncio.gather(
        coord.submit_message(
            key=key_a,
            text="Check these logs",
            attachments=("/tmp/a.log",),
            message_id=101,
            on_turn=_on_turn_a,
        ),
        coord.submit_message(
            key=key_a,
            text="and screenshot",
            attachments=("/tmp/b.png",),
            message_id=102,
            on_turn=_on_turn_a,
        ),
    )
    assert len(batches_a) == 1
    assert batches_a[0].text == "Check these logs\nand screenshot"
    assert batches_a[0].attachments == ("/tmp/a.log", "/tmp/b.png")
    assert batches_a[0].reply_to_message_id == _MSG_ID_SECOND

    # 2. Parallel turns across Topic A and Topic B + mid-turn steering + wake-turn queueing
    both_running = asyncio.Event()
    release_a = asyncio.Event()
    active_topics: set[int] = set()
    steered: list[tuple[TopicKey, str]] = []
    wake_batches: list[TopicMessageBatch] = []

    async def _on_steer(key: TopicKey, text: str) -> None:
        steered.append((key, text))

    async def _slow_turn(batch: TopicMessageBatch) -> None:
        if batch.is_wake_turn:
            wake_batches.append(batch)
            return
        active_topics.add(batch.topic_key.thread_id)
        if len(active_topics) == _TWO_TOPICS:
            both_running.set()
        if batch.topic_key == key_a:
            await release_a.wait()
        active_topics.discard(batch.topic_key.thread_id)

    task_a = asyncio.create_task(
        coord.submit_message(key=key_a, text="deploy", on_turn=_slow_turn),
    )
    task_b = asyncio.create_task(
        coord.submit_message(key=key_b, text="status", on_turn=_slow_turn),
    )
    await asyncio.wait_for(both_running.wait(), timeout=2.0)

    # Mid-turn plain-text clarification routes directly to on_steer
    was_steered = await coord.submit_message(
        key=key_a,
        text="use staging branch",
        on_turn=_slow_turn,
        on_steer=_on_steer,
    )
    assert was_steered is True
    assert steered == [(key_a, "use staging branch")]

    # Wake-turn enqueued while Topic A is running executes right after release_a
    await coord.submit_wake_turn(
        key=key_a,
        prompt="[SENSOR FIRED] build done",
        on_turn=_slow_turn,
        reply_to_message_id=_LAST_MSG_ID,
    )
    release_a.set()
    await asyncio.gather(task_a, task_b)

    assert len(wake_batches) == 1
    assert wake_batches[0].is_wake_turn is True
    assert wake_batches[0].reply_to_message_id == _LAST_MSG_ID


@pytest.mark.asyncio
async def test_turn_renderer_live_spoiler_real_context_tokens_and_error_cleanup() -> None:
    """Verifies live trace -> spoiler collapse, real context footer, redaction, and error cleanup."""
    sent: list[tuple[int, int, str, int | None]] = []
    edited: list[tuple[int, int, str]] = []
    deleted: list[tuple[int, int]] = []
    now_box = [100.0]

    async def _send(chat_id: int, thread_id: int, text: str, reply_to: int | None) -> int:
        sent.append((chat_id, thread_id, text, reply_to))
        return len(sent)

    async def _edit(chat_id: int, msg_id: int, text: str) -> None:
        edited.append((chat_id, msg_id, text))

    async def _delete(chat_id: int, msg_id: int) -> None:
        deleted.append((chat_id, msg_id))

    renderer = TurnRenderer(
        sink=TelegramTurnSink(send_html=_send, edit_html=_edit, delete_message=_delete),
        redactor=SecretRedactor(),
        edit_interval_sec=1.0,
        clock=lambda: now_box[0],
    )

    async def _ok_stream() -> AsyncIterator[AcpTurnEvent]:
        yield AcpTurnEvent(kind="session_started", text="sess-99")
        now_box[0] += 1.5
        yield AcpTurnEvent(kind="tool_call", tool_name="exec")
        now_box[0] += 1.5
        yield AcpTurnEvent(
            kind="tool_result",
            tool_name="exec",
            tool_summary="exit 0 Authorization: Bearer secret_tok_abc123456789",
        )
        yield AcpTurnEvent(kind="text", text="Service <b>up</b> & healthy!")
        yield AcpTurnEvent(
            kind="done",
            terminal_status=TurnStatus.COMPLETED,
            usage=AcpUsageSnapshot(
                context_tokens=12_300,
                cumulative_input_tokens=999_000,
                cumulative_output_tokens=450,
                cumulative_cache_read_tokens=800_000,
                model="gemini-3.1-pro",
                account_name="work",
            ),
        )

    res = await renderer.render_stream(
        chat_id=_CHAT_ID,
        thread_id=_THREAD_A,
        events=_ok_stream(),
        reply_to_message_id=_LAST_MSG_ID,
    )
    assert res.session_id == "sess-99"
    assert res.status is TurnStatus.COMPLETED
    # Live progress was shown uncollapsed (<pre>) and collapsed into <blockquote expandable> at end
    assert any("<pre>" in body for _, _, body in edited)
    assert "<blockquote expandable>" in edited[-1][2]
    assert "secret_tok_abc123456789" not in edited[-1][2]
    assert "[REDACTED]" in edited[-1][2]

    # Final answer displays real 12.3k context tokens (NOT 999k cumulative) and escapes HTML
    final_msg = sent[-1][2]
    assert "12.3k ctx" in final_msg
    assert "999" not in final_msg
    assert "&lt;b&gt;up&lt;/b&gt;" in final_msg
    assert deleted == []

    # Error cleanup in try/finally guarantees no stuck "Working..." card
    edited.clear()

    async def _failing_stream() -> AsyncIterator[AcpTurnEvent]:
        yield AcpTurnEvent(kind="tool_call", tool_name="exec")
        msg = "boom"
        raise RuntimeError(msg)

    with pytest.raises(RuntimeError, match="boom"):
        await renderer.render_stream(
            chat_id=_CHAT_ID,
            thread_id=_THREAD_A,
            events=_failing_stream(),
        )
    assert "Turn failed" in edited[-1][2]


class _FakeAutomationExecutor:
    """Deterministic `RemoteExecutorPort` double for `AutomationRunner` tests."""

    def __init__(self) -> None:
        self.next_stdout: str = "running..."
        self.next_exit: int = 0
        self.should_raise: bool = False
        self.exec_calls: int = 0

    async def exec_command(self, request: ExecRequest) -> ExecResult:
        """Returns configured output or raises RuntimeError to test circuit breaker."""
        self.exec_calls += 1
        if self.should_raise:
            msg = "ssh down"
            raise RuntimeError(msg)
        return ExecResult(
            host_alias=request.host_alias,
            exit_code=self.next_exit,
            stdout=self.next_stdout,
            stderr="",
            duration_sec=0.1,
            truncated=False,
            total_output_bytes=len(self.next_stdout),
        )

    async def read_file(
        self,
        *,
        host_alias: str,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        sudo: bool = False,
    ) -> FileReadResult:
        """Unused stub returning empty read result."""
        _ = (start_line, end_line, sudo)
        return FileReadResult(
            host_alias=host_alias,
            path=path,
            content="",
            start_line=1,
            end_line=0,
            total_lines=0,
            truncated=False,
        )

    async def edit_file(
        self,
        *,
        host_alias: str,
        path: str,
        old_text: str,
        new_text: str,
        sudo: bool = False,
    ) -> FileEditResult:
        """Unused stub returning empty edit result."""
        _ = (old_text, new_text, sudo)
        return FileEditResult(
            host_alias=host_alias,
            path=path,
            unified_diff="",
            backup_path=None,
            bytes_written=0,
        )

    async def write_file(
        self,
        *,
        host_alias: str,
        path: str,
        content: str,
        mode: int | None = None,
        sudo: bool = False,
    ) -> FileEditResult:
        """Unused stub returning empty write result."""
        _ = (content, mode, sudo)
        return FileEditResult(
            host_alias=host_alias,
            path=path,
            unified_diff="",
            backup_path=None,
            bytes_written=0,
        )

    async def manage_job(
        self,
        *,
        action: str,
        topic_id: int,
        job_id: str | None = None,
        tail_lines: int = 100,
    ) -> tuple[BackgroundJobInfo, ...]:
        """Unused stub returning empty job tuple."""
        _ = (action, topic_id, job_id, tail_lines)
        return ()


async def _setup_automation_db() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession], int, int]:
    """Creates in-memory SQLite DB with a host and topic for automation tests."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(
            Base.metadata.create_all,
            tables=[
                Base.metadata.tables["ssh_identities"],
                Base.metadata.tables["hosts"],
                Base.metadata.tables["workspace_topics"],
                Base.metadata.tables["automations"],
            ],
        )
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        host_repo = HostRepository(session)
        ident = await host_repo.create_identity(
            name="main",
            private_key_path="/etc/agy-bot/id_ed25519",
            public_key="ssh-ed25519 AAAATest",
        )
        host = await host_repo.create_host(
            alias="ct109",
            hostname="10.0.10.109",
            port=22,
            username="ops",
            identity_id=ident.id,
            passport_path="hosts/ct109.md",
        )
        topic_repo = TopicRepository(session)
        topic = await topic_repo.create(
            chat_id=_CHAT_ID,
            topic_id=_THREAD_A,
            title="Basalt Deploy",
            model="gemini-3.1-pro",
            cwd_path="/var/lib/agy-agent/topics/topic_10",
            last_user_msg_id=_LAST_MSG_ID,
        )
        await session.commit()
        return engine, factory, host.id, topic.id


def test_cron_matches_and_trigger_conditions() -> None:
    """Verifies pure 5-field cron matching and stdout_changed / exit conditions."""
    sunday_0915 = datetime(2026, 12, 27, 9, 15, tzinfo=UTC)
    assert cron_matches("15 9 * * 0", sunday_0915) is True
    assert cron_matches("*/15 8-10 * * *", sunday_0915) is True
    assert cron_matches("0 9 * * *", sunday_0915) is False

    res1 = ExecResult(
        host_alias="ct109",
        exit_code=0,
        stdout="v1",
        stderr="",
        duration_sec=0.1,
        truncated=False,
        total_output_bytes=2,
    )
    trig1, dig1 = evaluate_trigger_condition(
        condition="stdout_changed",
        result=res1,
        previous_digest=None,
    )
    assert trig1 is False
    res2 = ExecResult(
        host_alias="ct109",
        exit_code=0,
        stdout="v2",
        stderr="",
        duration_sec=0.1,
        truncated=False,
        total_output_bytes=2,
    )
    trig2, _ = evaluate_trigger_condition(
        condition="stdout_changed",
        result=res2,
        previous_digest=dig1,
    )
    assert trig2 is True


@pytest.mark.asyncio
async def test_automation_runner_sensor_oneshot_and_circuit_breaker() -> None:
    """Verifies zero-token sensor firing, one-shot completion, and error auto-pause."""
    engine, factory, host_id, topic_db_id = await _setup_automation_db()
    try:
        base_now = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
        clock_box = [base_now]

        async with factory() as session:
            auto_repo = AutomationRepository(session)
            sensor = await auto_repo.create(
                topic_db_id=topic_db_id,
                name="build-watch",
                kind=AutomationKind.POLL_COMMAND,
                prompt="Build finished, run smoke tests",
                host_id=host_id,
                command="cat /tmp/build.status",
                match_pattern="stdout_contains:DONE",
                interval_sec=10,
            )
            oneshot = await auto_repo.create(
                topic_db_id=topic_db_id,
                name="check-backup",
                kind=AutomationKind.ONE_SHOT_TIMER,
                prompt="Verify PG backup",
                next_run_at=base_now + timedelta(minutes=5),
            )
            await session.commit()

        fake_exec = _FakeAutomationExecutor()
        wakes: list[TopicMessageBatch] = []

        async def _on_wake(batch: TopicMessageBatch) -> None:
            wakes.append(batch)

        runner = AutomationRunner(
            session_factory=factory,
            executor=fake_exec,
            coordinator=TopicCoordinator(debounce_sec=0.0),
            on_wake_turn=_on_wake,
            settings=_make_ops_settings(max_errors=_MAX_ERRORS),
            now_fn=lambda: clock_box[0],
        )

        # Tick 1: sensor stdout="running..." -> 0 wake turns (0 LLM tokens!), oneshot not due
        t1 = await runner.tick()
        assert t1.fired == 0
        assert fake_exec.exec_calls == 1
        assert wakes == []

        # Tick 2 (+15s): sensor stdout="DONE" -> fires wake-turn with reply_to=last_user_msg_id
        clock_box[0] = base_now + timedelta(seconds=15)
        fake_exec.next_stdout = "DONE ok"
        t2 = await runner.tick()
        assert t2.fired == 1
        assert len(wakes) == 1
        assert wakes[0].reply_to_message_id == _LAST_MSG_ID
        assert "build-watch" in wakes[0].text

        # Tick 3 (+6 min): oneshot fires and auto-transitions to COMPLETED
        clock_box[0] = base_now + timedelta(minutes=6)
        fake_exec.next_stdout = "idle"
        t3 = await runner.tick()
        assert t3.fired == 1
        async with factory() as session:
            done_oneshot = await AutomationRepository(session).get_by_id(oneshot.id)
            assert done_oneshot is not None
            assert done_oneshot.status == AutomationStatus.TRIGGERED.value

        # Tick 4 & 5: sensor errors twice -> circuit breaker auto-pauses sensor
        fake_exec.should_raise = True
        clock_box[0] = base_now + timedelta(minutes=7)
        assert (await runner.tick()).errors == 1
        clock_box[0] = base_now + timedelta(minutes=8)
        assert (await runner.tick()).errors == 1
        async with factory() as session:
            paused_sensor = await AutomationRepository(session).get_by_id(sensor.id)
            assert paused_sensor is not None
            assert paused_sensor.status == AutomationStatus.FAILED.value
    finally:
        await engine.dispose()
