"""Zero-token sensor, continuous stream watcher, and scheduled timer runner.

Responsibility:
    Evaluates all active `Automation` rows from PostgreSQL without spending any
    LLM tokens until a trigger fires:
    - `POLL_COMMAND`: runs a lightweight remote check via `RemoteExecutorPort`
      with rising-edge + cooldown debouncing across `on_exit_zero`, `on_exit_nonzero`,
      `on_output_change`, `on_regex_match`, and `stdout_contains:<substr>`.
    - `STREAM_WATCH`: maintains persistent background line-stream tasks via an
      injected stream starter, matching regex lines with 0.35s stack-trace burst
      drain and automatic reconnect.
    - 3-stage 0-token reflex pipeline ported from old `sensor_service.py`:
      Stage 1 executes `action_command` (0 tokens); Stage 2 honors
      `SensorWakeMode` (`NEVER`, `ON_ACTION_FAILURE`, `ALWAYS`) and `NotifyPolicy`
      via direct Telegram reflex report; Stage 3 wakes the LLM via `TopicCoordinator`.
    - `CRON_TIMER` & `ONE_SHOT_TIMER`: stdlib 5-field UTC cron matcher + relative/ISO
      timestamp parser (`+60s`, `+5m`, `+2h`, `+1d`).

Invariants:
    - Zero LLM tokens consumed on non-triggered polls or `NEVER`/`ON_ACTION_FAILURE`
      resolved reflexes.
    - Zero `Any`/`object`, 100% UTC timestamps, clean background task cancellation.

Dependencies:
    asyncio, contextlib, dataclasses, datetime, hashlib, re, collections.abc, typing,
    sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    TopicTurnCallback,
)
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.ops_enums import (
    AutomationKind,
    AutomationStatus,
    NotifyPolicy,
    SensorWakeMode,
)
from bot_core.domain.ops_models import Automation
from bot_core.domain.ops_ports import ExecRequest, ExecResult, RemoteExecutorPort
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)

__all__: Final[tuple[str, ...]] = (
    "AutomationRunner",
    "ReflexReportCallback",
    "StreamStarterCallback",
    "TickSummary",
    "cron_matches",
    "evaluate_trigger_condition",
    "parse_relative_or_iso_utc",
)

type ReflexReportCallback = Callable[[int, int, str, str, int | None], Awaitable[None]]
type StreamStarterCallback = Callable[[str, str], AsyncIterator[str]]

_CRON_FIELDS: Final[int] = 5
_MIN_POLL_SEC: Final[int] = 5
_BURST_DRAIN_SEC: Final[float] = 0.35
_BURST_MAX_LINES: Final[int] = 25
_STREAM_RECONNECT_SEC: Final[float] = 5.0
_RELATIVE_TIME_RE: Final[re.Pattern[str]] = re.compile(
    r"^\+?\s*(\d+)\s*([smhd])$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class TickSummary:
    """Deterministic telemetry returned by one `AutomationRunner.tick()` pass."""

    checked: int
    fired: int
    errors: int


def parse_relative_or_iso_utc(spec: str, *, now: datetime | None = None) -> datetime:
    """Parses relative (`+60s`, `+5m`, `+2h`, `+1d`) or ISO-8601 datetime into UTC."""
    cleaned = spec.strip()
    ref_now = datetime.now(tz=UTC) if now is None else now.astimezone(UTC)
    rel_match = _RELATIVE_TIME_RE.match(cleaned)
    if rel_match is not None:
        amount = int(rel_match.group(1))
        unit = rel_match.group(2).lower()
        delta_map = {
            "s": timedelta(seconds=amount),
            "m": timedelta(minutes=amount),
            "h": timedelta(hours=amount),
            "d": timedelta(days=amount),
        }
        return ref_now + delta_map[unit]

    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _match_cron_field(expr: str, *, value: int, min_val: int, max_val: int) -> bool:
    """Matches a single cron field (`*`, `*/step`, `a-b`, `a-b/step`, comma lists)."""
    for part in expr.split(","):
        token = part.strip()
        if not token:
            continue
        step = 1
        base = token
        if "/" in token:
            base, step_str = token.split("/", 1)
            step = int(step_str)
            if step <= 0:
                msg = f"Invalid cron step in '{expr}'"
                raise ValueError(msg)

        if base == "*":
            start, end = min_val, max_val
        elif "-" in base:
            low_str, high_str = base.split("-", 1)
            start, end = int(low_str), int(high_str)
        else:
            single = int(base)
            start, end = single, single

        if start <= value <= end and (value - start) % step == 0:
            return True
    return False


def cron_matches(expr: str, dt_utc: datetime) -> bool:
    """Returns True if `dt_utc` matches a 5-field cron expression (`min hour dom mon dow`)."""
    fields = expr.strip().split()
    if len(fields) != _CRON_FIELDS:
        msg = f"Cron expression must have 5 fields, got: '{expr}'"
        raise ValueError(msg)
    minute_f, hour_f, dom_f, month_f, dow_f = fields
    cron_dow = (dt_utc.weekday() + 1) % 7
    return (
        _match_cron_field(minute_f, value=dt_utc.minute, min_val=0, max_val=59)
        and _match_cron_field(hour_f, value=dt_utc.hour, min_val=0, max_val=23)
        and _match_cron_field(dom_f, value=dt_utc.day, min_val=1, max_val=31)
        and _match_cron_field(month_f, value=dt_utc.month, min_val=1, max_val=12)
        and _match_cron_field(dow_f, value=cron_dow, min_val=0, max_val=6)
    )


def evaluate_trigger_condition(
    *,
    condition: str | None,
    result: ExecResult,
    previous_digest: str | None,
    match_pattern: str | None = None,
) -> tuple[bool, str]:
    """Evaluates a sensor trigger condition and returns `(triggered, new_stdout_digest)`."""
    digest = hashlib.sha256(result.stdout.encode("utf-8", errors="replace")).hexdigest()
    cond = (condition if condition is not None else "exit_zero").strip()

    if cond in ("exit_zero", "on_exit_zero"):
        return result.exit_code == 0, digest
    if cond in ("exit_nonzero", "on_exit_nonzero"):
        return result.exit_code is not None and result.exit_code != 0, digest
    if cond.startswith("stdout_contains:"):
        needle = cond[len("stdout_contains:") :]
        return needle in result.stdout, digest
    if cond in ("stdout_changed", "on_output_change"):
        if previous_digest is None:
            return False, digest
        return digest != previous_digest, digest
    if cond == "on_regex_match":
        pat = match_pattern if (match_pattern is not None and match_pattern.strip()) else ".+"
        return re.search(pat, result.stdout, re.IGNORECASE | re.MULTILINE) is not None, digest

    msg = f"Unsupported trigger_condition: '{cond}'"
    raise ValueError(msg)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _build_reflex_report(
    *,
    auto_name: str,
    captured_output: str,
    action_command: str | None,
    action_rc: int | None,
    action_output: str,
) -> str:
    lines: list[str] = [
        f"⚡ <b>Reflex Sensor:</b> {auto_name}",
        f"<pre>{captured_output[:600]}</pre>",
    ]
    if action_command is not None:
        lines.append(f"Action (exit={action_rc}): <code>{action_command}</code>")
        if action_output.strip():
            lines.append(f"<pre>{action_output[:1500]}</pre>")
    return "\n".join(lines)


class AutomationRunner:
    """Evaluates zero-token sensors, stream watchers, and timers with 3-stage reflex pipeline."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        executor: RemoteExecutorPort,
        coordinator: TopicCoordinator,
        on_wake_turn: TopicTurnCallback,
        settings: OpsSettings,
        on_reflex_report: ReflexReportCallback | None = None,
        stream_starter: StreamStarterCallback | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        """Initializes runner with DB factory, executor, coordinator, and optional reflex/stream hooks."""
        self._session_factory = session_factory
        self._executor = executor
        self._coordinator = coordinator
        self._on_wake_turn = on_wake_turn
        self._on_reflex_report = on_reflex_report
        self._stream_starter = stream_starter
        self._settings = settings
        self._now_fn: Callable[[], datetime] = (
            (lambda: datetime.now(tz=UTC)) if now_fn is None else now_fn
        )
        self._last_checked: dict[int, datetime] = {}
        self._last_digests: dict[int, str] = {}
        self._was_active: dict[int, bool] = {}
        self._last_fired_ts: dict[int, datetime] = {}
        self._stream_tasks: dict[int, asyncio.Task[None]] = {}

    def _is_poll_due(self, auto: Automation, *, now: datetime) -> bool:
        interval = max(_MIN_POLL_SEC, auto.interval_sec or 60)
        last = self._last_checked.get(auto.id)
        if last is None:
            return True
        return (now - last).total_seconds() >= interval

    def _is_cron_due(self, auto: Automation, *, now: datetime) -> bool:
        if not auto.cron_expr:
            return False
        if not cron_matches(auto.cron_expr, now):
            return False
        last_fired = _ensure_utc(auto.last_fired_at)
        if last_fired is None:
            return True
        return (
            last_fired.year,
            last_fired.month,
            last_fired.day,
            last_fired.hour,
            last_fired.minute,
        ) != (now.year, now.month, now.day, now.hour, now.minute)

    def _should_fire_edge_or_cooldown(self, auto: Automation, *, now: datetime) -> bool:
        was_active = self._was_active.get(auto.id, False)
        last_fired = self._last_fired_ts.get(auto.id)
        cooldown_sec = max(0, auto.cooldown_sec)
        cooldown_ok = (
            last_fired is None or (now - last_fired).total_seconds() >= float(cooldown_sec)
        )
        if (not was_active) or cooldown_ok:
            self._was_active[auto.id] = True
            self._last_fired_ts[auto.id] = now
            return True
        return False

    async def _run_reflex_and_dispatch(
        self,
        *,
        auto: Automation,
        host_alias: str | None,
        chat_id: int,
        thread_id: int,
        fallback_msg_id: int | None,
        captured_output: str,
        should_complete: bool,
    ) -> None:
        """Executes Stage 1 reflex, Stage 2 wake_mode filter, and Stage 3 LLM wake-turn."""
        reply_id = (
            auto.reply_to_message_id
            if auto.reply_to_message_id is not None
            else fallback_msg_id
        )
        new_status = AutomationStatus.TRIGGERED if should_complete else AutomationStatus.ACTIVE
        async with self._session_factory() as session:
            await AutomationRepository(session).record_fire(auto.id, status=new_status)
            await session.commit()

        action_rc: int | None = None
        action_output = ""
        if auto.action_command and host_alias is not None:
            action_res = await self._executor.exec_command(
                ExecRequest(
                    host_alias=host_alias,
                    command=auto.action_command,
                    topic_id=thread_id,
                    sudo=False,
                    timeout_sec=self._settings.max_exec_timeout_sec,
                ),
            )
            action_rc = action_res.exit_code
            action_output = action_res.stdout.strip()

        wake_mode = SensorWakeMode(auto.wake_mode)
        notify_policy = NotifyPolicy(auto.notify_policy)

        if wake_mode is SensorWakeMode.NEVER:
            should_report = notify_policy is NotifyPolicy.ALWAYS or (
                action_rc is not None and action_rc != 0
            )
            if should_report and self._on_reflex_report is not None:
                report = _build_reflex_report(
                    auto_name=auto.name,
                    captured_output=captured_output,
                    action_command=auto.action_command,
                    action_rc=action_rc,
                    action_output=action_output,
                )
                await self._on_reflex_report(chat_id, thread_id, auto.name, report, reply_id)
            return

        if (
            wake_mode is SensorWakeMode.ON_ACTION_FAILURE
            and auto.action_command is not None
            and action_rc == 0
        ):
            if notify_policy is NotifyPolicy.ALWAYS and self._on_reflex_report is not None:
                report = _build_reflex_report(
                    auto_name=auto.name,
                    captured_output=captured_output,
                    action_command=auto.action_command,
                    action_rc=action_rc,
                    action_output=action_output,
                )
                await self._on_reflex_report(chat_id, thread_id, auto.name, report, reply_id)
            return

        reflex_block = ""
        if auto.action_command is not None:
            reflex_block = (
                f"\nReflex action (exit={action_rc}): {auto.action_command}\n"
                f"Reflex output:\n{action_output[:2000]}\n"
            )
        host_label = host_alias if host_alias is not None else "local"
        wake_prompt = (
            f"[SENSOR FIRED: {auto.name} on {host_label}]\n"
            f"{auto.prompt}\n\n"
            f"Output:\n{captured_output[:2000]}"
            f"{reflex_block}"
        )
        await self._coordinator.submit_wake_turn(
            key=TopicKey(chat_id=chat_id, thread_id=thread_id),
            prompt=wake_prompt,
            on_turn=self._on_wake_turn,
            reply_to_message_id=reply_id,
        )

    async def _evaluate_poll_sensor(
        self,
        *,
        auto: Automation,
        host_alias: str,
        topic_id: int,
        now: datetime,
    ) -> tuple[str | None, bool]:
        if not self._is_poll_due(auto, now=now):
            return None, False
        if not auto.command:
            msg = f"Sensor automation '{auto.name}' has no command"
            raise ValueError(msg)

        self._last_checked[auto.id] = now
        result = await self._executor.exec_command(
            ExecRequest(
                host_alias=host_alias,
                command=auto.command,
                topic_id=topic_id,
                sudo=False,
                timeout_sec=self._settings.default_exec_timeout_sec,
            ),
        )
        cond_expr = (
            auto.match_pattern
            if (
                auto.match_pattern is not None
                and auto.match_pattern.startswith(
                    ("exit_", "stdout_contains:", "stdout_changed"),
                )
            )
            else auto.trigger_condition
        )
        triggered, new_digest = evaluate_trigger_condition(
            condition=cond_expr,
            result=result,
            previous_digest=self._last_digests.get(auto.id),
            match_pattern=auto.match_pattern,
        )
        self._last_digests[auto.id] = new_digest
        if not triggered:
            self._was_active[auto.id] = False
            return None, False
        if not self._should_fire_edge_or_cooldown(auto, now=now):
            return None, False

        captured = result.stdout.strip() or f"[exit={result.exit_code}]"
        return captured, auto.one_shot

    async def start_stream_watchers(self) -> int:
        """Spawns persistent background tasks for all active `STREAM_WATCH` automations."""
        if self._stream_starter is None:
            return 0
        started = 0
        async with self._session_factory() as session:
            active_list = await AutomationRepository(session).list_active()
            topic_repo = TopicRepository(session)
            host_repo = HostRepository(session)
            for auto in active_list:
                if AutomationKind(auto.kind) is not AutomationKind.STREAM_WATCH:
                    continue
                if auto.id in self._stream_tasks and not self._stream_tasks[auto.id].done():
                    continue
                topic = await topic_repo.get_by_id(auto.topic_db_id)
                if topic is None or topic.is_archived or auto.host_id is None:
                    continue
                host = await host_repo.get_by_id(auto.host_id)
                if host is None or not auto.command:
                    continue
                task = asyncio.create_task(
                    self._run_stream_watch_loop(
                        auto=auto,
                        host_alias=host.alias,
                        chat_id=topic.chat_id,
                        thread_id=topic.topic_id,
                        fallback_msg_id=topic.last_user_msg_id,
                    ),
                    name=f"stream-watch-{auto.id}",
                )
                self._stream_tasks[auto.id] = task
                started += 1
        return started

    async def stop_stream_watchers(self) -> None:
        """Cancels and awaits all running `STREAM_WATCH` background tasks."""
        tasks = list(self._stream_tasks.values())
        self._stream_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        for task in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def _run_stream_watch_loop(
        self,
        *,
        auto: Automation,
        host_alias: str,
        chat_id: int,
        thread_id: int,
        fallback_msg_id: int | None,
    ) -> None:
        if self._stream_starter is None or not auto.command:
            return
        pattern = re.compile(
            auto.match_pattern if auto.match_pattern else ".+",
            re.IGNORECASE,
        )
        while True:
            stream = self._stream_starter(host_alias, auto.command)
            async for raw_line in stream:
                line = raw_line.rstrip()
                if not line or pattern.search(line) is None:
                    continue
                captured = [line]
                with contextlib.suppress(TimeoutError):
                    async with asyncio.timeout(_BURST_DRAIN_SEC):
                        async for extra in stream:
                            captured.append(extra.rstrip())
                            if len(captured) >= _BURST_MAX_LINES:
                                break
                await self._run_reflex_and_dispatch(
                    auto=auto,
                    host_alias=host_alias,
                    chat_id=chat_id,
                    thread_id=thread_id,
                    fallback_msg_id=fallback_msg_id,
                    captured_output="\n".join(captured),
                    should_complete=auto.one_shot,
                )
                if auto.one_shot:
                    return
                if auto.cooldown_sec > 0:
                    await asyncio.sleep(float(auto.cooldown_sec))
            await asyncio.sleep(_STREAM_RECONNECT_SEC)

    async def _process_one_tick_item(
        self,
        *,
        auto: Automation,
        chat_id: int,
        thread_id: int,
        last_user_msg_id: int | None,
        host_alias: str | None,
        now: datetime,
    ) -> bool:
        kind = AutomationKind(auto.kind)
        if kind is AutomationKind.STREAM_WATCH and self._stream_starter is not None:
            return False

        if kind in (AutomationKind.POLL_COMMAND, AutomationKind.STREAM_WATCH):
            if host_alias is None:
                msg = f"Sensor automation '{auto.name}' requires a valid host"
                raise ValueError(msg)
            captured, should_complete = await self._evaluate_poll_sensor(
                auto=auto,
                host_alias=host_alias,
                topic_id=thread_id,
                now=now,
            )
            if captured is None:
                return False
            await self._run_reflex_and_dispatch(
                auto=auto,
                host_alias=host_alias,
                chat_id=chat_id,
                thread_id=thread_id,
                fallback_msg_id=last_user_msg_id,
                captured_output=captured,
                should_complete=should_complete,
            )
            return True

        if kind is AutomationKind.CRON_TIMER:
            if not self._is_cron_due(auto, now=now):
                return False
            wake_prompt = f"[CRON TIMER: {auto.name}]\n{auto.prompt}"
            should_complete = False
        else:
            trigger_at = _ensure_utc(auto.next_run_at)
            if trigger_at is None or now < trigger_at:
                return False
            wake_prompt = f"[ONE-SHOT TIMER: {auto.name}]\n{auto.prompt}"
            should_complete = True

        new_status = AutomationStatus.TRIGGERED if should_complete else AutomationStatus.ACTIVE
        async with self._session_factory() as session:
            await AutomationRepository(session).record_fire(auto.id, status=new_status)
            await session.commit()

        reply_id = (
            auto.reply_to_message_id
            if auto.reply_to_message_id is not None
            else last_user_msg_id
        )
        await self._coordinator.submit_wake_turn(
            key=TopicKey(chat_id=chat_id, thread_id=thread_id),
            prompt=wake_prompt,
            on_turn=self._on_wake_turn,
            reply_to_message_id=reply_id,
        )
        return True

    async def tick(self) -> TickSummary:
        """Runs one evaluation pass across all active automations in PostgreSQL."""
        now = self._now_fn()
        checked = 0
        fired = 0
        errors = 0

        async with self._session_factory() as session:
            auto_repo = AutomationRepository(session)
            topic_repo = TopicRepository(session)
            host_repo = HostRepository(session)
            active_list = await auto_repo.list_active()

            work_items: list[tuple[Automation, int, int, int | None, str | None]] = []
            for auto in active_list:
                topic = await topic_repo.get_by_id(auto.topic_db_id)
                if topic is None or topic.is_archived:
                    continue
                host_alias: str | None = None
                if auto.host_id is not None:
                    host = await host_repo.get_by_id(auto.host_id)
                    host_alias = host.alias if host is not None else None
                work_items.append(
                    (auto, topic.chat_id, topic.topic_id, topic.last_user_msg_id, host_alias),
                )

        for auto, chat_id, thread_id, last_user_msg_id, host_alias in work_items:
            checked += 1
            try:
                did_fire = await self._process_one_tick_item(
                    auto=auto,
                    chat_id=chat_id,
                    thread_id=thread_id,
                    last_user_msg_id=last_user_msg_id,
                    host_alias=host_alias,
                    now=now,
                )
                if did_fire:
                    fired += 1
            except (ValueError, RuntimeError):
                errors += 1
                async with self._session_factory() as err_session:
                    err_repo = AutomationRepository(err_session)
                    await err_repo.record_error(
                        auto.id,
                        max_errors=self._settings.automation_max_errors,
                    )
                    await err_session.commit()

        return TickSummary(checked=checked, fired=fired, errors=errors)
