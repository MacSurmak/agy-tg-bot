"""Zero-token sensor and scheduled timer runner feeding wake-turns into `TopicCoordinator`.

Responsibility:
    Evaluates all active `Automation` rows from PostgreSQL without spending any
    LLM tokens until a trigger fires:
    - `POLL_COMMAND` / `STREAM_WATCH`: runs a lightweight remote check via
      `RemoteExecutorPort` and evaluates `trigger_condition` (`exit_zero`,
      `exit_nonzero`, `stdout_contains:<substr>`, `stdout_changed`).
    - `CRON_TIMER`: evaluates standard 5-field UTC cron expressions cleanly in
      pure stdlib (`cron_matches`).
    - `ONE_SHOT_TIMER`: fires once when `now >= trigger_at` and transitions the
      automation to `AutomationStatus.COMPLETED`.
    - On trigger: records `last_fired_at` and dispatches a wake-turn into
      `TopicCoordinator.submit_wake_turn` with `reply_to_message_id=topic.last_user_msg_id`.
    - On error: increments `error_count` via `AutomationRepository.record_error`
      and auto-pauses the automation once `max_errors` is reached.

Invariants:
    - Zero LLM tokens consumed on non-triggered polls or non-matching ticks.
    - Zero `Any`/`object`, zero external cron dependencies, 100% UTC timestamps.
    - Pure `cron_matches` and `evaluate_trigger_condition` helpers for exact testing.

Dependencies:
    collections.abc, dataclasses, datetime, hashlib, typing,
    sqlalchemy.ext.asyncio, bot_core.*.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    TopicTurnCallback,
)
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.ops_enums import AutomationKind, AutomationStatus
from bot_core.domain.ops_models import Automation
from bot_core.domain.ops_ports import ExecRequest, ExecResult, RemoteExecutorPort
from bot_core.infrastructure.db.repos.ops_repos import (
    AutomationRepository,
    HostRepository,
    TopicRepository,
)

__all__: Final[tuple[str, ...]] = (
    "AutomationRunner",
    "TickSummary",
    "cron_matches",
    "evaluate_trigger_condition",
)

_CRON_FIELDS: Final[int] = 5
_MIN_POLL_SEC: Final[int] = 5


@dataclass(frozen=True, slots=True)
class TickSummary:
    """Deterministic telemetry returned by one `AutomationRunner.tick()` pass."""

    checked: int
    fired: int
    errors: int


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
    # Convert Python weekday (Mon=0..Sun=6) to standard cron weekday (Sun=0..Sat=6).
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
) -> tuple[bool, str]:
    """Evaluates a sensor trigger condition and returns `(triggered, new_stdout_digest)`."""
    digest = hashlib.sha256(result.stdout.encode("utf-8", errors="replace")).hexdigest()
    cond = (condition or "exit_zero").strip()

    if cond == "exit_zero":
        return result.exit_code == 0, digest
    if cond == "exit_nonzero":
        return result.exit_code is not None and result.exit_code != 0, digest
    if cond.startswith("stdout_contains:"):
        needle = cond[len("stdout_contains:") :]
        return needle in result.stdout, digest
    if cond == "stdout_changed":
        if previous_digest is None:
            return False, digest
        return digest != previous_digest, digest

    msg = f"Unsupported trigger_condition: '{cond}'"
    raise ValueError(msg)


def _ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalizes naive SQLite/DB datetimes to UTC for safe comparison."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


class AutomationRunner:
    """Evaluates zero-token sensors and timers and dispatches wake-turns to topics."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        executor: RemoteExecutorPort,
        coordinator: TopicCoordinator,
        on_wake_turn: TopicTurnCallback,
        settings: OpsSettings,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        """Initializes runner with DB factory, remote executor, and topic coordinator."""
        self._session_factory = session_factory
        self._executor = executor
        self._coordinator = coordinator
        self._on_wake_turn = on_wake_turn
        self._settings = settings
        self._now_fn: Callable[[], datetime] = (
            (lambda: datetime.now(tz=UTC)) if now_fn is None else now_fn
        )
        self._last_checked: dict[int, datetime] = {}
        self._last_digests: dict[int, str] = {}

    def _is_poll_due(self, auto: Automation, *, now: datetime) -> bool:
        """Returns True if enough seconds elapsed since the last poll of `auto`."""
        interval = max(_MIN_POLL_SEC, auto.interval_sec or 60)
        last = self._last_checked.get(auto.id)
        if last is None:
            return True
        return (now - last).total_seconds() >= interval

    def _is_cron_due(self, auto: Automation, *, now: datetime) -> bool:
        """Returns True if `auto.cron_expr` matches `now` and has not fired this minute."""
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

    async def _evaluate_sensor(
        self,
        *,
        auto: Automation,
        host_alias: str,
        topic_id: int,
        now: datetime,
    ) -> str | None:
        """Executes a zero-token remote check and returns wake payload if triggered."""
        if not self._is_poll_due(auto, now=now):
            return None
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
        triggered, new_digest = evaluate_trigger_condition(
            condition=auto.match_pattern,
            result=result,
            previous_digest=self._last_digests.get(auto.id),
        )
        self._last_digests[auto.id] = new_digest
        if not triggered:
            return None

        return (
            f"[SENSOR FIRED: {auto.name} on {host_alias} | exit={result.exit_code}]\n"
            f"{auto.prompt}\n\n"
            f"Output:\n{result.stdout.strip()}"
        )

    async def _evaluate_one(
        self,
        *,
        auto: Automation,
        host_alias: str | None,
        topic_id: int,
        now: datetime,
    ) -> tuple[str | None, bool]:
        """Evaluates one active automation; returns `(wake_prompt_or_none, should_complete)`."""
        kind = AutomationKind(auto.kind)
        if kind in (AutomationKind.POLL_COMMAND, AutomationKind.STREAM_WATCH):
            if host_alias is None:
                msg = f"Sensor automation '{auto.name}' requires a valid host"
                raise ValueError(msg)
            prompt = await self._evaluate_sensor(
                auto=auto,
                host_alias=host_alias,
                topic_id=topic_id,
                now=now,
            )
            return prompt, False

        if kind is AutomationKind.CRON_TIMER:
            if not self._is_cron_due(auto, now=now):
                return None, False
            return f"[CRON TIMER: {auto.name}]\n{auto.prompt}", False

        trigger_at = _ensure_utc(auto.next_run_at)
        if trigger_at is None or now < trigger_at:
            return None, False
        return f"[ONE-SHOT TIMER: {auto.name}]\n{auto.prompt}", True

    async def _dispatch_fired(
        self,
        *,
        auto_id: int,
        chat_id: int,
        thread_id: int,
        last_user_msg_id: int | None,
        wake_prompt: str,
        should_complete: bool,
    ) -> None:
        """Persists fire metadata and enqueues wake-turn into `TopicCoordinator`."""
        new_status = AutomationStatus.TRIGGERED if should_complete else AutomationStatus.ACTIVE
        async with self._session_factory() as session:
            auto_repo = AutomationRepository(session)
            await auto_repo.record_fire(auto_id, status=new_status)
            await session.commit()

        await self._coordinator.submit_wake_turn(
            key=TopicKey(chat_id=chat_id, thread_id=thread_id),
            prompt=wake_prompt,
            on_turn=self._on_wake_turn,
            reply_to_message_id=last_user_msg_id,
        )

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
                wake_prompt, should_complete = await self._evaluate_one(
                    auto=auto,
                    host_alias=host_alias,
                    topic_id=thread_id,
                    now=now,
                )
                if wake_prompt is not None:
                    await self._dispatch_fired(
                        auto_id=auto.id,
                        chat_id=chat_id,
                        thread_id=thread_id,
                        last_user_msg_id=last_user_msg_id,
                        wake_prompt=wake_prompt,
                        should_complete=should_complete,
                    )
                    fired += 1
            except (ValueError, RuntimeError) as _exc:
                errors += 1
                async with self._session_factory() as err_session:
                    err_repo = AutomationRepository(err_session)
                    await err_repo.record_error(
                        auto.id,
                        max_errors=self._settings.automation_max_errors,
                    )
                    await err_session.commit()

        return TickSummary(checked=checked, fired=fired, errors=errors)
