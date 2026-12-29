"""Topic-scoped concurrency coordinator: `(chat_id, thread_id)` single-flight, burst/media debounce, and mid-turn steering.

Responsibility:
    Extends the template `ChatCoordinator` pattern for Telegram Forum Supergroups
    where each `(chat_id, thread_id)` topic owns an independent `agy acp` session:
    - Enforces at most ONE active turn per `(chat_id, thread_id)` while allowing
      different forum topics to execute fully in parallel.
    - Coalesces rapid consecutive text messages AND media-group attachments
      within `debounce_sec` into a single immutable `TopicMessageBatch`.
    - Routes mid-turn plain-text clarifications directly to native ACP steering
      (`on_steer`) when a turn is already running, or buffers them for the next
      sequential turn when attachments are present or steering is unavailable.
    - Supports immediate zero-debounce wake-turns from `AutomationRunner` with
      preserved `reply_to_message_id`.
    - Evicts idle topic slots via LRU `OrderedDict` once `max_slots` is exceeded.

Invariants:
    - Zero `Any`/`object`, zero `nonlocal`, zero global mutable state.
    - Every DTO is `@dataclass(frozen=True, slots=True)`.
    - `bump_epoch` cancels pending debounce timers and drops stale buffered input.

Dependencies:
    asyncio, collections, collections.abc, contextlib, dataclasses, typing.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final

__all__: Final[tuple[str, ...]] = (
    "TopicCoordinator",
    "TopicKey",
    "TopicMessageBatch",
    "TopicSteerCallback",
    "TopicTurnCallback",
    "save_long_prompt_to_file",
)

_DEFAULT_MAX_SLOTS: Final[int] = 10_000
_DEFAULT_LONG_PROMPT_CHARS: Final[int] = 4000


@dataclass(frozen=True, slots=True)
class TopicKey:
    """Immutable composite key identifying a Telegram chat + forum thread."""

    chat_id: int
    thread_id: int = 0


@dataclass(frozen=True, slots=True)
class TopicMessageBatch:
    """Coalesced user or automation turn input for one topic."""

    topic_key: TopicKey
    text: str
    attachments: tuple[str, ...]
    reply_to_message_id: int | None
    epoch: int
    is_wake_turn: bool = False


type TopicTurnCallback = Callable[[TopicMessageBatch], Awaitable[None]]
type TopicSteerCallback = Callable[[TopicKey, str], Awaitable[None]]


class _TopicSlot:
    """Mutable per-topic coordination state owned strictly by `TopicCoordinator`."""

    __slots__ = (
        "debounce_task",
        "epoch",
        "last_message_id",
        "pending_attachments",
        "pending_texts",
        "pending_wakes",
        "running",
        "staged_attachments",
    )

    def __init__(self) -> None:
        self.epoch: int = 0
        self.pending_texts: list[str] = []
        self.pending_attachments: list[str] = []
        self.pending_wakes: list[tuple[str, int | None]] = []
        self.last_message_id: int | None = None
        self.running: bool = False
        self.debounce_task: asyncio.Task[None] | None = None
        self.staged_attachments: list[str] = []

    @property
    def is_idle(self) -> bool:
        """Returns True when no turn, debounce timer, or queued work is active."""
        return (
            not self.running
            and not self.pending_texts
            and not self.pending_attachments
            and not self.pending_wakes
            and not self.staged_attachments
            and (self.debounce_task is None or self.debounce_task.done())
        )


class TopicCoordinator:
    """Coordinates single-flight turns, burst/media debounce, and steering per forum topic."""

    def __init__(
        self,
        *,
        debounce_sec: float = 1.5,
        max_slots: int = _DEFAULT_MAX_SLOTS,
    ) -> None:
        """Initializes coordinator with burst debounce window and LRU slot capacity."""
        if debounce_sec < 0.0:
            msg = "debounce_sec must be non-negative"
            raise ValueError(msg)
        if max_slots <= 0:
            msg = "max_slots must be positive"
            raise ValueError(msg)
        self._debounce_sec = debounce_sec
        self._max_slots = max_slots
        self._slots: OrderedDict[TopicKey, _TopicSlot] = OrderedDict()

    def _evict_idle_slots_if_needed(self) -> None:
        """Evicts least-recently-used idle topic slots when capacity is exceeded."""
        if len(self._slots) <= self._max_slots:
            return
        excess = len(self._slots) - self._max_slots
        to_remove: list[TopicKey] = []
        for key, slot in self._slots.items():
            if len(to_remove) >= excess:
                break
            if slot.is_idle:
                to_remove.append(key)
        for key in to_remove:
            self._slots.pop(key, None)

    def _slot(self, key: TopicKey) -> _TopicSlot:
        """Fetches or creates a `_TopicSlot`, refreshing its LRU position."""
        slot = self._slots.get(key)
        if slot is None:
            slot = _TopicSlot()
            self._slots[key] = slot
            self._evict_idle_slots_if_needed()
        else:
            self._slots.move_to_end(key)
        return slot

    def is_running(self, key: TopicKey) -> bool:
        """Returns True if an active turn is currently executing in `key`."""
        slot = self._slots.get(key)
        return slot.running if slot is not None else False

    def get_epoch(self, key: TopicKey) -> int:
        """Returns the current navigation/reset epoch for `key`."""
        return self._slot(key).epoch

    def bump_epoch(self, key: TopicKey) -> int:
        """Increments epoch, cancels debounce, and clears stale buffered user inputs."""
        slot = self._slot(key)
        slot.epoch += 1
        slot.pending_texts.clear()
        slot.pending_attachments.clear()
        if slot.debounce_task is not None and not slot.debounce_task.done():
            slot.debounce_task.cancel()
        return slot.epoch

    def is_epoch_current(self, key: TopicKey, expected_epoch: int) -> bool:
        """Returns True iff no `/new` or navigation reset superseded `expected_epoch`."""
        return self._slot(key).epoch == expected_epoch

    async def _drain_slot(
        self,
        *,
        key: TopicKey,
        slot: _TopicSlot,
        on_turn: TopicTurnCallback,
    ) -> None:
        """Executes all queued user batches and wake-turns sequentially for `key`."""
        slot.running = True
        try:
            while slot.pending_texts or slot.pending_attachments or slot.pending_wakes:
                if slot.pending_texts or slot.pending_attachments:
                    batch = TopicMessageBatch(
                        topic_key=key,
                        text="\n".join(slot.pending_texts),
                        attachments=tuple(slot.pending_attachments),
                        reply_to_message_id=slot.last_message_id,
                        epoch=slot.epoch,
                        is_wake_turn=False,
                    )
                    slot.pending_texts.clear()
                    slot.pending_attachments.clear()
                    await on_turn(batch)
                    continue

                wake_prompt, reply_to_id = slot.pending_wakes.pop(0)
                wake_batch = TopicMessageBatch(
                    topic_key=key,
                    text=wake_prompt,
                    attachments=(),
                    reply_to_message_id=reply_to_id,
                    epoch=slot.epoch,
                    is_wake_turn=True,
                )
                await on_turn(wake_batch)
        finally:
            slot.running = False
            self._evict_idle_slots_if_needed()

    async def submit_message(
        self,
        *,
        key: TopicKey,
        text: str,
        on_turn: TopicTurnCallback,
        attachments: tuple[str, ...] = (),
        message_id: int | None = None,
        on_steer: TopicSteerCallback | None = None,
    ) -> bool:
        """Buffers user input, coalesces rapid bursts/media, or steers an active turn.

        Returns:
            True if the message was delivered immediately via mid-turn `on_steer`,
            False if it was queued/executed as a normal turn.
        """
        slot = self._slot(key)
        if message_id is not None:
            slot.last_message_id = message_id

        if slot.running:
            if on_steer is not None and text and not attachments:
                await on_steer(key, text)
                return True
            if text:
                slot.pending_texts.append(text)
            slot.pending_attachments.extend(attachments)
            return False

        if text:
            slot.pending_texts.append(text)
        slot.pending_attachments.extend(attachments)

        if slot.debounce_task is not None and not slot.debounce_task.done():
            slot.debounce_task.cancel()

        if self._debounce_sec > 0.0:
            ready = asyncio.Event()

            async def _wait_debounce() -> None:
                await asyncio.sleep(self._debounce_sec)
                ready.set()

            timer_task = asyncio.create_task(_wait_debounce())
            slot.debounce_task = timer_task
            with suppress(asyncio.CancelledError):
                await timer_task
            if not ready.is_set():
                return False

        if slot.running or (not slot.pending_texts and not slot.pending_attachments):
            return False

        await self._drain_slot(key=key, slot=slot, on_turn=on_turn)
        return False

    async def submit_wake_turn(
        self,
        *,
        key: TopicKey,
        prompt: str,
        on_turn: TopicTurnCallback,
        reply_to_message_id: int | None = None,
    ) -> None:
        """Enqueues a zero-debounce automation wake-turn into `key`'s single-flight queue."""
        slot = self._slot(key)
        slot.pending_wakes.append((prompt, reply_to_message_id))
        if slot.running:
            return
        await self._drain_slot(key=key, slot=slot, on_turn=on_turn)

    def stage_attachments(self, key: TopicKey, paths: tuple[str, ...]) -> tuple[str, ...]:
        """Stages uploaded media paths for `key` until the user sends or clears them."""
        slot = self._slot(key)
        slot.staged_attachments.extend(paths)
        return tuple(slot.staged_attachments)

    def get_staged_attachments(self, key: TopicKey) -> tuple[str, ...]:
        """Returns currently staged media paths for `key`."""
        slot = self._slots.get(key)
        return tuple(slot.staged_attachments) if slot is not None else ()

    def pop_staged_attachments(self, key: TopicKey) -> tuple[str, ...]:
        """Returns and clears all staged media paths for `key`."""
        slot = self._slots.get(key)
        if slot is None or not slot.staged_attachments:
            return ()
        staged = tuple(slot.staged_attachments)
        slot.staged_attachments.clear()
        return staged

    def clear_staged_attachments(self, key: TopicKey) -> int:
        """Clears staged media paths for `key` and returns how many were removed."""
        slot = self._slots.get(key)
        if slot is None:
            return 0
        count = len(slot.staged_attachments)
        slot.staged_attachments.clear()
        return count


def save_long_prompt_to_file(
    text: str,
    *,
    target_dir: Path,
    filename: str = "pasted_prompt.md",
    threshold_chars: int = _DEFAULT_LONG_PROMPT_CHARS,
) -> Path | None:
    """Saves oversized user prompt text to a `.md` file when it exceeds `threshold_chars`."""
    if len(text) <= threshold_chars:
        return None
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / filename
    dest.write_text(text, encoding="utf-8")
    return dest
