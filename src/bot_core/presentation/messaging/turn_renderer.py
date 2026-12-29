"""Streaming Telegram HTML turn renderer with live uncollapsed progress and spoiler collapse.

Responsibility:
    Consumes normalized `AcpTurnEvent` streams from `AcpClient` and renders them
    into Telegram HTML messages via an injectable `TelegramTurnSink`:
    - While running: displays live uncollapsed status, active tool calls, and
      thought snippets in one throttled editable progress message.
    - On completion: collapses the tool/thought trace into an expandable
      `<blockquote expandable>` spoiler (or removes empty progress), emits the
      final response split safely via `split_html_text`, and appends a compact
      footer showing REAL `context_tokens` (never cumulative input tokens).
    - Guarantees cleanup in `try/finally` so an interrupted or failed turn never
      leaves a stuck "Thinking..." progress card behind.
    - Scrubs every rendered fragment through `SecretRedactorPort` before escaping.

Invariants:
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.
    - All HTML content is strictly escaped with `html.escape`.
    - Uses `split_html_text` SSOT from `bot_core.presentation.messaging.splitter`.

Dependencies:
    collections.abc, dataclasses, html, time, typing,
    bot_core.domain.ops_enums, bot_core.domain.ops_ports,
    bot_core.presentation.messaging.splitter.
"""

from __future__ import annotations

import html
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Final

from bot_core.domain.ops_enums import TurnStatus
from bot_core.domain.ops_ports import (
    AcpTurnEvent,
    AcpUsageSnapshot,
    SecretRedactorPort,
)
from bot_core.presentation.messaging.gfm_html import markdown_to_telegram_html
from bot_core.presentation.messaging.splitter import split_html_text

__all__: Final[tuple[str, ...]] = (
    "TelegramTurnSink",
    "TurnRenderResult",
    "TurnRenderer",
    "format_token_count",
)

_LIVE_TRACE_MAX_CHARS: Final[int] = 1800
_SPOILER_TRACE_MAX_CHARS: Final[int] = 2400
_THOUSAND: Final[int] = 1000
_MILLION: Final[int] = 1_000_000


@dataclass(frozen=True, slots=True)
class TelegramTurnSink:
    """Typed Telegram messaging callbacks decoupled from `aiogram.Bot` for testability."""

    send_html: Callable[[int, int, str, int | None], Awaitable[int]]
    edit_html: Callable[[int, int, str], Awaitable[None]]
    delete_message: Callable[[int, int], Awaitable[None]]
    send_progress_html: Callable[[int, int, str, int | None], Awaitable[int]] | None = None
    edit_progress_html: Callable[[int, int, int, str], Awaitable[None]] | None = None


@dataclass(frozen=True, slots=True)
class TurnRenderResult:
    """Final outcome summary returned after rendering one ACP turn."""

    session_id: str | None
    status: TurnStatus
    final_text: str
    usage: AcpUsageSnapshot | None
    sent_message_ids: tuple[int, ...]


def format_token_count(tokens: int) -> str:
    """Formats a token count into compact human-readable form (e.g. `12.3k`, `1.2M`)."""
    if tokens >= _MILLION:
        return f"{tokens / _MILLION:.2f}M"
    if tokens >= _THOUSAND:
        return f"{tokens / _THOUSAND:.1f}k"
    return str(tokens)


def _format_usage_footer(
    usage: AcpUsageSnapshot | None,
    *,
    elapsed_sec: float | None = None,
) -> str:
    """Builds the compact HTML footer displaying duration, real context window size, model, and account."""
    if usage is None:
        return ""
    parts: list[str] = []
    if elapsed_sec is not None and elapsed_sec >= 0.0:
        parts.append(f"⏱ {elapsed_sec:.1f}s")
    ctx_str = format_token_count(usage.context_tokens)
    parts.append(f"📊 {ctx_str} ctx")
    parts.append(f"🧠 {html.escape(usage.model)}")
    if usage.account_name:
        parts.append(f"👤 {html.escape(usage.account_name)}")
    return "\n\n<i>" + " │ ".join(parts) + "</i>"


class _RenderState:
    """Mutable per-turn accumulator owned strictly by `TurnRenderer.render_stream`."""

    __slots__ = (
        "last_edit_mono",
        "last_rendered_live",
        "progress_msg_id",
        "sealed_pages",
        "session_id",
        "start_mono",
        "status",
        "text_chunks",
        "thought_chunks",
        "tool_lines",
        "usage",
    )

    def __init__(self) -> None:
        self.session_id: str | None = None
        self.status: TurnStatus = TurnStatus.COMPLETED
        self.thought_chunks: list[str] = []
        self.tool_lines: list[str] = []
        self.text_chunks: list[str] = []
        self.usage: AcpUsageSnapshot | None = None
        self.progress_msg_id: int | None = None
        self.sealed_pages: int = 0
        self.start_mono: float = 0.0
        self.last_edit_mono: float = 0.0
        self.last_rendered_live: str = ""


class TurnRenderer:
    """Renders streaming `AcpTurnEvent`s into Telegram HTML with throttled live updates."""

    def __init__(
        self,
        *,
        sink: TelegramTurnSink,
        redactor: SecretRedactorPort,
        edit_interval_sec: float = 1.2,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Initializes renderer with Telegram sink, secret redactor, and throttle interval."""
        if edit_interval_sec < 0.0:
            msg = "edit_interval_sec must be non-negative"
            raise ValueError(msg)
        self._sink = sink
        self._redactor = redactor
        self._edit_interval_sec = edit_interval_sec
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock

    def _safe_escape(self, text: str) -> str:
        """Redacts secrets first, then escapes HTML special characters."""
        return html.escape(self._redactor.redact(text))

    def _build_trace_body(self, state: _RenderState, *, max_chars: int) -> str:
        """Combines tool call lines and thought preview into an escaped trace snippet."""
        lines: list[str] = list(state.tool_lines)
        thought_raw = "".join(state.thought_chunks).strip()
        if thought_raw:
            lines.append(f"💭 {self._safe_escape(thought_raw)}")
        joined = "\n".join(lines)
        if len(joined) > max_chars:
            joined = "…\n" + joined[-(max_chars - 2) :]
        return joined

    def _build_live_html(self, state: _RenderState) -> str:
        """Builds uncollapsed live progress HTML shown while the turn is running."""
        trace = self._build_trace_body(state, max_chars=_LIVE_TRACE_MAX_CHARS)
        if not trace:
            return "⚙️ <b>Working…</b>"
        return f"⚙️ <b>Working…</b>\n<pre>{trace}</pre>"

    def _build_collapsed_trace_html(self, state: _RenderState, *, status_label: str) -> str:
        """Builds the collapsed `<blockquote expandable>` spoiler for completed/failed trace."""
        trace = self._build_trace_body(state, max_chars=_SPOILER_TRACE_MAX_CHARS)
        return f"{status_label}\n<blockquote expandable>{trace}</blockquote>"

    async def _maybe_update_progress(
        self,
        *,
        chat_id: int,
        thread_id: int,
        reply_to_message_id: int | None,
        state: _RenderState,
        force: bool = False,
    ) -> None:
        """Sends or edits the live progress message while respecting `edit_interval_sec`."""
        now = self._clock()
        if not force and state.progress_msg_id is not None and (now - state.last_edit_mono) < self._edit_interval_sec:
            return

        raw_trace = self._build_trace_body(state, max_chars=_LIVE_TRACE_MAX_CHARS * 2)
        if state.progress_msg_id is not None and len(raw_trace) > _LIVE_TRACE_MAX_CHARS:
            state.sealed_pages += 1
            sealed_html = self._build_collapsed_trace_html(
                state,
                status_label=f"📜 <b>Trace (page {state.sealed_pages})</b>",
            )
            await self._sink.edit_html(chat_id, state.progress_msg_id, sealed_html)
            state.tool_lines.clear()
            state.thought_chunks.clear()
            state.progress_msg_id = None
            state.last_rendered_live = ""

        live_html = self._build_live_html(state)
        if live_html == state.last_rendered_live:
            return

        if state.progress_msg_id is None:
            send_fn = (
                self._sink.send_progress_html
                if self._sink.send_progress_html is not None
                else self._sink.send_html
            )
            state.progress_msg_id = await send_fn(
                chat_id,
                thread_id,
                live_html,
                reply_to_message_id,
            )
        elif self._sink.edit_progress_html is not None:
            await self._sink.edit_progress_html(
                chat_id,
                thread_id,
                state.progress_msg_id,
                live_html,
            )
        else:
            await self._sink.edit_html(chat_id, state.progress_msg_id, live_html)

        state.last_edit_mono = now
        state.last_rendered_live = live_html

    def _apply_event(self, state: _RenderState, event: AcpTurnEvent) -> bool:
        """Folds one `AcpTurnEvent` into `state` and returns True if progress should refresh."""
        should_refresh = False
        if event.kind == "session_started":
            state.session_id = event.text
        elif event.kind == "thought" and event.text:
            state.thought_chunks.append(event.text)
            should_refresh = True
        elif event.kind == "tool_call":
            tool_label = self._safe_escape(event.tool_name or "tool")
            state.tool_lines.append(f"🔧 {tool_label}")
            should_refresh = True
        elif event.kind == "tool_result":
            marker = "❌" if event.is_error else "✅"
            tool_label = self._safe_escape(event.tool_name or "tool")
            summary = f": {self._safe_escape(event.tool_summary)}" if event.tool_summary else ""
            state.tool_lines.append(f"{marker} {tool_label}{summary}")
            should_refresh = True
        elif event.kind == "text" and event.text:
            state.text_chunks.append(event.text)
        elif event.kind == "done":
            state.usage = event.usage
            if event.terminal_status is not None:
                state.status = event.terminal_status
        return should_refresh

    async def _finalize_progress(
        self,
        *,
        chat_id: int,
        state: _RenderState,
        status_label: str,
    ) -> None:
        """Collapses live progress into a spoiler or deletes it if no trace was recorded."""
        if state.progress_msg_id is None:
            return
        has_trace = bool(state.tool_lines or state.thought_chunks)
        if not has_trace and state.status is TurnStatus.COMPLETED:
            await self._sink.delete_message(chat_id, state.progress_msg_id)
            return
        if has_trace:
            collapsed = self._build_collapsed_trace_html(state, status_label=status_label)
            await self._sink.edit_html(chat_id, state.progress_msg_id, collapsed)
            return
        await self._sink.edit_html(chat_id, state.progress_msg_id, status_label)

    async def render_stream(
        self,
        *,
        chat_id: int,
        thread_id: int,
        events: AsyncIterator[AcpTurnEvent],
        reply_to_message_id: int | None = None,
    ) -> TurnRenderResult:
        """Streams events to Telegram with guaranteed `try/finally` progress cleanup."""
        state = _RenderState()
        state.start_mono = self._clock()
        sent_ids: list[int] = []
        failed_exc: BaseException | None = None

        await self._maybe_update_progress(
            chat_id=chat_id,
            thread_id=thread_id,
            reply_to_message_id=reply_to_message_id,
            state=state,
            force=True,
        )

        try:
            async for event in events:
                should_refresh = self._apply_event(state, event)
                if should_refresh:
                    await self._maybe_update_progress(
                        chat_id=chat_id,
                        thread_id=thread_id,
                        reply_to_message_id=reply_to_message_id,
                        state=state,
                    )
        except BaseException as exc:
            failed_exc = exc
            state.status = TurnStatus.ERROR
            raise
        finally:
            if failed_exc is not None:
                err_label = f"❌ <b>Turn failed:</b> <code>{self._safe_escape(type(failed_exc).__name__)}</code>"
                await self._finalize_progress(chat_id=chat_id, state=state, status_label=err_label)
            elif state.status is TurnStatus.CANCELLED:
                await self._finalize_progress(chat_id=chat_id, state=state, status_label="🛑 <b>Cancelled</b>")
            else:
                await self._finalize_progress(chat_id=chat_id, state=state, status_label="✅ <b>Trace</b>")

        final_raw = "".join(state.text_chunks).strip()
        final_clean = self._redactor.redact(final_raw)
        if final_clean:
            elapsed = max(0.0, self._clock() - state.start_mono)
            body_html = markdown_to_telegram_html(final_clean) + _format_usage_footer(
                state.usage,
                elapsed_sec=elapsed,
            )
            for idx, chunk in enumerate(split_html_text(body_html)):
                reply_id = reply_to_message_id if idx == 0 else None
                msg_id = await self._sink.send_html(chat_id, thread_id, chunk, reply_id)
                sent_ids.append(msg_id)

        return TurnRenderResult(
            session_id=state.session_id,
            status=state.status,
            final_text=final_clean,
            usage=state.usage,
            sent_message_ids=tuple(sent_ids),
        )
