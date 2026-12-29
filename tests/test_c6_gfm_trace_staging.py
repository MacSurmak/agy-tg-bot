"""Tests for C6: GFM->Telegram HTML conversion, append-only trace pagination, and media staging."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from bot_core.application.topic_coordinator import (
    TopicCoordinator,
    TopicKey,
    save_long_prompt_to_file,
)
from bot_core.domain.ops_enums import TurnStatus
from bot_core.domain.ops_ports import AcpTurnEvent, AcpUsageSnapshot
from bot_core.presentation.messaging.gfm_html import markdown_to_telegram_html
from bot_core.presentation.messaging.turn_renderer import (
    TelegramTurnSink,
    TurnRenderer,
)


class _NoopRedactor:
    def redact(self, text: str) -> str:
        return text


def test_gfm_markdown_to_telegram_html_renders_tables_code_headings_and_inline() -> None:
    md = (
        "# Cluster Audit\n\n"
        "Check `my_snake_var` and **bold text** with [docs](https://example.com/a?x=1&y=2).\n\n"
        "- item one\n"
        "  - nested item\n\n"
        "> Quoted warning with *emphasis*\n\n"
        "| Host | Status |\n"
        "| --- | --- |\n"
        "| proxmox | running |\n"
        "| ct125 | ready |\n\n"
        "```python\n"
        "x = 1 < 2\n"
        "```\n"
    )
    rendered = markdown_to_telegram_html(md)
    assert "📌 <b>Cluster Audit</b>" in rendered
    assert "<code>my_snake_var</code>" in rendered
    assert "<b>bold text</b>" in rendered
    assert '<a href="https://example.com/a?x=1&amp;y=2">docs</a>' in rendered
    assert "• item one" in rendered
    assert "  ◦ nested item" in rendered
    assert "<blockquote>Quoted warning with <i>emphasis</i></blockquote>" in rendered
    assert "┌" in rendered and "proxmox" in rendered
    assert '<pre><code class="language-python">x = 1 < 2</code></pre>' in rendered


@pytest.mark.asyncio
async def test_turn_renderer_formats_gfm_and_duration_footer() -> None:
    sent: list[str] = []
    edited: list[tuple[int, str]] = []
    deleted: list[int] = []
    next_id = [100]

    async def _send(_c: int, _t: int, text: str, _r: int | None) -> int:
        sent.append(text)
        next_id[0] += 1
        return next_id[0]

    async def _edit(_c: int, msg_id: int, text: str) -> None:
        edited.append((msg_id, text))

    async def _delete(_c: int, msg_id: int) -> None:
        deleted.append(msg_id)

    ticks = iter([10.0, 10.0, 11.5, 13.5])

    async def _events() -> AsyncIterator[AcpTurnEvent]:
        yield AcpTurnEvent(kind="session_started", text="sess-1")
        yield AcpTurnEvent(kind="tool_call", tool_name="exec")
        yield AcpTurnEvent(kind="text", text="## Done\nAll **services** healthy.")
        yield AcpTurnEvent(
            kind="done",
            terminal_status=TurnStatus.COMPLETED,
            usage=AcpUsageSnapshot(
                context_tokens=15000,
                cumulative_input_tokens=20000,
                cumulative_output_tokens=500,
                cumulative_cache_read_tokens=1000,
                model="gemini-2.5-pro",
                account_name="ops@example.com",
            ),
        )

    renderer = TurnRenderer(
        sink=TelegramTurnSink(send_html=_send, edit_html=_edit, delete_message=_delete),
        redactor=_NoopRedactor(),
        edit_interval_sec=0.0,
        clock=lambda: next(ticks),
    )
    res = await renderer.render_stream(
        chat_id=-1001,
        thread_id=42,
        events=_events(),
    )
    assert res.status is TurnStatus.COMPLETED
    final_msg = sent[-1]
    assert "📌 <b>Done</b>" in final_msg
    assert "<b>services</b>" in final_msg
    assert "15.0k ctx" in final_msg
    assert "gemini-2.5-pro" in final_msg
    assert "ops@example.com" in final_msg


def test_topic_coordinator_media_staging_and_long_prompt_save(tmp_path: Path) -> None:
    coord = TopicCoordinator(debounce_sec=0.0)
    key = TopicKey(chat_id=-1001, thread_id=5)
    assert coord.stage_attachments(key, ("/tmp/a.png",)) == ("/tmp/a.png",)
    assert coord.stage_attachments(key, ("/tmp/b.pdf",)) == ("/tmp/a.png", "/tmp/b.pdf")
    assert coord.get_staged_attachments(key) == ("/tmp/a.png", "/tmp/b.pdf")
    assert coord.pop_staged_attachments(key) == ("/tmp/a.png", "/tmp/b.pdf")
    assert coord.get_staged_attachments(key) == ()

    coord.stage_attachments(key, ("/tmp/c.txt",))
    assert coord.clear_staged_attachments(key) == 1
    assert coord.get_staged_attachments(key) == ()

    assert save_long_prompt_to_file("short", target_dir=tmp_path) is None
    saved = save_long_prompt_to_file("A" * 4500, target_dir=tmp_path, threshold_chars=4000)
    assert saved is not None
    assert saved.is_file()
    assert len(saved.read_text(encoding="utf-8")) == 4500
