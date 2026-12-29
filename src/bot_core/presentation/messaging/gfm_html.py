"""GitHub-Flavored Markdown (GFM) to Telegram Bot API HTML converter.

Responsibility:
    Ports the rich Markdown formatting pipeline from old `agy-bot/presentation/formatters.py`
    into safe, deterministic Telegram HTML (`parse_mode="HTML"`):
    - Fenced code blocks (` ```lang ... ``` `) -> `<pre><code class="language-lang">...</code></pre>`.
    - GFM pipe tables -> Unicode-width-aligned box-drawing `<pre>` tables (<= 98 cols)
      or compact multi-line cards (> 98 cols).
    - Blockquotes (`> ...`) -> `<blockquote>...</blockquote>`.
    - Headings (`#..######`) -> `📌 <b>Title</b>` (H1-H2) and `▸ <b>Title</b>` (H3+).
    - Bullets (`- `, `* `) -> `• ` / `◦ `, horizontal rules -> clean blank line.
    - Inline code, bold, italic, strikethrough, and `[label](url)` links while preserving
      `snake_case` identifiers untouched.

Invariants:
    - Every text span and href attribute is strictly escaped with `html.escape`.
    - Zero `Any`/`object`, zero third-party Markdown parser dependencies.

Dependencies:
    html, re, typing, unicodedata.
"""

from __future__ import annotations

import html
import re
import unicodedata
from typing import Final

__all__: Final[tuple[str, ...]] = (
    "markdown_to_telegram_html",
)

_HEADING_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)(#{1,6})\s+(.+?)\s*$")
_BULLET_RE: Final[re.Pattern[str]] = re.compile(r"^(\s*)[*-]\s+(.+)$")
_HRULE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*(?:---+|\*\*\*+|___+)\s*$")
_QUOTE_LINE_RE: Final[re.Pattern[str]] = re.compile(r"^\s*>\s?(.*)$")
_TABLE_ROW_RE: Final[re.Pattern[str]] = re.compile(r"^\s*\|.+\|\s*$")
_TABLE_SEP_CELL_RE: Final[re.Pattern[str]] = re.compile(r"^:?-{2,}:?$")
_CELL_MD_STRIP_RE: Final[re.Pattern[str]] = re.compile(r"(\*\*|__|~~|`|\*(?=\S)|(?<=\S)\*)")
_LANG_TAG_RE: Final[re.Pattern[str]] = re.compile(r"^[a-zA-Z0-9_+#.-]{1,24}$")

_INLINE_CODE_RE: Final[re.Pattern[str]] = re.compile(r"`([^`\n]+)`")
_LINK_RE: Final[re.Pattern[str]] = re.compile(r"\[([^\]]+)\]\((https?://[^\s)]+)\)")
_BOLD_RE: Final[re.Pattern[str]] = re.compile(r"\*\*(.+?)\*\*")
_STRIKE_RE: Final[re.Pattern[str]] = re.compile(r"~~(.+?)~~")
_ITALIC_STAR_RE: Final[re.Pattern[str]] = re.compile(r"(?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)")

_MAX_BOX_TABLE_WIDTH: Final[int] = 98
_H2_MAX_LEVEL: Final[int] = 2
_MISC_SYM_START: Final[int] = 0x2600
_MISC_SYM_END: Final[int] = 0x27BF
_EMOJI_START: Final[int] = 0x1F300
_EMOJI_END: Final[int] = 0x1FAFF


def _char_display_width(ch: str) -> int:
    if unicodedata.combining(ch) or ch in ("\ufe0f", "\u200d"):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    cp = ord(ch)
    if _MISC_SYM_START <= cp <= _MISC_SYM_END or _EMOJI_START <= cp <= _EMOJI_END:
        return 2
    return 1


def _str_display_width(text: str) -> int:
    return sum(_char_display_width(ch) for ch in text)


def _pad_display_width(text: str, target_width: int) -> str:
    pad = max(0, target_width - _str_display_width(text))
    return text + (" " * pad)


def _clean_table_cell(raw_cell: str) -> str:
    return _CELL_MD_STRIP_RE.sub("", raw_cell.strip()).strip()


def _render_inline_plain_segment(segment: str) -> str:
    """Renders inline Markdown (links, bold, strike, italic) on a non-code text segment."""
    placeholders: list[str] = []

    def _stash_link(match: re.Match[str]) -> str:
        label = html.escape(match.group(1))
        url = html.escape(match.group(2), quote=True)
        idx = len(placeholders)
        placeholders.append(f'<a href="{url}">{label}</a>')
        return f"\x00LINK{idx}\x00"

    protected = _LINK_RE.sub(_stash_link, segment)
    escaped = html.escape(protected)
    escaped = _BOLD_RE.sub(r"<b>\1</b>", escaped)
    escaped = _STRIKE_RE.sub(r"<s>\1</s>", escaped)
    escaped = _ITALIC_STAR_RE.sub(r"<i>\1</i>", escaped)

    for idx, anchor in enumerate(placeholders):
        escaped = escaped.replace(f"\x00LINK{idx}\x00", anchor)
    return escaped


def _render_inline_html(text: str) -> str:
    """Converts inline Markdown spans while protecting `inline code` verbatim."""
    parts: list[str] = []
    last_pos = 0
    for match in _INLINE_CODE_RE.finditer(text):
        start, end = match.span()
        if start > last_pos:
            parts.append(_render_inline_plain_segment(text[last_pos:start]))
        parts.append(f"<code>{html.escape(match.group(1))}</code>")
        last_pos = end
    if last_pos < len(text):
        parts.append(_render_inline_plain_segment(text[last_pos:]))
    return "".join(parts)


def _render_table_html(table_lines: list[str]) -> str:
    """Renders a GFM pipe table as a monospace box `<pre>` or compact mobile cards."""
    parsed_rows: list[list[str]] = []
    for raw_line in table_lines:
        inner = raw_line.strip().strip("|")
        cells = [cell.strip() for cell in inner.split("|")]
        if cells and all(_TABLE_SEP_CELL_RE.match(cell) for cell in cells if cell):
            continue
        cleaned = [_clean_table_cell(cell) for cell in cells]
        if any(cleaned):
            parsed_rows.append(cleaned)

    if not parsed_rows:
        return "\n".join(_render_inline_html(ln) for ln in table_lines)

    num_cols = max(len(row) for row in parsed_rows)
    rows = [row + ([""] * (num_cols - len(row))) for row in parsed_rows]
    col_widths = [
        max(1, *(_str_display_width(row[c_idx]) for row in rows))
        for c_idx in range(num_cols)
    ]
    total_width = sum(col_widths) + (3 * num_cols) + 1

    if total_width <= _MAX_BOX_TABLE_WIDTH:
        top = "┌" + "┬".join("─" * (w + 2) for w in col_widths) + "┐"
        mid = "├" + "┼".join("─" * (w + 2) for w in col_widths) + "┤"
        bot = "└" + "┴".join("─" * (w + 2) for w in col_widths) + "┘"
        box_lines = [top]
        for row_idx, row in enumerate(rows):
            padded = [_pad_display_width(row[c_i], col_widths[c_i]) for c_i in range(num_cols)]
            box_lines.append("│ " + " │ ".join(padded) + " │")
            if row_idx == 0 and len(rows) > 1:
                box_lines.append(mid)
        box_lines.append(bot)
        return f"<pre>{html.escape(chr(10).join(box_lines))}</pre>"

    headers = rows[0]
    data_rows = rows[1:] if len(rows) > 1 else rows
    card_lines: list[str] = []
    for row in data_rows:
        title = html.escape(row[0] if row[0] else "—")
        second = f" — {html.escape(row[1])}" if num_cols > 1 and row[1] else ""
        card_lines.append(f"▸ <b>{title}{second}</b>")
        start_col = 2 if num_cols > 1 and row[1] else 1
        for c_i in range(start_col, num_cols):
            col_name = html.escape(headers[c_i] if headers[c_i] else f"#{c_i + 1}")
            val = html.escape(row[c_i] if row[c_i] else "—")
            card_lines.append(f"  • {col_name}: {val}")
    return "\n".join(card_lines)


def _format_code_block(code_lines: list[str], lang: str) -> str:
    escaped_code = html.escape("\n".join(code_lines))
    if lang and _LANG_TAG_RE.match(lang):
        return f'<pre><code class="language-{html.escape(lang, quote=True)}">{escaped_code}</code></pre>'
    return f"<pre>{escaped_code}</pre>"


def _flush_buffers(
    *,
    out_lines: list[str],
    quote_buf: list[str],
    table_buf: list[str],
) -> None:
    if quote_buf:
        inner = "\n".join(_render_inline_html(ln) for ln in quote_buf)
        out_lines.append(f"<blockquote>{inner}</blockquote>")
        quote_buf.clear()
    if table_buf:
        out_lines.append(_render_table_html(table_buf))
        table_buf.clear()


def _format_regular_line(line: str, *, out_lines: list[str]) -> None:
    if _HRULE_RE.match(line):
        if out_lines and out_lines[-1] != "":
            out_lines.append("")
        return

    h_match = _HEADING_RE.match(line)
    if h_match is not None:
        level = len(h_match.group(2))
        title = h_match.group(3).strip().replace("**", "")
        prefix = "📌" if level <= _H2_MAX_LEVEL else "▸"
        out_lines.append(f"{prefix} <b>{_render_inline_html(title)}</b>")
        return

    b_match = _BULLET_RE.match(line)
    if b_match is not None:
        indent = b_match.group(1)
        content = b_match.group(2)
        bullet = "◦" if len(indent) >= _H2_MAX_LEVEL else "•"
        out_lines.append(f"{indent}{bullet} {_render_inline_html(content)}")
        return

    out_lines.append(_render_inline_html(line))


def markdown_to_telegram_html(raw_md: str) -> str:
    """Converts LLM GitHub-Flavored Markdown into safe Telegram Bot API HTML."""
    out_lines: list[str] = []
    quote_buf: list[str] = []
    table_buf: list[str] = []
    code_buf: list[str] = []
    in_code = False
    code_lang = ""

    for line in raw_md.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            _flush_buffers(out_lines=out_lines, quote_buf=quote_buf, table_buf=table_buf)
            if not in_code:
                in_code = True
                code_lang = stripped[3:].strip()
                code_buf.clear()
            else:
                out_lines.append(_format_code_block(code_buf, code_lang))
                code_buf.clear()
                code_lang = ""
                in_code = False
            continue

        if in_code:
            code_buf.append(line)
            continue

        if _TABLE_ROW_RE.match(line):
            _flush_buffers(out_lines=out_lines, quote_buf=quote_buf, table_buf=[])
            table_buf.append(line)
            continue
        if table_buf:
            out_lines.append(_render_table_html(table_buf))
            table_buf.clear()

        q_match = _QUOTE_LINE_RE.match(line)
        if q_match is not None:
            quote_buf.append(q_match.group(1))
            continue
        if quote_buf:
            _flush_buffers(out_lines=out_lines, quote_buf=quote_buf, table_buf=[])

        _format_regular_line(line, out_lines=out_lines)

    if in_code and code_buf:
        out_lines.append(_format_code_block(code_buf, code_lang))
    _flush_buffers(out_lines=out_lines, quote_buf=quote_buf, table_buf=table_buf)
    return "\n".join(out_lines)
