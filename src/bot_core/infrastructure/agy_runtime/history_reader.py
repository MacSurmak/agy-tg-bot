"""Strictly read-only reader for `agy` internal session history and transcripts.

Responsibility:
    Ports `AgyHistoryReader` from old `agy-bot/infrastructure/agy_runtime/history_reader.py`:
    - Reads `conversation_summaries.db` in SQLite read-only URI mode (`mode=ro`).
    - Reads `annotations/<uuid>.pbtxt` title overrides when DB lacks a real title.
    - Reads tail entries from `brain/<uuid>/.system_generated/logs/transcript.jsonl`.

Invariants:
    - Never writes to or mutates `agy` internal files.
    - Zero `Any`, zero `object`, fail-fast on SQLite/JSON/UUID corruption.

Dependencies:
    json, sqlite3, dataclasses, pathlib, typing, uuid, loguru,
    bot_core.infrastructure.agy_runtime.quota_parser.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final
from uuid import UUID

from loguru import logger

from bot_core.infrastructure.agy_runtime.quota_parser import JsonValue

__all__: Final[tuple[str, ...]] = (
    "AgyConversationSummary",
    "AgyHistoryError",
    "AgyHistoryReader",
)

type SqliteRow = tuple[str | int | float | bytes | None, ...]


class AgyHistoryError(RuntimeError):
    """Raised when `agy` session history DB or transcript is unreadable or malformed."""


@dataclass(frozen=True, slots=True)
class AgyConversationSummary:
    """Immutable metadata summary of one `agy` conversation session."""

    conversation_id: UUID
    parent_conversation_id: str
    title: str
    preview: str
    step_count: int
    last_modified_time: str
    workspace_uris: tuple[str, ...]


class AgyHistoryReader:
    """Strictly read-only reader for `agy` `conversation_summaries.db` and `transcript.jsonl`."""

    def __init__(self, *, agy_home_dir: Path) -> None:
        """Initializes reader rooted at the shared `.gemini` directory."""
        self._agy_home_dir = agy_home_dir

    @property
    def _db_path(self) -> Path:
        return self._agy_home_dir / "antigravity-cli" / "conversation_summaries.db"

    def _extract_title_from_pbtxt(self, conversation_id: UUID) -> str:
        pbtxt_path = (
            self._agy_home_dir
            / "antigravity-cli"
            / "annotations"
            / f"{conversation_id}.pbtxt"
        )
        if not pbtxt_path.is_file():
            return ""
        content = pbtxt_path.read_text(encoding="utf-8", errors="replace").strip()
        if content.startswith('title:"') and content.endswith('"'):
            candidate = content[7:-1].strip()
            if candidate and candidate != "Untitled Session":
                return candidate
        return ""

    def get_conversation_summary(
        self,
        conversation_id: UUID,
    ) -> AgyConversationSummary | None:
        """Returns summary for `conversation_id`, merging `.pbtxt` title when present."""
        pbtxt_title = self._extract_title_from_pbtxt(conversation_id)

        if not self._db_path.is_file():
            if pbtxt_title:
                return AgyConversationSummary(
                    conversation_id=conversation_id,
                    parent_conversation_id="",
                    title=pbtxt_title,
                    preview="",
                    step_count=0,
                    last_modified_time="",
                    workspace_uris=(),
                )
            return None

        uri = f"file:{self._db_path}?mode=ro"
        try:
            with sqlite3.connect(uri, uri=True) as conn:
                cursor = conn.execute(
                    """
                    SELECT conversation_id, parent_conversation_id, title, preview,
                           step_count, last_modified_time, workspace_uris
                    FROM conversation_summaries
                    WHERE conversation_id = ?
                    """,
                    (str(conversation_id),),
                )
                row: SqliteRow | None = cursor.fetchone()
        except sqlite3.Error as exc:
            logger.error(
                "Failed to query agy conversation_summaries.db for {}: {}",
                conversation_id,
                exc,
            )
            msg = f"Failed to read conversation_summaries.db for {conversation_id}: {exc}"
            raise AgyHistoryError(msg) from exc

        if row is None:
            if pbtxt_title:
                return AgyConversationSummary(
                    conversation_id=conversation_id,
                    parent_conversation_id="",
                    title=pbtxt_title,
                    preview="",
                    step_count=0,
                    last_modified_time="",
                    workspace_uris=(),
                )
            return None

        summary = self._map_row(row)
        if (not summary.title or summary.title == "Untitled Session") and pbtxt_title:
            return replace(summary, title=pbtxt_title)
        return summary

    def list_recent_root_conversations(
        self,
        *,
        limit: int = 20,
    ) -> list[AgyConversationSummary]:
        """Lists recent root (non-subagent) conversations ordered by last_modified_time DESC."""
        if not self._db_path.is_file():
            return []

        uri = f"file:{self._db_path}?mode=ro"
        try:
            with sqlite3.connect(uri, uri=True) as conn:
                cursor = conn.execute(
                    """
                    SELECT conversation_id, parent_conversation_id, title, preview,
                           step_count, last_modified_time, workspace_uris
                    FROM conversation_summaries
                    WHERE parent_conversation_id = '' OR parent_conversation_id IS NULL
                    ORDER BY last_modified_time DESC
                    LIMIT ?
                    """,
                    (limit,),
                )
                rows: list[SqliteRow] = cursor.fetchall()
        except sqlite3.Error as exc:
            logger.error(
                "Failed to list root conversations from conversation_summaries.db: {}",
                exc,
            )
            msg = f"Failed to list root conversations from conversation_summaries.db: {exc}"
            raise AgyHistoryError(msg) from exc

        return [self._map_row(row) for row in rows]

    @staticmethod
    def _map_row(row: SqliteRow) -> AgyConversationSummary:
        try:
            conv_uuid = UUID(str(row[0]))
        except ValueError as exc:
            msg = f"Corrupted conversation_id UUID in conversation_summaries.db: {row[0]!r}"
            raise AgyHistoryError(msg) from exc

        raw_uris = str(row[6]) if row[6] is not None else "[]"
        try:
            parsed_uris: JsonValue = json.loads(raw_uris)
            uris = (
                tuple(str(item) for item in parsed_uris)
                if isinstance(parsed_uris, list)
                else ()
            )
        except json.JSONDecodeError as exc:
            logger.warning(
                "Malformed workspace_uris JSON in conversation_summaries.db: {}",
                exc,
            )
            uris = ()

        raw_title = str(row[2] if row[2] is not None else "").strip()
        raw_preview = str(row[3] if row[3] is not None else "").strip()
        resolved_title = raw_title if raw_title else "Untitled Session"

        return AgyConversationSummary(
            conversation_id=conv_uuid,
            parent_conversation_id=str(row[1] if row[1] is not None else ""),
            title=resolved_title,
            preview=raw_preview,
            step_count=int(str(row[4] if row[4] is not None else 0)),
            last_modified_time=str(row[5] if row[5] is not None else ""),
            workspace_uris=uris,
        )

    def read_transcript_tail(
        self,
        conversation_id: UUID,
        *,
        max_lines: int = 50,
    ) -> list[dict[str, JsonValue]]:
        """Reads up to `max_lines` parsed JSONL objects from the session transcript."""
        transcript_path = (
            self._agy_home_dir
            / "antigravity-cli"
            / "brain"
            / str(conversation_id)
            / ".system_generated"
            / "logs"
            / "transcript.jsonl"
        )
        if not transcript_path.is_file():
            return []

        try:
            lines = transcript_path.read_text(
                encoding="utf-8",
                errors="replace",
            ).splitlines()
        except OSError as exc:
            msg = f"Failed to read transcript file {transcript_path}: {exc}"
            raise AgyHistoryError(msg) from exc

        entries: list[dict[str, JsonValue]] = []
        for line in lines[-max_lines:]:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed: JsonValue = json.loads(stripped)
            except json.JSONDecodeError as exc:
                msg = f"Malformed JSONL entry in {transcript_path}: {exc}"
                raise AgyHistoryError(msg) from exc
            if isinstance(parsed, dict):
                entries.append(parsed)
        return entries
