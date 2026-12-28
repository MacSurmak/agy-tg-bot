"""Deterministic secret redaction for Telegram logs, traces, and database records.

Responsibility:
    Implements `SecretRedactorPort` to mask known runtime secrets (bot tokens,
    decrypted sudo passwords, registered API keys) and well-known credential
    formats (`Authorization: Bearer`, `x-api-key`, `hf_...`, GitHub/OpenAI keys,
    DSN passwords) before any tool output or command preview leaves `agy-bot`.

Invariants:
    - Stateless for pattern matching; dynamic literal secrets are stored only
      in an instance-owned set (zero module-level mutable state).
    - Never raises on malformed input; always returns a valid UTF-8 string.

Dependencies:
    re, typing, bot_core.domain.ops_ports.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Final

__all__: Final[tuple[str, ...]] = ("SecretRedactor",)

_REDACTED: Final[str] = "[REDACTED]"
_MIN_LITERAL_LEN: Final[int] = 6
_THREE_GROUP_HEADER: Final[int] = 3

_HEADER_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"(?i)(x-api-key\s*[:=]\s*['\"]?)([^\s'\"`]+)(['\"]?)"),
    re.compile(r"(?i)(authorization\s*[:=]\s*['\"]?bearer\s+)([^\s'\"`]+)(['\"]?)"),
    re.compile(r"(?i)(--password(?:=|\s+)|PGPASSWORD=|API_KEY=|TOKEN=)(['\"]?)([^\s'\"`]+)(\2)"),
)

_TOKEN_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"),
)

_DSN_PASSWORD_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s]+:)([^@/\s]+)(@)"
)


class SecretRedactor:
    """Scrubs literal and pattern-matched secrets from outgoing text."""

    def __init__(self, *, initial_secrets: Iterable[str] = ()) -> None:
        """Initializes the redactor with optional known secret literals."""
        self._literals: set[str] = set()
        for secret in initial_secrets:
            self.register_secret(secret)

    def register_secret(self, secret: str) -> None:
        """Registers a runtime secret literal to be scrubbed from all future outputs."""
        cleaned = secret.strip()
        if len(cleaned) >= _MIN_LITERAL_LEN:
            self._literals.add(cleaned)

    def redact(self, text: str) -> str:
        """Returns `text` with all registered literals and credential patterns masked."""
        if not text:
            return text

        result = text
        for literal in sorted(self._literals, key=len, reverse=True):
            if literal in result:
                result = result.replace(literal, _REDACTED)

        result = _DSN_PASSWORD_PATTERN.sub(rf"\1{_REDACTED}\3", result)

        for pattern in _HEADER_PATTERNS:
            if pattern.groups == _THREE_GROUP_HEADER:
                result = pattern.sub(rf"\1{_REDACTED}\3", result)
            else:
                result = pattern.sub(rf"\1\2{_REDACTED}\4", result)

        for pattern in _TOKEN_PATTERNS:
            result = pattern.sub(_REDACTED, result)

        return result
