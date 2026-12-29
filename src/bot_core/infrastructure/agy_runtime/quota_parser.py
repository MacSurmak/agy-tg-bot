"""Pure parsers for `agy models`, `agy --print /usage`, and quota-based failover.

Responsibility:
    Ports the battle-tested model slug parser and recursive/text quota parser
    from old `agy-bot/infrastructure/agy_runtime/cli_inspector.py` into pure,
    strictly typed functions with zero `Any` and zero subprocess side effects.

Invariants:
    - All returned DTOs are `@dataclass(frozen=True, slots=True)`.
    - Zero `Any`, zero global mutable state, deterministic parsing.

Dependencies:
    dataclasses, json, re, typing, bot_core.domain.ops_models.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from bot_core.domain.ops_models import GoogleAccount

__all__: Final[tuple[str, ...]] = (
    "ParsedQuotaBucket",
    "ParsedQuotaReport",
    "is_valid_model_slug_syntax",
    "parse_models_output",
    "parse_usage_quota_output",
    "select_failover_account",
)

type JsonValue = (
    str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None
)

_PERCENT_PATTERN: Final[re.Pattern[str]] = re.compile(r"(\d{1,3}(?:\.\d+)?)\s*%")
_EMAIL_DETECT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b([a-zA-Z0-9_.+-]+@(?:gmail\.com|googlemail\.com|[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+))\b",
)
_TEXT_REFRESH_RE: Final[re.Pattern[str]] = re.compile(
    r"Refreshes\s+in\s+([0-9dhms\s]+)",
    re.IGNORECASE,
)
_COLUMN_SPLIT_RE: Final[re.Pattern[str]] = re.compile(r"\t+|\s{2,}")
_VALID_MODEL_ID_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:[A-Za-z0-9]+(?:-[A-Za-z0-9.]+)+|Orchestrator\s*\([A-Za-z0-9_.-]+\))$",
)
_IGNORED_HEADER_WORDS: Final[frozenset[str]] = frozenset(
    {
        "model",
        "models",
        "available",
        "name",
        "slug",
        "id",
        "default",
        "provider",
        "status",
        "description",
    },
)
_RAW_REPORT_MAX_CHARS: Final[int] = 1500
_FULL_QUOTA_PCT: Final[int] = 100


@dataclass(frozen=True, slots=True)
class ParsedQuotaBucket:
    """Normalized single quota bucket (e.g. 5-hour or weekly window for a model group)."""

    key: str
    bucket_id: str
    name: str
    group_title: str
    window: str
    remaining_pct: int
    reset_time: str


@dataclass(frozen=True, slots=True)
class ParsedQuotaReport:
    """Structured result of parsing `agy --print /usage --output-format json`."""

    buckets: tuple[ParsedQuotaBucket, ...]
    min_remaining_pct: int
    parsed_percentages: tuple[int, ...]
    detected_email: str
    raw_report: str

    def to_json_str(self) -> str:
        """Serializes the report to canonical JSON for `google_accounts.last_quota_json`."""
        buckets_map: dict[str, dict[str, int | str]] = {
            bucket.key: {
                "id": bucket.bucket_id,
                "name": bucket.name,
                "group_title": bucket.group_title,
                "window": bucket.window,
                "remaining_pct": bucket.remaining_pct,
                "reset_time": bucket.reset_time,
            }
            for bucket in self.buckets
        }
        payload: dict[str, JsonValue] = {
            "buckets": {
                k: {ik: iv for ik, iv in v.items()}
                for k, v in buckets_map.items()
            },
            "min_remaining_pct": self.min_remaining_pct,
            "parsed_percentages": list(self.parsed_percentages),
            "detected_email": self.detected_email,
            "raw_report": self.raw_report,
        }
        return json.dumps(payload, ensure_ascii=False)


def is_valid_model_slug_syntax(slug: str) -> bool:
    """Returns True if `slug` matches valid `agy` model identifier syntax."""
    return _VALID_MODEL_ID_RE.match(slug.strip()) is not None


def _extract_models_from_json(raw_output: str) -> tuple[str, ...]:
    is_array = raw_output.startswith("[") and raw_output.endswith("]")
    is_obj = raw_output.startswith("{") and raw_output.endswith("}")
    if not (is_array or is_obj):
        return ()
    try:
        parsed_json: JsonValue = json.loads(raw_output)
    except json.JSONDecodeError:
        return ()

    items: list[JsonValue] = []
    if isinstance(parsed_json, list):
        items = parsed_json
    elif (
        isinstance(parsed_json, dict)
        and "models" in parsed_json
        and isinstance(parsed_json["models"], list)
    ):
        items = parsed_json["models"]

    models: list[str] = []
    seen: set[str] = set()
    for item in items:
        slug = _extract_model_slug_from_item(item)
        if slug and slug not in seen:
            seen.add(slug)
            models.append(slug)
    return tuple(models)


def _extract_model_slug_from_item(item: JsonValue) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        for key in ("slug", "id", "name"):
            if key in item:
                val = item[key]
                if isinstance(val, str) and val.strip():
                    return val.strip()
    return ""


def parse_models_output(raw_output: str) -> tuple[str, ...]:
    """Parses model slugs from `agy models` (JSON or tabular plain text)."""
    stripped = raw_output.strip()
    if not stripped:
        msg = "agy models returned empty output."
        raise ValueError(msg)

    json_models = _extract_models_from_json(stripped)
    if json_models:
        return json_models

    models: list[str] = []
    seen: set[str] = set()
    for raw_line in stripped.splitlines():
        candidate = _extract_model_from_text_line(raw_line, seen)
        if candidate is not None:
            seen.add(candidate)
            models.append(candidate)

    if not models:
        msg = f"Could not parse any model slugs from agy models output:\n{stripped}"
        raise ValueError(msg)
    return tuple(models)


def _extract_model_from_text_line(raw_line: str, seen: set[str]) -> str | None:
    line = raw_line.strip()
    if not line or line.startswith(("#", "=", "-", "─", "┌", "└", "├")):
        return None
    cleaned = line.strip("│|*•- \t")
    if not cleaned:
        return None

    first_col = _COLUMN_SPLIT_RE.split(cleaned, maxsplit=1)[0].strip("│|,*[]\"'` ")
    if (
        first_col
        and first_col.lower() not in _IGNORED_HEADER_WORDS
        and is_valid_model_slug_syntax(first_col)
        and first_col not in seen
    ):
        return first_col

    for tok in cleaned.split():
        candidate = tok.strip("│|,*()[]\"'`")
        if (
            candidate
            and candidate.lower() not in _IGNORED_HEADER_WORDS
            and is_valid_model_slug_syntax(candidate)
            and candidate not in seen
        ):
            return candidate
    return None


def _extract_dict_str(item: dict[str, JsonValue], keys: tuple[str, ...]) -> str:
    for key in keys:
        if key in item:
            val = item[key]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _collect_quota_buckets_recursive(
    node: JsonValue,
    out: list[dict[str, JsonValue]],
    group_title: str,
) -> None:
    if isinstance(node, dict):
        extracted_title = _extract_dict_str(node, ("title", "name", "label"))
        current_group = extracted_title if extracted_title else group_title
        raw_buckets = node.get("buckets")
        if isinstance(raw_buckets, list):
            for item in raw_buckets:
                if isinstance(item, dict) and (
                    "remaining_fraction" in item or "window" in item
                ):
                    out.append({**item, "group_title": current_group})
        for val in node.values():
            if isinstance(val, (dict, list)):
                _collect_quota_buckets_recursive(val, out, current_group)
    elif isinstance(node, list):
        for elem in node:
            if isinstance(elem, (dict, list)):
                _collect_quota_buckets_recursive(elem, out, group_title)


def _format_single_quota_bucket(
    bucket: dict[str, JsonValue],
    index: int,
) -> ParsedQuotaBucket:
    b_id = _extract_dict_str(bucket, ("id", "name", "label")).lower()
    b_name = _extract_dict_str(bucket, ("name", "label", "id"))
    window = _extract_dict_str(bucket, ("window",)).lower()
    group_title = _extract_dict_str(bucket, ("group_title",))
    frac = bucket.get("remaining_fraction")
    pct = (
        max(0, min(_FULL_QUOTA_PCT, round(float(frac) * _FULL_QUOTA_PCT)))
        if isinstance(frac, (int, float)) and not isinstance(frac, bool)
        else _FULL_QUOTA_PCT
    )
    reset_time = _extract_dict_str(bucket, ("reset_time",))

    key = f"{group_title}_{b_id}_{index}".strip("_").lower() if group_title else b_id
    if not key:
        is_5h = "5h" in window or "five" in window or "hour" in window
        key = f"bucket_{'5h' if is_5h else 'weekly'}_{index}"

    return ParsedQuotaBucket(
        key=key,
        bucket_id=b_id,
        name=b_name if b_name else b_id,
        group_title=group_title,
        window=window,
        remaining_pct=pct,
        reset_time=reset_time,
    )


def _parse_text_quota_fallback(raw_output: str) -> tuple[ParsedQuotaBucket, ...]:
    buckets: list[ParsedQuotaBucket] = []
    current_group = "Models"
    current_limit_name = "Limit"
    lines = raw_output.splitlines()

    for idx, raw_ln in enumerate(lines):
        stripped = raw_ln.strip()
        if not stripped or stripped.startswith(
            ("│", "└", "─", "Account:", "Models within", "For paid"),
        ):
            continue
        if stripped.isupper() and "%" not in stripped and "[" not in stripped:
            current_group = stripped.title()
            continue
        if "Limit" in stripped and "[" not in stripped and "%" not in stripped:
            current_limit_name = stripped
            continue
        pct_match = _PERCENT_PATTERN.search(stripped)
        if pct_match is not None and "[" in stripped:
            pct = max(0, min(_FULL_QUOTA_PCT, round(float(pct_match.group(1)))))
            rst_str = ""
            if idx + 1 < len(lines):
                ref_match = _TEXT_REFRESH_RE.search(lines[idx + 1])
                if ref_match is not None:
                    rst_str = ref_match.group(1).strip()
            b_key = f"text_bucket_{len(buckets)}"
            buckets.append(
                ParsedQuotaBucket(
                    key=b_key,
                    bucket_id=b_key,
                    name=current_limit_name,
                    group_title=current_group,
                    window=current_limit_name.lower(),
                    remaining_pct=pct,
                    reset_time=rst_str,
                ),
            )
    return tuple(buckets)


def parse_usage_quota_output(raw_output: str) -> ParsedQuotaReport:
    """Parses JSON or plain-text `agy --print /usage` output into a typed report."""
    buckets_raw: list[dict[str, JsonValue]] = []
    for candidate_line in reversed([raw_output, *raw_output.splitlines()]):
        stripped = candidate_line.strip()
        if not (stripped.startswith("{") and stripped.endswith("}")):
            continue
        try:
            parsed: JsonValue = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            _collect_quota_buckets_recursive(parsed, buckets_raw, "")
            if buckets_raw:
                break

    if buckets_raw:
        parsed_buckets = tuple(
            _format_single_quota_bucket(item, idx)
            for idx, item in enumerate(buckets_raw)
        )
    else:
        parsed_buckets = _parse_text_quota_fallback(raw_output)

    all_pcts: list[int] = [bucket.remaining_pct for bucket in parsed_buckets]
    if not all_pcts:
        all_pcts = [
            max(0, min(_FULL_QUOTA_PCT, round(float(match.group(1)))))
            for match in _PERCENT_PATTERN.finditer(raw_output)
        ]

    min_remaining_pct = min(all_pcts) if all_pcts else _FULL_QUOTA_PCT
    email_match = _EMAIL_DETECT_RE.search(raw_output)
    detected_email = email_match.group(1).lower() if email_match is not None else ""

    return ParsedQuotaReport(
        buckets=parsed_buckets,
        min_remaining_pct=min_remaining_pct,
        parsed_percentages=tuple(all_pcts),
        detected_email=detected_email,
        raw_report=raw_output[:_RAW_REPORT_MAX_CHARS],
    )


def _cached_min_quota(account: GoogleAccount) -> int:
    if account.last_quota_json is None:
        return _FULL_QUOTA_PCT
    try:
        data: JsonValue = json.loads(account.last_quota_json)
    except json.JSONDecodeError:
        return _FULL_QUOTA_PCT
    if isinstance(data, dict):
        raw_min = data.get("min_remaining_pct")
        if isinstance(raw_min, int) and not isinstance(raw_min, bool):
            return raw_min
    return _FULL_QUOTA_PCT


def select_failover_account(
    *,
    current_account_id: int,
    enabled_accounts: Sequence[GoogleAccount],
    threshold_pct: int = 5,
) -> GoogleAccount | None:
    """Returns the best enabled backup account when current account is below quota threshold."""
    candidates: list[tuple[int, int, GoogleAccount]] = []
    for account in enabled_accounts:
        if account.id == current_account_id or not account.is_enabled:
            continue
        remaining = _cached_min_quota(account)
        if remaining >= threshold_pct:
            candidates.append((-remaining, account.priority, account))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1], item[2].id))
    return candidates[0][2]
