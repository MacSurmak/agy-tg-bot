"""Registry for custom Telegram Forum Topic emoji packs and emoji-to-custom-emoji-ID resolution.

Responsibility:
    Ports `TopicEmojiRegistry` from old `agy-bot/infrastructure/media/topic_emoji_registry.py`
    to `aiogram 3.x` (`Bot.get_sticker_set`):
    - Reads explicit emoji specs and `pack_short_names` from JSON config.
    - Hydrates Unicode emoji -> Telegram `custom_emoji_id` mappings from configured
      sticker/custom-emoji packs at startup.
    - Normalizes emoji keys by stripping whitespace and Variation Selector-16 (`\ufe0f`).

Invariants:
    - All filesystem I/O inside async methods runs via `asyncio.to_thread`.
    - Zero `Any`/`object`, zero `# noqa`, zero `# type: ignore`.

Dependencies:
    asyncio, contextlib, dataclasses, json, pathlib, typing, aiogram, loguru.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from aiogram import Bot
from aiogram.exceptions import TelegramAPIError
from loguru import logger

__all__: Final[tuple[str, ...]] = (
    "TOPIC_EMOJI_CONFIG_PATH",
    "TopicEmojiRegistry",
    "TopicEmojiSpec",
    "load_topic_emoji_config_specs",
    "normalize_emoji_key",
)

TOPIC_EMOJI_CONFIG_PATH: Final[Path] = Path(
    "/var/lib/agy-agent/.gemini/topic_emoji_packs.json",
)
_VARIATION_SELECTOR_16: Final[str] = "\ufe0f"


@dataclass(frozen=True, slots=True)
class TopicEmojiSpec:
    """Single configured topic emoji entry with optional pinned custom emoji ID."""

    emoji: str
    label: str
    custom_emoji_id: str | None


def normalize_emoji_key(raw_emoji: str) -> str:
    """Normalizes an emoji string by stripping whitespace and variation selector-16."""
    return raw_emoji.strip().replace(_VARIATION_SELECTOR_16, "")


def load_topic_emoji_config_specs(config_path: Path) -> tuple[TopicEmojiSpec, ...]:
    """Reads configured topic emoji specs from JSON without requiring a Telegram client."""
    if not config_path.is_file():
        return ()
    raw_text = config_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict) or "icons" not in parsed:
        return ()
    raw_icons = parsed["icons"]
    if not isinstance(raw_icons, dict):
        return ()
    specs: list[TopicEmojiSpec] = []
    for emoji_key, entry in raw_icons.items():
        if not isinstance(emoji_key, str) or not emoji_key.strip():
            continue
        if isinstance(entry, str):
            specs.append(
                TopicEmojiSpec(
                    emoji=emoji_key.strip(),
                    label=entry.strip(),
                    custom_emoji_id=None,
                ),
            )
        elif isinstance(entry, dict):
            label_val = str(entry["label"]).strip() if "label" in entry else ""
            raw_doc_id = entry.get("document_id")
            doc_id_str = str(raw_doc_id).strip() if raw_doc_id is not None else None
            specs.append(
                TopicEmojiSpec(
                    emoji=emoji_key.strip(),
                    label=label_val,
                    custom_emoji_id=doc_id_str if doc_id_str else None,
                ),
            )
    return tuple(specs)


def _load_pack_short_names(config_path: Path) -> tuple[str, ...]:
    if not config_path.is_file():
        return ()
    raw_text = config_path.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict) or "pack_short_names" not in parsed:
        return ()
    raw_names = parsed["pack_short_names"]
    if not isinstance(raw_names, list):
        return ()
    return tuple(
        str(name).strip() for name in raw_names if isinstance(name, str) and name.strip()
    )


class TopicEmojiRegistry:
    """Loads and resolves custom Telegram emoji IDs for Forum Topic icons."""

    def __init__(self, *, config_path: Path = TOPIC_EMOJI_CONFIG_PATH) -> None:
        """Initializes an empty registry pointing to `config_path`."""
        self._config_path = config_path
        self._normalized_to_id: dict[str, str] = {}
        self._display_emojis: list[str] = []

    async def load_from_bot(self, bot: Bot) -> int:
        """Hydrates emoji -> custom_emoji_id mappings from config and Telegram sticker sets."""
        self._normalized_to_id.clear()
        self._display_emojis.clear()

        specs = await asyncio.to_thread(load_topic_emoji_config_specs, self._config_path)
        for spec in specs:
            if spec.custom_emoji_id is not None:
                norm_key = normalize_emoji_key(spec.emoji)
                if norm_key and norm_key not in self._normalized_to_id:
                    self._normalized_to_id[norm_key] = spec.custom_emoji_id
                    self._display_emojis.append(spec.emoji)

        pack_names = await asyncio.to_thread(_load_pack_short_names, self._config_path)
        for pack_name in pack_names:
            with contextlib.suppress(TelegramAPIError):
                sticker_set = await bot.get_sticker_set(name=pack_name)
                for sticker in sticker_set.stickers:
                    custom_id = sticker.custom_emoji_id
                    alt = sticker.emoji
                    if custom_id is None or alt is None:
                        continue
                    norm_alt = normalize_emoji_key(alt)
                    if norm_alt and norm_alt not in self._normalized_to_id:
                        self._normalized_to_id[norm_alt] = custom_id
                        self._display_emojis.append(alt)

        logger.info(
            "Loaded custom topic emoji registry: packs={} icons={}",
            len(pack_names),
            len(self._normalized_to_id),
        )
        return len(self._normalized_to_id)

    def resolve_icon_id(self, emoji: str) -> str | None:
        """Resolves a Unicode emoji (or raw numeric custom_emoji_id) to its Telegram ID."""
        cleaned = emoji.strip()
        if cleaned.isdigit():
            return cleaned
        norm_key = normalize_emoji_key(cleaned)
        if not norm_key or norm_key not in self._normalized_to_id:
            return None
        return self._normalized_to_id[norm_key]

    def available_emojis(self) -> tuple[str, ...]:
        """Returns all registered topic emojis in display order."""
        return tuple(self._display_emojis)
