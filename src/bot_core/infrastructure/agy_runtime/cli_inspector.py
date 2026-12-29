"""One-shot `agy` CLI inspector for available models and per-account quota buckets.

Responsibility:
    Ports `AgyCliInspector` from old `agy-bot/infrastructure/agy_runtime/cli_inspector.py`:
    - `start_background_prewarm()` + 3600s TTL cache + inflight deduplication for `agy models`.
    - `fetch_account_quota()` via `agy --print /usage --output-format json --dangerously-skip-permissions`.
    - Executes through `AgyProfileManager.build_exec_argv()` so `agy-bot` crosses
      into `agy-agent` cleanly via `sudo -n -u agy-agent` without needing root.

Invariants:
    - Bounded subprocess timeouts with forced kill on expiry.
    - Explicit `env` passed to every subprocess call.
    - Zero `Any`, zero silent error swallowing.

Dependencies:
    asyncio, contextlib, pathlib, time, typing, loguru,
    bot_core.domain.ops_models, bot_core.infrastructure.agy_runtime.profile_manager,
    bot_core.infrastructure.agy_runtime.quota_parser.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from loguru import logger

from bot_core.domain.ops_models import GoogleAccount
from bot_core.infrastructure.agy_runtime.profile_manager import AgyProfileManager
from bot_core.infrastructure.agy_runtime.quota_parser import (
    ParsedQuotaReport,
    parse_models_output,
    parse_usage_quota_output,
)

__all__: Final[tuple[str, ...]] = ("AgyCliError", "AgyCliInspector")

_MODELS_CACHE_TTL_SEC: Final[float] = 3600.0
_DEFAULT_MODELS_TIMEOUT_SEC: Final[float] = 30.0
_DEFAULT_QUOTA_TIMEOUT_SEC: Final[float] = 45.0


class AgyCliError(RuntimeError):
    """Raised when one-shot `agy` CLI inspection fails or times out."""


class AgyCliInspector:
    """Executes one-shot `agy models` and `agy --print /usage` per isolated account profile."""

    def __init__(
        self,
        *,
        profile_manager: AgyProfileManager,
        workspaces_root_dir: Path,
        models_timeout_sec: float = _DEFAULT_MODELS_TIMEOUT_SEC,
        quota_timeout_sec: float = _DEFAULT_QUOTA_TIMEOUT_SEC,
    ) -> None:
        """Initializes inspector with profile manager, workspace root, and timeouts."""
        self._profile_mgr = profile_manager
        self._workspaces_root_dir = workspaces_root_dir
        self._models_timeout_sec = models_timeout_sec
        self._quota_timeout_sec = quota_timeout_sec
        self._models_cache: dict[int, tuple[float, tuple[str, ...]]] = {}
        self._inflight_refresh: dict[int, asyncio.Task[tuple[str, ...]]] = {}

    def _on_prewarm_done(
        self,
        account_id: int,
        task: asyncio.Task[tuple[str, ...]],
    ) -> None:
        self._inflight_refresh.pop(account_id, None)
        if not task.cancelled():
            exc = task.exception()
            if exc is not None:
                logger.opt(exception=exc).warning(
                    "Background model cache prewarm failed for account_id={}",
                    account_id,
                )

    def start_background_prewarm(self, accounts: Sequence[GoogleAccount]) -> None:
        """Pre-populates available models cache in background so UI pickers open instantly."""
        for account in accounts:
            if account.id not in self._inflight_refresh:
                task = asyncio.create_task(self._fetch_and_cache_models(account))
                self._inflight_refresh[account.id] = task
                task.add_done_callback(
                    functools.partial(self._on_prewarm_done, account.id),
                )

    async def list_available_models(
        self,
        account: GoogleAccount,
        *,
        force_refresh: bool = False,
    ) -> tuple[str, ...]:
        """Returns cached or live list of model slugs available to `account`."""
        if not force_refresh and account.id in self._models_cache:
            cached_ts, cached_models = self._models_cache[account.id]
            if (time.monotonic() - cached_ts) >= _MODELS_CACHE_TTL_SEC:
                self.start_background_prewarm((account,))
            return cached_models

        if not force_refresh and account.id in self._inflight_refresh:
            return await self._inflight_refresh[account.id]

        return await self._fetch_and_cache_models(account)

    async def _fetch_and_cache_models(self, account: GoogleAccount) -> tuple[str, ...]:
        env = await self._profile_mgr.ensure_account_env(account)
        self._workspaces_root_dir.mkdir(parents=True, exist_ok=True)
        argv = self._profile_mgr.build_exec_argv(("models",))

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(self._workspaces_root_dir),
            env=env,
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._models_timeout_sec,
            )
        except TimeoutError as exc:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            msg = "agy models command timed out."
            raise AgyCliError(msg) from exc

        if proc.returncode != 0:
            err_text = stderr_bytes.decode("utf-8", errors="replace").strip()
            msg = f"agy models failed (code {proc.returncode}): {err_text}"
            raise AgyCliError(msg)

        raw_output = stdout_bytes.decode("utf-8", errors="replace").strip()
        try:
            parsed = parse_models_output(raw_output)
        except ValueError as exc:
            raise AgyCliError(str(exc)) from exc

        self._models_cache[account.id] = (time.monotonic(), parsed)
        return parsed

    async def fetch_account_quota(self, account: GoogleAccount) -> ParsedQuotaReport:
        """Queries structured 5-hour and weekly quota buckets via `agy --print /usage`."""
        env = await self._profile_mgr.ensure_account_env(account)
        self._workspaces_root_dir.mkdir(parents=True, exist_ok=True)
        argv = self._profile_mgr.build_exec_argv(
            (
                "--print",
                "/usage",
                "--output-format",
                "json",
                "--dangerously-skip-permissions",
            ),
        )

        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(self._workspaces_root_dir),
            env=env,
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(),
                timeout=self._quota_timeout_sec,
            )
        except TimeoutError as exc:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            msg = f"agy --print /usage timed out for account '{account.slug}'."
            raise AgyCliError(msg) from exc

        raw_stdout = stdout_bytes.decode("utf-8", errors="replace").strip()
        raw_stderr = stderr_bytes.decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 and not raw_stdout:
            msg = (
                f"agy --print /usage failed for account '{account.slug}' "
                f"(code {proc.returncode}): {raw_stderr}"
            )
            raise AgyCliError(msg)

        return parse_usage_quota_output(raw_stdout if raw_stdout else raw_stderr)
