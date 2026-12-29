"""Isolated Google/Antigravity OAuth profile manager for 2-process OS boundary.

Responsibility:
    Ports the isolated profile home layout, Fernet token bundle backup/restore,
    JWT/plaintext email extraction, and interactive PTY OAuth state machine from
    old `agy-bot/infrastructure/keyring/dbus_profile_mgr.py` while respecting the
    v2 unprivileged 2-process trust boundary (`agy-bot` -> `sudo -n -u agy-agent`).

Invariants:
    - Each `GoogleAccount` has an isolated `HOME` (`<xdg_data_dir>/home`) holding
      its own `antigravity-oauth-token` and `jetski_state.pbtxt`, while symlinking
      shared `AGENTS.md`, `config`, `conversation_summaries.db`, `brain`,
      `conversations`, and `annotations` to the global `agy_home_dir`.
    - Token backups are Fernet-encrypted (`agy-bundle-v1:<json>`) before persistence.
    - All subprocesses run with explicit `env` and bounded timeouts.

Dependencies:
    asyncio, base64, contextlib, dataclasses, fcntl, json, os, pathlib, pty, re,
    shutil, signal, struct, termios, loguru, bot_core.domain.ops_models.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fcntl
import json
import os
import pty
import re
import shutil
import signal
import struct
import termios
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from loguru import logger

from bot_core.domain.ops_models import GoogleAccount

__all__: Final[tuple[str, ...]] = (
    "AgyProfileManager",
    "PendingOAuthSession",
    "extract_email_from_blob",
)

_ANSI_ESCAPE_RE: Final[re.Pattern[str]] = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\].*?\x07")
_TUI_NOISE_RE: Final[re.Pattern[str]] = re.compile(r"[─━═│┃┌┐└┘├┤┬┴┼\ufffd]+")
_OAUTH_URL_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"(https://accounts\.google\.com/[^\s\"'<>]+)",
)
_EMAIL_EXTRACT_RE: Final[re.Pattern[str]] = re.compile(
    r"\b([a-zA-Z0-9_.+-]+@(?:gmail\.com|googlemail\.com|[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+))\b",
)
_BUNDLE_PREFIX: Final[str] = "agy-bundle-v1:"
_ERROR_SUMMARY_MAX_CHARS: Final[int] = 400
_OAUTH_CHUNK_BYTES: Final[int] = 4096
_POLL_INTERVAL_SEC: Final[float] = 0.2
_DEFAULT_OAUTH_TIMEOUT_SEC: Final[float] = 45.0
_MIN_JWT_SEGMENT_LEN: Final[int] = 20
_PRESERVED_ENV_VARS: Final[str] = (
    "HOME,XDG_DATA_HOME,XDG_CONFIG_HOME,XDG_RUNTIME_DIR,"
    "DBUS_SESSION_BUS_ADDRESS,SSH_CONNECTION,TERM,COLUMNS,LINES,BROWSER"
)


@dataclass(slots=True)
class PendingOAuthSession:
    """In-flight interactive `agy` PTY OAuth session awaiting user verification code."""

    account: GoogleAccount
    process: asyncio.subprocess.Process
    pty_master_fd: int
    auth_url: str


def extract_email_from_blob(raw_blob: str) -> str | None:
    """Extracts a Google account email from plaintext text or embedded JWT payloads."""
    match = _EMAIL_EXTRACT_RE.search(raw_blob)
    if match is not None:
        return match.group(1).lower()

    for part in raw_blob.split("."):
        if len(part) > _MIN_JWT_SEGMENT_LEN and part.startswith("eyJ"):
            padded = part + ("=" * ((4 - len(part) % 4) % 4))
            try:
                decoded = base64.urlsafe_b64decode(padded.encode("ascii")).decode(
                    "utf-8",
                    errors="ignore",
                )
            except ValueError:
                continue
            jwt_match = _EMAIL_EXTRACT_RE.search(decoded)
            if jwt_match is not None:
                return jwt_match.group(1).lower()
    return None


def _sanitize_tui_output(raw_text: str) -> str:
    no_ansi = _ANSI_ESCAPE_RE.sub(" ", raw_text)
    no_boxes = _TUI_NOISE_RE.sub(" ", no_ansi)
    collapsed = " ".join(no_boxes.split())
    if len(collapsed) > _ERROR_SUMMARY_MAX_CHARS:
        return collapsed[-_ERROR_SUMMARY_MAX_CHARS:]
    return collapsed


def _spawn_pty_pair() -> tuple[int, int]:
    master_fd, slave_fd = pty.openpty()
    winsize = struct.pack("HHHH", 50, 2000, 0, 0)
    fcntl.ioctl(master_fd, termios.TIOCSWINSZ, winsize)
    fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, winsize)
    os.set_blocking(master_fd, False)
    return master_fd, slave_fd


def _cleanup_oauth_pty(proc: asyncio.subprocess.Process, master_fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(master_fd)
    if proc.returncode is None:
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGTERM)


async def _complete_tos_screen_in_pty(master_fd: int) -> None:
    """Executes recorded keystrokes: Space (accept), Tab, Tab (Done), Enter."""
    for seq, pause in ((b" ", 0.25), (b"\t", 0.25), (b"\t", 0.25), (b"\r", 0.4)):
        os.write(master_fd, seq)
        await asyncio.sleep(pause)


async def _advance_logout_in_pty(master_fd: int) -> None:
    """Executes recorded `/logout` keystrokes inside already-signed-in `agy` TUI."""
    for seq, pause in ((b"/l", 0.25), (b"\t", 0.25), (b"\r", 0.25), (b"\r", 0.8)):
        os.write(master_fd, seq)
        await asyncio.sleep(pause)


class AgyProfileManager:
    """Manages isolated per-account `agy` profile environments, backups, and OAuth flows."""

    def __init__(
        self,
        *,
        agy_binary: str,
        agent_user: str | None,
        agy_home_dir: Path,
        workspaces_root_dir: Path,
        encrypt_fn: Callable[[str], str],
        decrypt_fn: Callable[[str], str],
        on_email_detected: Callable[[int, str], Awaitable[None]] | None = None,
        on_token_backup: Callable[[int, str], Awaitable[None]] | None = None,
        oauth_timeout_sec: float = _DEFAULT_OAUTH_TIMEOUT_SEC,
    ) -> None:
        """Initializes the profile manager with explicit paths and crypto callbacks."""
        self._agy_binary = agy_binary
        self._agent_user = agent_user
        self._agy_home_dir = agy_home_dir
        self._workspaces_root_dir = workspaces_root_dir
        self._encrypt = encrypt_fn
        self._decrypt = decrypt_fn
        self._on_email_detected = on_email_detected
        self._on_token_backup = on_token_backup
        self._oauth_timeout_sec = oauth_timeout_sec
        self._lock = asyncio.Lock()

    @staticmethod
    def account_cli_dir(xdg_dir: Path) -> Path:
        """Returns the isolated `.gemini/antigravity-cli` directory for an account."""
        return xdg_dir / "home" / ".gemini" / "antigravity-cli"

    def build_exec_argv(self, agy_args: tuple[str, ...]) -> tuple[str, ...]:
        """Builds argv with `sudo -n -u <agent_user> --preserve-env=...` when configured."""
        if self._agent_user is not None:
            return (
                "sudo",
                "-n",
                "-u",
                self._agent_user,
                f"--preserve-env={_PRESERVED_ENV_VARS}",
                self._agy_binary,
                *agy_args,
            )
        return (self._agy_binary, *agy_args)

    def prepare_isolated_account_home(self, xdg_dir: Path) -> Path:
        """Creates isolated account HOME with per-account token dir and shared SSOT symlinks."""
        acc_home = xdg_dir / "home"
        acc_gemini = acc_home / ".gemini"
        acc_cli = acc_gemini / "antigravity-cli"
        acc_cache = acc_cli / "cache"
        global_gemini = self._agy_home_dir
        global_cli = global_gemini / "antigravity-cli"

        acc_cache.mkdir(parents=True, exist_ok=True)
        for shared_dir in ("brain", "conversations", "annotations"):
            (global_cli / shared_dir).mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(PermissionError):
            os.chmod(acc_home, 0o700)

        shared_links: tuple[tuple[Path, Path], ...] = (
            (acc_gemini / "AGENTS.md", global_gemini / "AGENTS.md"),
            (acc_gemini / "config", global_gemini / "config"),
            (
                acc_cli / "conversation_summaries.db",
                global_cli / "conversation_summaries.db",
            ),
            (acc_cli / "brain", global_cli / "brain"),
            (acc_cli / "conversations", global_cli / "conversations"),
            (acc_cli / "annotations", global_cli / "annotations"),
        )
        for link_path, target_path in shared_links:
            self._ensure_symlink(link_path, target_path)

        onboarding_file = acc_cache / "onboarding.json"
        if not onboarding_file.is_file():
            onboarding_file.write_text(
                '{"onboardingCompleted":true,"termsAccepted":true,"theme":"default"}\n',
                encoding="utf-8",
            )
        return acc_home

    @staticmethod
    def _ensure_symlink(link_path: Path, target_path: Path) -> None:
        if link_path.is_symlink():
            if link_path.resolve() == target_path.resolve():
                return
            link_path.unlink()
        elif link_path.exists():
            if link_path.is_dir():
                shutil.rmtree(link_path, ignore_errors=True)
            else:
                link_path.unlink()
        link_path.symlink_to(target_path)

    def _prepare_account_dirs(self, account: GoogleAccount) -> tuple[Path, Path, Path]:
        xdg_dir = Path(account.xdg_data_dir)
        acc_runtime_dir = xdg_dir / "run"
        xdg_dir.mkdir(parents=True, exist_ok=True)
        acc_runtime_dir.mkdir(parents=True, exist_ok=True)
        acc_home = self.prepare_isolated_account_home(xdg_dir)
        self._restore_token_backup_if_missing(account, xdg_dir)
        return xdg_dir, acc_runtime_dir, acc_home

    async def ensure_account_env(self, account: GoogleAccount) -> dict[str, str]:
        """Prepares isolated profile directories, restores encrypted token backup, returns env."""
        async with self._lock:
            xdg_dir, acc_runtime_dir, acc_home = await asyncio.to_thread(
                self._prepare_account_dirs,
                account,
            )

            inherited = {
                key: val
                for key, val in os.environ.items()
                if not key.startswith(
                    (
                        "DBUS_",
                        "GNOME_KEYRING_",
                        "XDG_CONFIG_HOME",
                        "XDG_DATA_HOME",
                        "XDG_RUNTIME_DIR",
                    ),
                )
            }
            user_name = self._agent_user if self._agent_user is not None else inherited.get("USER", "")
            env: dict[str, str] = {
                **inherited,
                "HOME": str(acc_home),
                "USER": user_name,
                "LOGNAME": user_name,
                "XDG_CONFIG_HOME": str(self._agy_home_dir.parent / ".config"),
                "XDG_DATA_HOME": str(xdg_dir),
                "XDG_RUNTIME_DIR": str(acc_runtime_dir),
                "DBUS_SESSION_BUS_ADDRESS": f"unix:path={account.dbus_socket_path}",
            }
            return env

    def _restore_token_backup_if_missing(self, account: GoogleAccount, xdg_dir: Path) -> None:
        acc_cli = self.account_cli_dir(xdg_dir)
        token_file = acc_cli / "antigravity-oauth-token"
        jetski_file = acc_cli / "jetski_state.pbtxt"
        if token_file.is_file() or account.encrypted_token_backup is None:
            return
        restored_payload = self._decrypt(account.encrypted_token_backup)
        if not restored_payload.startswith(_BUNDLE_PREFIX):
            return
        bundle_raw = json.loads(restored_payload[len(_BUNDLE_PREFIX) :])
        if not isinstance(bundle_raw, dict):
            return
        oauth_b64 = bundle_raw.get("oauth_token_b64")
        if isinstance(oauth_b64, str) and oauth_b64:
            token_file.write_bytes(base64.b64decode(oauth_b64.encode("ascii")))
            with contextlib.suppress(PermissionError):
                os.chmod(token_file, 0o600)
        jetski_b64 = bundle_raw.get("jetski_b64")
        if isinstance(jetski_b64, str) and jetski_b64:
            jetski_file.write_bytes(base64.b64decode(jetski_b64.encode("ascii")))
            with contextlib.suppress(PermissionError):
                os.chmod(jetski_file, 0o600)
        logger.info("Restored OAuth token bundle for account slug={}", account.slug)

    async def backup_account_token_to_db(self, account: GoogleAccount) -> bool:
        """Encrypts `antigravity-oauth-token` + `jetski_state.pbtxt` and triggers DB backup."""
        acc_cli = self.account_cli_dir(Path(account.xdg_data_dir))
        token_file = acc_cli / "antigravity-oauth-token"
        jetski_file = acc_cli / "jetski_state.pbtxt"

        if jetski_file.is_file() and jetski_file.stat().st_size > 0:
            await self._maybe_notify_email(
                account,
                jetski_file.read_text(encoding="utf-8", errors="ignore"),
            )

        if not (token_file.is_file() and token_file.stat().st_size > 0):
            return False

        tok_bytes = token_file.read_bytes()
        await self._maybe_notify_email(account, tok_bytes.decode("utf-8", errors="ignore"))
        jet_b64 = (
            base64.b64encode(jetski_file.read_bytes()).decode("ascii")
            if jetski_file.is_file()
            else ""
        )
        bundle = {
            "oauth_token_b64": base64.b64encode(tok_bytes).decode("ascii"),
            "jetski_b64": jet_b64,
        }
        encrypted = self._encrypt(_BUNDLE_PREFIX + json.dumps(bundle))
        if self._on_token_backup is not None:
            await self._on_token_backup(account.id, encrypted)
        return True

    async def _maybe_notify_email(self, account: GoogleAccount, raw_blob: str) -> None:
        if self._on_email_detected is None:
            return
        found = extract_email_from_blob(raw_blob)
        if found is not None and found != account.email_label.lower():
            await self._on_email_detected(account.id, found)

    @staticmethod
    def is_account_authenticated(account: GoogleAccount) -> bool:
        """Checks whether the account's isolated profile contains a non-empty OAuth token."""
        token_file = AgyProfileManager.account_cli_dir(Path(account.xdg_data_dir)) / "antigravity-oauth-token"
        return token_file.is_file() and token_file.stat().st_size > 0

    def logout_account(self, account: GoogleAccount) -> None:
        """Removes local OAuth token and state files for the specified account."""
        acc_cli = self.account_cli_dir(Path(account.xdg_data_dir))
        for fname in (
            "antigravity-oauth-token",
            "jetski_state.pbtxt",
            "jetbox_summaries_proto.pb",
        ):
            fpath = acc_cli / fname
            if fpath.is_file():
                fpath.unlink()

    @staticmethod
    def cancel_pending_oauth(pending: PendingOAuthSession) -> None:
        """Terminates an in-flight OAuth PTY session cleanly."""
        _cleanup_oauth_pty(pending.process, pending.pty_master_fd)

    async def try_start_remote_oauth_flow(
        self,
        account: GoogleAccount,
    ) -> tuple[PendingOAuthSession | None, str]:
        """Launches `agy` inside a PTY, drives onboarding prompts, and captures Google OAuth URL."""
        env = await self.ensure_account_env(account)
        oauth_env: dict[str, str] = {
            **env,
            "SSH_CONNECTION": "1",
            "TERM": "xterm-256color",
            "COLUMNS": "2000",
            "LINES": "50",
            "BROWSER": "/bin/false",
        }
        oauth_env.pop("DISPLAY", None)
        oauth_env.pop("WAYLAND_DISPLAY", None)

        self._workspaces_root_dir.mkdir(parents=True, exist_ok=True)
        self.logout_account(account)

        master_fd, slave_fd = _spawn_pty_pair()
        argv = self.build_exec_argv(())
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=str(self._workspaces_root_dir),
            env=oauth_env,
            start_new_session=True,
        )
        os.close(slave_fd)

        auth_url, accumulated = await self._drive_pre_oauth_pty(proc, master_fd)
        if auth_url is not None:
            return (
                PendingOAuthSession(
                    account=account,
                    process=proc,
                    pty_master_fd=master_fd,
                    auth_url=auth_url,
                ),
                "",
            )

        _cleanup_oauth_pty(proc, master_fd)
        summary = _sanitize_tui_output(accumulated)
        return (
            None,
            f"Failed to extract OAuth URL from agy PTY. Output: {summary if summary else '<empty>'}",
        )

    async def _drive_pre_oauth_pty(
        self,
        proc: asyncio.subprocess.Process,
        master_fd: int,
    ) -> tuple[str | None, str]:
        accumulated = ""
        sent_flags: set[str] = set()
        max_ticks = max(100, int(self._oauth_timeout_sec / _POLL_INTERVAL_SEC))

        for _ in range(max_ticks):
            chunk = self._read_nonblocking(master_fd)
            if not chunk:
                if proc.returncode is not None:
                    break
                await asyncio.sleep(_POLL_INTERVAL_SEC)
                continue

            accumulated += chunk.decode("utf-8", errors="replace")
            clean_text = _ANSI_ESCAPE_RE.sub("", accumulated)

            if await self._handle_pty_wizard_prompt(master_fd, clean_text, sent_flags):
                accumulated = ""
                continue

            url = await self._try_capture_oauth_url(master_fd, accumulated, clean_text)
            if url is not None:
                return url, accumulated

        return None, accumulated

    @staticmethod
    def _read_nonblocking(master_fd: int) -> bytes:
        with contextlib.suppress(BlockingIOError, OSError):
            return os.read(master_fd, _OAUTH_CHUNK_BYTES)
        return b""

    async def _handle_pty_wizard_prompt(
        self,
        master_fd: int,
        clean_text: str,
        sent_flags: set[str],
    ) -> bool:
        if "theme" not in sent_flags and ("[Next]" in clean_text or "Choose a theme" in clean_text):
            await asyncio.sleep(0.25)
            os.write(master_fd, b"\r")
            sent_flags.add("theme")
            return True
        if "tos" not in sent_flags and (
            "[Previous]" in clean_text or "[Done]" in clean_text or "Terms of Service" in clean_text
        ):
            await asyncio.sleep(0.25)
            await _complete_tos_screen_in_pty(master_fd)
            sent_flags.add("tos")
            return True
        if "trust" not in sent_flags and (
            "Do you trust the contents" in clean_text or "Yes, I trust this folder" in clean_text
        ):
            await asyncio.sleep(0.25)
            os.write(master_fd, b"\r")
            sent_flags.add("trust")
            return True
        if (
            "method" not in sent_flags
            and "logout" not in sent_flags
            and "accept-edits" in clean_text
            and "Select login method" not in clean_text
        ):
            sent_flags.add("logout")
            await asyncio.sleep(0.3)
            await _advance_logout_in_pty(master_fd)
            return True
        if "method" not in sent_flags and (
            "Select login method" in clean_text or "1. Google OAuth" in clean_text
        ):
            await asyncio.sleep(0.25)
            os.write(master_fd, b"\r")
            sent_flags.add("method")
            return True
        return False

    async def _try_capture_oauth_url(
        self,
        master_fd: int,
        accumulated: str,
        clean_text: str,
    ) -> str | None:
        match = _OAUTH_URL_PATTERN.search(clean_text)
        if match is None or "response_type=" not in match.group(1):
            return None
        await asyncio.sleep(0.25)
        extra_buf = accumulated
        while True:
            extra = self._read_nonblocking(master_fd)
            if not extra:
                break
            extra_buf += extra.decode("utf-8", errors="replace")
        full_clean = _ANSI_ESCAPE_RE.sub("", extra_buf)
        full_match = _OAUTH_URL_PATTERN.search(full_clean)
        return full_match.group(1).strip() if full_match is not None else None

    async def try_complete_remote_oauth_flow(
        self,
        pending: PendingOAuthSession,
        verification_code: str,
    ) -> tuple[bool, str]:
        """Submits verification code to pending PTY, verifies login, and backs up token."""
        clean_code = verification_code.strip()
        if not clean_code:
            _cleanup_oauth_pty(pending.process, pending.pty_master_fd)
            return False, "Verification code cannot be empty."

        accumulated = ""
        authenticated = False
        sent_flags: set[str] = {"method", "logout"}
        max_ticks = max(100, int(self._oauth_timeout_sec / _POLL_INTERVAL_SEC))

        try:
            os.write(pending.pty_master_fd, (clean_code + "\r").encode("utf-8"))
            for _ in range(max_ticks):
                chunk = self._read_nonblocking(pending.pty_master_fd)
                if chunk:
                    accumulated += chunk.decode("utf-8", errors="replace")
                clean_text = _ANSI_ESCAPE_RE.sub("", accumulated)

                if await self._handle_pty_wizard_prompt(
                    pending.pty_master_fd,
                    clean_text,
                    sent_flags,
                ):
                    accumulated = ""
                    continue

                if "accept-edits" in clean_text:
                    await self._maybe_notify_email(pending.account, clean_text)
                    authenticated = True
                    break

                if pending.process.returncode is not None:
                    authenticated = self.is_account_authenticated(pending.account)
                    break

                await asyncio.sleep(_POLL_INTERVAL_SEC)
        finally:
            _cleanup_oauth_pty(pending.process, pending.pty_master_fd)

        if not authenticated:
            authenticated = self.is_account_authenticated(pending.account)

        backed_up = await self.backup_account_token_to_db(pending.account)
        if not backed_up and authenticated and self._on_token_backup is not None:
            marker = self._encrypt(f"oauth-verified:{pending.account.slug}")
            await self._on_token_backup(pending.account.id, marker)
            backed_up = True

        if not backed_up:
            summary = _sanitize_tui_output(accumulated)
            return (
                False,
                f"OAuth login did not complete. Output: {summary if summary else '<empty>'}",
            )
        return True, ""
