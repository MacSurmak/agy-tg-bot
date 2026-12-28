"""Pure helpers for safe non-interactive remote shell wrapping, output capping, and exact-match editing.

Responsibility:
    Provides deterministic, side-effect-free building blocks shared by the
    5 uniform host MCP tools (`exec`, `read_file`, `edit_file`, `write_file`,
    `task_manage`):
    - Non-interactive `bash -c` wrapper with `PAGER=cat`, `PSQL_PAGER=off`,
      `DEBIAN_FRONTEND=noninteractive`, `GIT_TERMINAL_PROMPT=0` (never `zsh -c`).
    - Exact-match in-memory file editing (`apply_exact_edit`) returning
      unified diff without running `python3 -c` or `sed -i` on remote hosts.
    - Deterministic byte-capped output capture (`cap_output`) replacing RTK.
    - Exact line-range slicing (`slice_lines`) for `read_file`.

Invariants:
    - 100% pure stdlib functions with zero network or filesystem side effects.
    - Exact-match fails fast on 0 matches or >1 matches (never guesses).

Dependencies:
    difflib, shlex, typing.
"""

from __future__ import annotations

import difflib
import shlex
from typing import Final

__all__: Final[tuple[str, ...]] = (
    "NON_INTERACTIVE_ENV_PREFIX",
    "FileEditError",
    "apply_exact_edit",
    "build_remote_bash_command",
    "cap_output",
    "slice_lines",
)

NON_INTERACTIVE_ENV_PREFIX: Final[str] = (
    "DEBIAN_FRONTEND=noninteractive "
    "GIT_TERMINAL_PROMPT=0 "
    "PAGER=cat "
    "GIT_PAGER=cat "
    "PSQL_PAGER=off "
    "PGCONNECT_TIMEOUT=10"
)


class FileEditError(ValueError):
    """Raised when `edit_file` cannot find a unique exact match."""


def build_remote_bash_command(
    *,
    command: str,
    cwd: str | None = None,
    sudo: bool = False,
) -> str:
    """Wraps a command in non-interactive `bash -c` (optionally via `sudo -S -p ''`)."""
    inner = command
    if cwd is not None:
        inner = f"cd {shlex.quote(cwd)} && {command}"

    bash_invocation = f"{NON_INTERACTIVE_ENV_PREFIX} bash -c {shlex.quote(inner)}"
    if sudo:
        return f"sudo -S -p '' env {bash_invocation}"
    return f"env {bash_invocation}"


def cap_output(
    text: str,
    *,
    max_bytes: int,
) -> tuple[str, bool, int]:
    """Deterministically caps UTF-8 output to `max_bytes`, keeping head and tail."""
    if max_bytes <= 0:
        msg = "max_bytes must be positive"
        raise ValueError(msg)
    raw = text.encode("utf-8", errors="replace")
    total_bytes = len(raw)
    if total_bytes <= max_bytes:
        return text, False, total_bytes

    head_budget = max_bytes // 2
    tail_budget = max_bytes - head_budget
    head = raw[:head_budget].decode("utf-8", errors="ignore")
    tail = raw[-tail_budget:].decode("utf-8", errors="ignore")
    omitted = total_bytes - max_bytes
    capped = f"{head}\n\n[... {omitted} bytes omitted; full output saved to log file ...]\n\n{tail}"
    return capped, True, total_bytes


def slice_lines(
    content: str,
    *,
    start_line: int | None = None,
    end_line: int | None = None,
    max_lines: int = 500,
) -> tuple[str, int, int, int, bool]:
    """Slices 1-indexed inclusive line range from `content` with deterministic bounds."""
    lines = content.splitlines(keepends=True)
    total_lines = len(lines)
    if total_lines == 0:
        return "", 1, 0, 0, False

    eff_start = 1 if start_line is None else max(1, start_line)
    eff_end = total_lines if end_line is None else min(total_lines, end_line)
    if eff_start > eff_end:
        return "", eff_start, eff_end, total_lines, False

    truncated = False
    if (eff_end - eff_start + 1) > max_lines:
        eff_end = eff_start + max_lines - 1
        truncated = True

    sliced = "".join(lines[eff_start - 1 : eff_end])
    return sliced, eff_start, eff_end, total_lines, truncated


def apply_exact_edit(
    *,
    original: str,
    old_text: str,
    new_text: str,
    path: str,
) -> tuple[str, str]:
    """Applies a unique exact-match replacement in memory and returns `(updated, unified_diff)`.

    Raises:
        FileEditError: If `old_text` is empty, missing, or matches more than once.
    """
    if not old_text:
        msg = f"old_text must not be empty when editing '{path}'"
        raise FileEditError(msg)

    occurrences = original.count(old_text)
    if occurrences == 0:
        msg = f"Exact match not found in '{path}'"
        raise FileEditError(msg)
    if occurrences > 1:
        msg = f"Expected 1 unique match in '{path}', found {occurrences}"
        raise FileEditError(msg)

    updated = original.replace(old_text, new_text, 1)
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        updated.splitlines(keepends=True),
        fromfile=f"a/{path}",
        tofile=f"b/{path}",
        n=3,
    )
    return updated, "".join(diff_lines)
