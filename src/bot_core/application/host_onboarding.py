"""Host onboarding, 0-token passport generation (`infra-<alias>.md`), and `_index.md` SSOT sync.

Responsibility:
    Manages the full lifecycle of remote host records and their read-only SSOT
    markdown passports under `<infra_ssot_dir>/hosts/`:
    - `register_host()`: upserts host in PostgreSQL, runs optional non-interactive
      SSH capability probe, updates `privilege_mode`/`arch`, writes `infra-<alias>.md`
      preserving any existing `## AI Operational Notes`, and refreshes `_index.md`.
    - `delete_host()`: deletes host from DB, removes `infra-<alias>.md`, refreshes `_index.md`.
    - `update_host_knowledge()`: atomically appends or replaces `## AI Operational Notes`
      in `infra-<alias>.md` without touching auto-generated telemetry.
    - `get_bot_ssh_public_key()`: reads the bot's public SSH key (`id_ed25519.pub`).
    - `sync_hosts_index()`: regenerates `_index.md` from all active hosts in PostgreSQL.

Invariants:
    - All filesystem writes run via `asyncio.to_thread` (zero event-loop blocking).
    - Zero `Any`/`object`, fail-fast on invalid alias or missing identity/public key.

Dependencies:
    asyncio, datetime, re, pathlib, collections.abc, typing,
    bot_core.domain.ops_enums, bot_core.domain.ops_models,
    bot_core.infrastructure.db.repos.ops_repos,
    bot_core.infrastructure.ssh.probe.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from bot_core.domain.ops_enums import SudoPolicy
from bot_core.domain.ops_models import Host
from bot_core.infrastructure.db.repos.ops_repos import HostRepository
from bot_core.infrastructure.ssh.probe import (
    HostProbeResult,
    SshProbeTarget,
    probe_single_host,
)

__all__: Final[tuple[str, ...]] = (
    "HostOnboardingResult",
    "HostOnboardingService",
)

_ALIAS_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_AI_NOTES_HEADING: Final[str] = "## AI Operational Notes"


@dataclass(frozen=True, slots=True)
class HostOnboardingResult:
    """Structured receipt returned after registering or updating a managed host."""

    host: Host
    passport_path: Path
    probe: HostProbeResult | None


def _validate_alias(alias: str) -> str:
    cleaned = alias.strip().lower()
    if not _ALIAS_RE.match(cleaned):
        msg = f"Invalid host alias '{alias}': expected lowercase [a-z0-9._-]"
        raise ValueError(msg)
    return cleaned


def _extract_existing_ai_notes(passport_path: Path) -> str:
    if not passport_path.is_file():
        return ""
    raw = passport_path.read_text(encoding="utf-8", errors="replace")
    idx = raw.find(_AI_NOTES_HEADING)
    if idx < 0:
        return ""
    return raw[idx + len(_AI_NOTES_HEADING) :].strip()


def _render_passport_markdown(
    *,
    host: Host,
    probe: HostProbeResult | None,
    ai_notes: str,
) -> str:
    now_iso = datetime.now(tz=UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines: list[str] = [
        f"# Host Passport: `{host.alias}`",
        "",
        "## Connection & Identity",
        f"- **Alias:** `{host.alias}`",
        f"- **Endpoint:** `{host.hostname}:{host.port}`",
        f"- **Group:** `{host.group_tag}`",
        f"- **Sudo Policy:** `{host.sudo_policy}`",
        f"- **Privilege Mode:** `{host.privilege_mode}`",
        f"- **Architecture:** `{host.arch}`",
        f"- **Last Synced:** `{now_iso}`",
        "",
    ]
    if probe is not None:
        lines.extend(
            [
                "## Auto-Probed Telemetry",
                f"- **Reachable:** `{'yes' if probe.reachable else 'no'}`",
                f"- **Auth OK:** `{'yes' if probe.auth_ok else 'no'}`",
                f"- **FQDN:** `{probe.fqdn}`",
                f"- **OS:** `{probe.os_name}`",
                f"- **Kernel:** `{probe.kernel}`",
                f"- **Docker:** `{'yes' if probe.has_docker else 'no'}`",
                f"- **Proxmox (`pct`):** `{'yes' if probe.has_proxmox else 'no'}`",
                f"- **Probe Detail:** `{probe.detail}`",
                "",
            ],
        )

    lines.append(_AI_NOTES_HEADING)
    lines.append("")
    if ai_notes.strip():
        lines.append(ai_notes.strip())
    else:
        lines.append("*(No operational notes recorded yet.)*")
    lines.append("")
    return "\n".join(lines)


def _write_passport_sync(
    *,
    passport_path: Path,
    host: Host,
    probe: HostProbeResult | None,
) -> None:
    passport_path.parent.mkdir(parents=True, exist_ok=True)
    existing_notes = _extract_existing_ai_notes(passport_path)
    content = _render_passport_markdown(host=host, probe=probe, ai_notes=existing_notes)
    passport_path.write_text(content, encoding="utf-8")


def _update_ai_notes_sync(
    *,
    passport_path: Path,
    host: Host,
    section_markdown: str,
    mode: str,
) -> str:
    passport_path.parent.mkdir(parents=True, exist_ok=True)
    existing_notes = _extract_existing_ai_notes(passport_path)
    if existing_notes == "*(No operational notes recorded yet.)*":
        existing_notes = ""

    addition = section_markdown.strip()
    if mode == "replace":
        merged_notes = addition
    elif existing_notes:
        merged_notes = f"{existing_notes}\n\n{addition}" if addition else existing_notes
    else:
        merged_notes = addition

    if passport_path.is_file():
        raw = passport_path.read_text(encoding="utf-8", errors="replace")
        idx = raw.find(_AI_NOTES_HEADING)
        if idx >= 0:
            header = raw[:idx].rstrip()
            updated = (
                f"{header}\n\n{_AI_NOTES_HEADING}\n\n"
                f"{merged_notes if merged_notes else '*(No operational notes recorded yet.)*'}\n"
            )
            passport_path.write_text(updated, encoding="utf-8")
            return merged_notes

    content = _render_passport_markdown(host=host, probe=None, ai_notes=merged_notes)
    passport_path.write_text(content, encoding="utf-8")
    return merged_notes


def _write_index_sync(*, hosts_dir: Path, hosts: tuple[Host, ...]) -> Path:
    hosts_dir.mkdir(parents=True, exist_ok=True)
    index_path = hosts_dir / "_index.md"
    lines: list[str] = [
        "# Managed Infrastructure Index",
        "",
    ]
    if not hosts:
        lines.append("*(No managed hosts registered yet.)*")
    else:
        lines.extend(
            [
                "| Alias | Endpoint | Group | Privilege | Arch | Passport |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ],
        )
        for host in hosts:
            lines.append(
                f"| `{host.alias}` | `{host.hostname}:{host.port}` | `{host.group_tag}` "
                f"| `{host.privilege_mode}` | `{host.arch}` "
                f"| `infra-{host.alias}.md` |",
            )
    lines.append("")
    index_path.write_text("\n".join(lines), encoding="utf-8")
    return index_path


def _delete_passport_sync(passport_path: Path) -> bool:
    if passport_path.is_file():
        passport_path.unlink()
        return True
    return False


def _read_public_key_sync(pub_key_path: Path) -> str:
    if not pub_key_path.is_file():
        msg = f"Bot SSH public key not found at {pub_key_path}"
        raise FileNotFoundError(msg)
    return pub_key_path.read_text(encoding="utf-8").strip()


class HostOnboardingService:
    """Orchestrates managed host registration, SSH probing, passport generation, and index sync."""

    def __init__(
        self,
        *,
        host_repo: HostRepository,
        infra_ssot_dir: Path,
        ssh_public_key_path: Path,
        probe_runner: Callable[[SshProbeTarget, dict[str, str]], Awaitable[HostProbeResult]]
        | None = None,
    ) -> None:
        """Initializes service with HostRepository, SSOT dir, public key path, and probe runner."""
        self._host_repo = host_repo
        self._hosts_dir = infra_ssot_dir / "hosts"
        self._ssh_public_key_path = ssh_public_key_path
        self._probe_runner = probe_runner

    def passport_path(self, alias: str) -> Path:
        """Returns the canonical `infra-<alias>.md` path for a host alias."""
        return self._hosts_dir / f"infra-{_validate_alias(alias)}.md"

    async def get_bot_ssh_public_key(self) -> str:
        """Reads and returns the bot's SSH public key (`id_ed25519.pub`)."""
        return await asyncio.to_thread(_read_public_key_sync, self._ssh_public_key_path)

    async def sync_hosts_index(self) -> Path:
        """Regenerates `<infra_ssot_dir>/hosts/_index.md` from all active DB hosts."""
        hosts = await self._host_repo.list_active()
        return await asyncio.to_thread(
            _write_index_sync,
            hosts_dir=self._hosts_dir,
            hosts=hosts,
        )

    async def register_host(
        self,
        *,
        alias: str,
        hostname: str,
        port: int = 22,
        identity_name: str,
        jump_host_alias: str | None = None,
        group_tag: str = "default",
        sudo_policy: SudoPolicy = SudoPolicy.ASK_WITH_TTL,
        probe_env: dict[str, str] | None = None,
    ) -> HostOnboardingResult:
        """Registers or updates a host, probes its capabilities, writes passport & index."""
        clean_alias = _validate_alias(alias)
        identity = await self._host_repo.get_identity_by_name(identity_name)
        if identity is None:
            msg = f"SSH identity '{identity_name}' not found"
            raise KeyError(msg)

        jump_host_id: int | None = None
        jump_spec: str | None = None
        if jump_host_alias is not None and jump_host_alias.strip():
            jump = await self._host_repo.get_by_alias(jump_host_alias.strip().lower())
            if jump is None:
                msg = f"Jump host '{jump_host_alias}' not found"
                raise KeyError(msg)
            jump_host_id = jump.id
            jump_spec = f"{identity.username}@{jump.hostname}:{jump.port}"

        ssh_user = identity.username if identity.username is not None else "root"
        p_path = self.passport_path(clean_alias)
        existing = await self._host_repo.get_by_alias(clean_alias)
        if existing is None:
            host = await self._host_repo.create_host(
                alias=clean_alias,
                hostname=hostname.strip(),
                port=port,
                username=ssh_user,
                identity_id=identity.id,
                proxy_jump_host_id=jump_host_id,
                group_tag=group_tag.strip() or "default",
                sudo_policy=sudo_policy,
                passport_path=str(p_path),
            )
        else:
            host = await self._host_repo.update_host(
                clean_alias,
                hostname=hostname.strip(),
                port=port,
                username=ssh_user,
                identity_id=identity.id,
                proxy_jump_host_id=jump_host_id,
                group_tag=group_tag.strip() or "default",
                passport_path=str(p_path),
            )

        probe_res: HostProbeResult | None = None
        if probe_env is not None:
            target = SshProbeTarget(
                alias=host.alias,
                hostname_or_ip=host.hostname,
                ssh_port=host.port,
                ssh_user=identity.username if identity.username is not None else "root",
                private_key_path=identity.private_key_path,
                jump_host=jump_spec,
            )
            if self._probe_runner is not None:
                probe_res = await self._probe_runner(target, probe_env)
            else:
                probe_res = await probe_single_host(target, env=probe_env)
            if probe_res.auth_ok:
                host = await self._host_repo.update_host_capabilities(
                    host.alias,
                    privilege_mode=probe_res.privilege_mode,
                    arch=probe_res.arch,
                )

        p_path = self.passport_path(host.alias)
        await asyncio.to_thread(
            _write_passport_sync,
            passport_path=p_path,
            host=host,
            probe=probe_res,
        )
        await self.sync_hosts_index()
        return HostOnboardingResult(host=host, passport_path=p_path, probe=probe_res)

    async def delete_host(self, alias: str) -> bool:
        """Deletes host from PostgreSQL, removes its passport file, and refreshes `_index.md`."""
        clean_alias = _validate_alias(alias)
        deleted = await self._host_repo.delete_host(clean_alias)
        await asyncio.to_thread(_delete_passport_sync, self.passport_path(clean_alias))
        await self.sync_hosts_index()
        return deleted

    async def update_host_knowledge(
        self,
        *,
        alias: str,
        section_markdown: str,
        mode: str = "append",
    ) -> Path:
        """Appends or replaces `## AI Operational Notes` in `infra-<alias>.md`."""
        if mode not in ("append", "replace"):
            msg = f"Unsupported knowledge update mode '{mode}'; expected 'append' or 'replace'"
            raise ValueError(msg)
        clean_alias = _validate_alias(alias)
        host = await self._host_repo.get_by_alias(clean_alias)
        if host is None:
            msg = f"Host '{clean_alias}' not found"
            raise KeyError(msg)
        p_path = self.passport_path(clean_alias)
        await asyncio.to_thread(
            _update_ai_notes_sync,
            passport_path=p_path,
            host=host,
            section_markdown=section_markdown,
            mode=mode,
        )
        return p_path
