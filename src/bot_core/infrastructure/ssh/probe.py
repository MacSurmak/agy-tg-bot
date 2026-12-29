"""Non-interactive read-only SSH capability and telemetry probe for managed hosts.

Responsibility:
    Ports `ssh_probe.py` from old `agy-bot/infrastructure/remotes/ssh_probe.py`:
    - `probe_single_host()` detects reachability, SSH key auth, privilege mode
      (`root_direct`, `sudo_nopasswd`, `sudo_password`, `unprivileged_only`),
      CPU architecture (`x86_64`, `aarch64`, `unsupported`), and optional telemetry.
    - `probe_hosts_batch()` runs bounded-concurrency probes across a fleet.

Invariants:
    - Strictly `BatchMode=yes` (never blocks waiting for an interactive password).
    - Bounded subprocess timeouts with forced kill on expiry.
    - Explicit `env` passed to every subprocess; zero `Any`/`object`.

Dependencies:
    asyncio, dataclasses, typing, bot_core.domain.ops_enums.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from bot_core.domain.ops_enums import HostArch, HostPrivilegeMode

__all__: Final[tuple[str, ...]] = (
    "HostProbeResult",
    "SshProbeTarget",
    "parse_probe_stdout",
    "probe_hosts_batch",
    "probe_single_host",
)

_SSH_CONNECT_TIMEOUT_SEC: Final[int] = 5
_SSH_PROBE_EXEC_TIMEOUT_SEC: Final[float] = 12.0
_PROBE_SCRIPT: Final[str] = (
    'UID_VAL="$(id -u)"; '
    'ARCH_VAL="$(uname -m)"; '
    'OS_VAL="$(. /etc/os-release 2>/dev/null && printf "%s" "$PRETTY_NAME" || uname -s)"; '
    'KERN_VAL="$(uname -r)"; '
    'HOST_VAL="$(hostname -f 2>/dev/null || hostname)"; '
    'if [ "$UID_VAL" = "0" ]; then PRIV="root_direct"; '
    'elif command -v sudo >/dev/null 2>&1; then '
    '  if sudo -n true >/dev/null 2>&1; then PRIV="sudo_nopasswd"; else PRIV="sudo_password"; fi; '
    'else PRIV="unprivileged_only"; fi; '
    'DOCKER_VAL="no"; command -v docker >/dev/null 2>&1 && DOCKER_VAL="yes"; '
    'PVE_VAL="no"; command -v pct >/dev/null 2>&1 && PVE_VAL="yes"; '
    'printf "PRIV=%s\\nARCH=%s\\nOS=%s\\nKERNEL=%s\\nHOSTNAME=%s\\nDOCKER=%s\\nPROXMOX=%s\\n" '
    '"$PRIV" "$ARCH_VAL" "$OS_VAL" "$KERN_VAL" "$HOST_VAL" "$DOCKER_VAL" "$PVE_VAL"'
)


@dataclass(frozen=True, slots=True)
class SshProbeTarget:
    """Immutable target descriptor for non-interactive SSH probing."""

    alias: str
    hostname_or_ip: str
    ssh_port: int
    ssh_user: str
    private_key_path: str
    jump_host: str | None = None


@dataclass(frozen=True, slots=True)
class HostProbeResult:
    """Structured receipt returned by a single non-interactive SSH probe."""

    alias: str
    reachable: bool
    auth_ok: bool
    privilege_mode: HostPrivilegeMode
    arch: HostArch
    os_name: str
    kernel: str
    fqdn: str
    has_docker: bool
    has_proxmox: bool
    detail: str


def _parse_arch(raw_arch: str) -> HostArch:
    cleaned = raw_arch.strip().lower()
    if cleaned in ("x86_64", "amd64"):
        return HostArch.X86_64
    if cleaned in ("aarch64", "arm64"):
        return HostArch.AARCH64
    return HostArch.UNSUPPORTED


def _parse_privilege(raw_priv: str) -> HostPrivilegeMode:
    cleaned = raw_priv.strip().lower()
    if cleaned == HostPrivilegeMode.ROOT_DIRECT.value:
        return HostPrivilegeMode.ROOT_DIRECT
    if cleaned == HostPrivilegeMode.SUDO_NOPASSWD.value:
        return HostPrivilegeMode.SUDO_NOPASSWD
    if cleaned == HostPrivilegeMode.SUDO_PASSWORD.value:
        return HostPrivilegeMode.SUDO_PASSWORD
    return HostPrivilegeMode.UNPRIVILEGED_ONLY


def parse_probe_stdout(*, alias: str, stdout_text: str) -> HostProbeResult:
    """Parses key=value stdout lines emitted by `_PROBE_SCRIPT` into `HostProbeResult`."""
    kv: dict[str, str] = {}
    for line in stdout_text.splitlines():
        if "=" in line:
            key, val = line.split("=", 1)
            kv[key.strip()] = val.strip()

    return HostProbeResult(
        alias=alias,
        reachable=True,
        auth_ok=True,
        privilege_mode=_parse_privilege(kv.get("PRIV", "unprivileged_only")),
        arch=_parse_arch(kv.get("ARCH", "unsupported")),
        os_name=kv.get("OS", "unknown"),
        kernel=kv.get("KERNEL", "unknown"),
        fqdn=kv.get("HOSTNAME", alias),
        has_docker=kv.get("DOCKER", "no").lower() == "yes",
        has_proxmox=kv.get("PROXMOX", "no").lower() == "yes",
        detail="OK",
    )


def _build_ssh_base_cmd(target: SshProbeTarget) -> list[str]:
    cmd: list[str] = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={_SSH_CONNECT_TIMEOUT_SEC}",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "IdentitiesOnly=yes",
        "-i",
        target.private_key_path,
        "-p",
        str(target.ssh_port),
    ]
    if target.jump_host is not None and target.jump_host.strip():
        cmd.extend(["-J", target.jump_host.strip()])
    cmd.append(f"{target.ssh_user}@{target.hostname_or_ip}")
    return cmd


async def probe_single_host(
    target: SshProbeTarget,
    *,
    env: dict[str, str],
    timeout_sec: float = _SSH_PROBE_EXEC_TIMEOUT_SEC,
) -> HostProbeResult:
    """Executes one non-interactive SSH capability probe without password prompts."""
    cmd = [*_build_ssh_base_cmd(target), _PROBE_SCRIPT]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout_sec,
        )
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        msg = f"SSH probe timed out for {target.alias}"
        raise TimeoutError(msg) from exc

    stdout_txt = stdout_b.decode("utf-8", errors="replace").strip()
    stderr_txt = stderr_b.decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        auth_denied = "permission denied" in stderr_txt.lower()
        return HostProbeResult(
            alias=target.alias,
            reachable=auth_denied,
            auth_ok=False,
            privilege_mode=HostPrivilegeMode.UNPRIVILEGED_ONLY,
            arch=HostArch.UNSUPPORTED,
            os_name="unknown",
            kernel="unknown",
            fqdn=target.alias,
            has_docker=False,
            has_proxmox=False,
            detail=stderr_txt[:220] if stderr_txt else f"SSH exit {proc.returncode}",
        )

    return parse_probe_stdout(alias=target.alias, stdout_text=stdout_txt)


async def probe_hosts_batch(
    targets: Sequence[SshProbeTarget],
    *,
    env: dict[str, str],
    max_concurrency: int = 8,
) -> tuple[HostProbeResult, ...]:
    """Probes multiple remote hosts concurrently with bounded semaphore parallelism."""
    sem = asyncio.Semaphore(max(1, max_concurrency))

    async def _bounded_probe(target: SshProbeTarget) -> HostProbeResult:
        async with sem:
            return await probe_single_host(target, env=env)

    results = await asyncio.gather(*(_bounded_probe(target) for target in targets))
    return tuple(results)
