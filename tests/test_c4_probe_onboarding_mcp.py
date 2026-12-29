"""Tests for C4: SSH probe parser, HostOnboardingService passports/index, and 13 MCP tools."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import aiohttp
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from bot_core.application.host_onboarding import HostOnboardingService
from bot_core.domain.base import Base
from bot_core.domain.ops_enums import HostArch, HostPrivilegeMode
from bot_core.domain.ops_ports import (
    BackgroundJobInfo,
    ExecRequest,
    ExecResult,
    FileEditResult,
    FileReadResult,
)
from bot_core.infrastructure.db.repos.ops_repos import HostRepository
from bot_core.infrastructure.mcp.http_server import (
    JsonObject,
    McpToolCallbacks,
    StreamableHttpMcpServer,
)
from bot_core.infrastructure.ssh.probe import (
    HostProbeResult,
    SshProbeTarget,
    parse_probe_stdout,
)


class _DummyExecutor:
    async def exec_command(self, request: ExecRequest) -> ExecResult:
        return ExecResult(
            host_alias=request.host_alias,
            exit_code=0,
            stdout="ok",
            stderr="",
            duration_sec=0.1,
            truncated=False,
            total_output_bytes=2,
        )

    async def read_file(
        self,
        *,
        host_alias: str,
        path: str,
        start_line: int | None = None,
        end_line: int | None = None,
        sudo: bool = False,
    ) -> FileReadResult:
        _ = (start_line, end_line, sudo)
        return FileReadResult(
            host_alias=host_alias,
            path=path,
            content="",
            start_line=1,
            end_line=1,
            total_lines=0,
            truncated=False,
        )

    async def edit_file(
        self,
        *,
        host_alias: str,
        path: str,
        old_text: str,
        new_text: str,
        sudo: bool = False,
    ) -> FileEditResult:
        _ = (old_text, new_text, sudo)
        return FileEditResult(
            host_alias=host_alias,
            path=path,
            unified_diff="",
            backup_path=None,
            bytes_written=0,
        )

    async def write_file(
        self,
        *,
        host_alias: str,
        path: str,
        content: str,
        mode: int | None = None,
        sudo: bool = False,
    ) -> FileEditResult:
        _ = (content, mode, sudo)
        return FileEditResult(
            host_alias=host_alias,
            path=path,
            unified_diff="",
            backup_path=None,
            bytes_written=0,
        )

    async def manage_job(
        self,
        *,
        action: str,
        topic_id: int,
        job_id: str | None = None,
        tail_lines: int = 100,
    ) -> tuple[BackgroundJobInfo, ...]:
        _ = (action, topic_id, job_id, tail_lines)
        return ()


def _write_pub_key(path: Path) -> None:
    path.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest agy@ct125\n", encoding="utf-8")


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _file_exists(path: Path) -> bool:
    return path.is_file()


def test_parse_probe_stdout_extracts_capabilities_and_telemetry() -> None:
    raw = (
        "PRIV=sudo_nopasswd\n"
        "ARCH=x86_64\n"
        "OS=Debian GNU/Linux 13 (trixie)\n"
        "KERNEL=6.12.0\n"
        "HOSTNAME=cranberry.lan\n"
        "DOCKER=yes\n"
        "PROXMOX=yes\n"
    )
    res = parse_probe_stdout(alias="proxmox", stdout_text=raw)
    assert res.reachable is True
    assert res.auth_ok is True
    assert res.privilege_mode == HostPrivilegeMode.SUDO_NOPASSWD
    assert res.arch == HostArch.X86_64
    assert res.has_docker is True
    assert res.has_proxmox is True


@pytest.mark.asyncio
async def test_host_onboarding_passport_knowledge_and_delete(tmp_path: Path) -> None:
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

    pub_key_path = tmp_path / "id_ed25519.pub"
    await asyncio.to_thread(_write_pub_key, pub_key_path)

    async def fake_probe(target: SshProbeTarget, _env: dict[str, str]) -> HostProbeResult:
        return HostProbeResult(
            alias=target.alias,
            reachable=True,
            auth_ok=True,
            privilege_mode=HostPrivilegeMode.SUDO_NOPASSWD,
            arch=HostArch.X86_64,
            os_name="Debian 13",
            kernel="6.12",
            fqdn="cranberry",
            has_docker=False,
            has_proxmox=True,
            detail="OK",
        )

    async with factory() as session:
        repo = HostRepository(session)
        await repo.upsert_identity(
            name="homelab",
            username="macsurmak",
            private_key_path=str(tmp_path / "id_ed25519"),
            public_key="ssh-ed25519 AAAATEST",
        )
        svc = HostOnboardingService(
            host_repo=repo,
            infra_ssot_dir=tmp_path / "infra-ssot",
            ssh_public_key_path=pub_key_path,
            probe_runner=fake_probe,
        )

        pub = await svc.get_bot_ssh_public_key()
        assert pub.startswith("ssh-ed25519 ")

        receipt = await svc.register_host(
            alias="proxmox",
            hostname="192.168.10.30",
            identity_name="homelab",
            group_tag="infra",
            probe_env={"PATH": "/usr/bin"},
        )
        assert receipt.host.privilege_mode == HostPrivilegeMode.SUDO_NOPASSWD
        assert receipt.host.arch == HostArch.X86_64
        passport_txt = await asyncio.to_thread(_read_text, receipt.passport_path)
        assert "Debian 13" in passport_txt

        await svc.update_host_knowledge(
            alias="proxmox",
            section_markdown="- Use `sudo pct exec <ctid> -- <cmd>`.",
            mode="append",
        )
        updated_txt = await asyncio.to_thread(_read_text, receipt.passport_path)
        assert "sudo pct exec" in updated_txt

        # Re-registering preserves AI Operational Notes!
        await svc.register_host(
            alias="proxmox",
            hostname="192.168.10.30",
            identity_name="homelab",
            group_tag="infra",
            probe_env={"PATH": "/usr/bin"},
        )
        preserved_txt = await asyncio.to_thread(_read_text, receipt.passport_path)
        assert "sudo pct exec" in preserved_txt

        index_txt = await asyncio.to_thread(
            _read_text,
            tmp_path / "infra-ssot" / "hosts" / "_index.md",
        )
        assert "`proxmox`" in index_txt

        deleted = await svc.delete_host("proxmox")
        assert deleted is True
        assert await asyncio.to_thread(_file_exists, receipt.passport_path) is False

    await engine.dispose()


@pytest.mark.asyncio
async def test_mcp_server_exposes_all_13_tools_and_dispatches_c4_callbacks() -> None:
    async def _get_pub_key() -> str:
        return "ssh-ed25519 AAAATEST"

    async def _update_knowledge(alias: str, md: str, mode: str) -> JsonObject:
        return {"alias": alias, "mode": mode, "len": len(md)}

    server = StreamableHttpMcpServer(
        executor=_DummyExecutor(),
        callbacks=McpToolCallbacks(
            get_bot_ssh_public_key=_get_pub_key,
            update_host_knowledge=_update_knowledge,
        ),
        port=0,
    )
    await server.start()
    try:
        binding = server.register_session(topic_id=77)
        headers = {"Authorization": f"Bearer {binding.token}"}
        async with aiohttp.ClientSession() as client:
            async with client.post(
                binding.url,
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            ) as resp:
                body = await resp.json()
                tool_names = [t["name"] for t in body["result"]["tools"]]
                assert len(tool_names) == 13
                assert "register_remote_host" in tool_names
                assert "get_bot_ssh_public_key" in tool_names
                assert "update_host_knowledge" in tool_names
                assert "create_workspace_topic" in tool_names

            async with client.post(
                binding.url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "get_bot_ssh_public_key", "arguments": {}},
                },
            ) as resp:
                body = await resp.json()
                assert body["result"]["content"][0]["text"] == "ssh-ed25519 AAAATEST"

            async with client.post(
                binding.url,
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "update_host_knowledge",
                        "arguments": {
                            "alias": "proxmox",
                            "section_markdown": "note",
                        },
                    },
                },
            ) as resp:
                body = await resp.json()
                parsed = json.loads(body["result"]["content"][0]["text"])
                assert parsed == {"alias": "proxmox", "mode": "append", "len": 4}
    finally:
        await server.stop()
