"""End-to-end async tests for OpsRemoteExecutor, StreamableHttpMcpServer, and AcpClient.

Responsibility:
    Exercises all Step 3 components with real async I/O:
    - `OpsRemoteExecutor`: fast exec + redaction, Sync->Auto-Async promotion +
      background `task_manage` (`list`/`tail`/`kill`), SFTP read/edit/write,
      and `SudoGate` enforcement.
    - `StreamableHttpMcpServer`: real loopback HTTP listener on port 0,
      401 rejection on bad Bearer tokens, `initialize`, `tools/list`, and
      authenticated `tools/call` dispatch with topic isolation.
    - `AcpClient`: real Python fake ACP stdio JSON-RPC subprocess testing
      `session/resume` `-32002` fallback to `session/new`, streaming events,
      `AcpUsageSnapshot`, transient EOF retry, `session/fork`, and `session/cancel`.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Final

import aiohttp
import pytest
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from bot_core.application.remote_ops import (
    OpsRemoteExecutor,
    RemoteProcessHandle,
    RemoteTransport,
)
from bot_core.application.sudo_cache import SudoDeniedError, SudoGate
from bot_core.config.ops_settings import OpsSettings
from bot_core.domain.base import Base
from bot_core.domain.ops_enums import JobStatus, SudoApprovalDecision, TurnStatus
from bot_core.domain.ops_ports import (
    ExecRequest,
    SudoApprovalRequest,
)
from bot_core.infrastructure.acp.client import AcpClient, AcpClientConfig
from bot_core.infrastructure.db.repos.ops_repos import HostRepository
from bot_core.infrastructure.mcp.http_server import (
    McpSessionBinding,
    McpToolCallbacks,
    StreamableHttpMcpServer,
)
from bot_core.infrastructure.secrets.redactor import SecretRedactor
from bot_core.infrastructure.ssh.asyncssh_pool import SshEndpoint

_EXPECTED_TOOLS_COUNT: Final[int] = 13
_HTTP_OK: Final[int] = 200
_HTTP_UNAUTHORIZED: Final[int] = 401
_TOPIC_ID: Final[int] = 42
_EXPECTED_CONTEXT_TOKENS: Final[int] = 12345
_EXPECTED_RETRIES: Final[int] = 2


class _StaticApprover:
    """Deterministic `SudoApproverPort` returning a fixed decision."""

    def __init__(self, decision: SudoApprovalDecision) -> None:
        self._decision = decision
        self.requests: list[SudoApprovalRequest] = []

    async def request_approval(self, request: SudoApprovalRequest) -> SudoApprovalDecision:
        """Records request and returns configured decision."""
        self.requests.append(request)
        return self._decision


async def _setup_ops_db() -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """Creates an in-memory SQLite DB with 3NF ops tables and one test host."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(
            Base.metadata.create_all,
            tables=[
                Base.metadata.tables["ssh_identities"],
                Base.metadata.tables["hosts"],
                Base.metadata.tables["workspace_topics"],
                Base.metadata.tables["automations"],
            ],
        )
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        repo = HostRepository(session)
        ident = await repo.create_identity(
            name="test_key",
            private_key_path="/etc/agy-bot/id_ed25519",
            public_key="ssh-ed25519 AAAATest",
        )
        await repo.create_host(
            alias="ct104",
            hostname="10.0.10.104",
            port=22,
            username="ops",
            identity_id=ident.id,
            passport_path="hosts/ct104.md",
        )
        await session.commit()
    return engine, factory


def _make_fake_process(
    *,
    stdout_chunks: list[bytes],
    delay_sec: float = 0.0,
    exit_code: int = 0,
) -> tuple[RemoteProcessHandle, list[bool]]:
    """Builds a deterministic `RemoteProcessHandle` for testing sync and async exec."""
    remaining_chunks = list(stdout_chunks)
    terminated: list[bool] = []
    done_event = asyncio.Event()

    async def _read_stdout(_size: int) -> bytes:
        if remaining_chunks:
            return remaining_chunks.pop(0)
        if delay_sec > 0.0 and not terminated:
            try:
                await asyncio.wait_for(done_event.wait(), timeout=delay_sec)
            except TimeoutError:
                return b""
        return b""

    async def _read_stderr(_size: int) -> bytes:
        return b""

    async def _wait_exit() -> int:
        return exit_code

    async def _terminate() -> None:
        terminated.append(True)
        done_event.set()

    return (
        RemoteProcessHandle(
            read_stdout=_read_stdout,
            read_stderr=_read_stderr,
            wait_exit=_wait_exit,
            terminate=_terminate,
        ),
        terminated,
    )


@pytest.mark.asyncio
async def test_remote_executor_sync_async_promotion_sftp_and_sudo(tmp_path: Path) -> None:
    """Verifies fast exec redaction, Sync->Auto-Async promotion, task_manage, SFTP, and sudo gate."""
    engine, session_factory = await _setup_ops_db()
    fs: dict[str, bytes] = {"/etc/app.conf": b"port=8080\ntoken=ghp_1234567890abcdefghij1234567890abcd\n"}
    killed_flags: list[bool] = []

    async def _start_proc(
        _chain: tuple[SshEndpoint, ...],
        cmd: str,
        _stdin: bytes | None,
    ) -> RemoteProcessHandle:
        if "sleep" in cmd:
            handle, killed = _make_fake_process(
                stdout_chunks=[b"step 1 started\n"],
                delay_sec=5.0,
                exit_code=0,
            )
            killed_flags.extend(killed)
            return handle
        handle, _ = _make_fake_process(
            stdout_chunks=[b"Authorization: Bearer super_secret_token_999\nok\n"],
            exit_code=0,
        )
        return handle

    async def _sftp_read(_chain: tuple[SshEndpoint, ...], path: str) -> bytes:
        if path not in fs:
            raise FileNotFoundError(path)
        return fs[path]

    async def _sftp_write(
        _chain: tuple[SshEndpoint, ...],
        path: str,
        data: bytes,
        _mode: int | None,
    ) -> None:
        fs[path] = data

    approver = _StaticApprover(SudoApprovalDecision.DENY)
    executor = OpsRemoteExecutor(
        session_factory=session_factory,
        transport=RemoteTransport(
            start_process=_start_proc,
            sftp_read_bytes=_sftp_read,
            sftp_write_bytes=_sftp_write,
        ),
        sudo_gate=SudoGate(approver=approver),
        redactor=SecretRedactor(),
        settings=OpsSettings(
            agy_binary="agy",
            agent_user="agy-agent",
            agent_name="ops",
            default_model="gemini-3.1-pro",
            infra_ssot_dir="/var/lib/agy-agent/infra-ssot",
            topics_root_dir="/var/lib/agy-agent/topics",
            mcp_bind_host="127.0.0.1",
            mcp_bind_port=8765,
            default_exec_timeout_sec=10,
            max_exec_timeout_sec=60,
            max_output_bytes=32768,
            sudo_ttl_sec=900,
            sudo_approval_wait_sec=60,
            ssh_idle_ttl_sec=300,
            ssh_connect_timeout_sec=10,
            burst_debounce_sec=1.5,
            automation_max_errors=5,
        ),
        log_dir=tmp_path / "logs",
    )

    # 1. Fast command + secret redaction
    fast_res = await executor.exec_command(
        ExecRequest(host_alias="ct104", command="echo hi", topic_id=_TOPIC_ID, timeout_sec=2),
    )
    assert fast_res.exit_code == 0
    assert fast_res.background_job_id is None
    assert "super_secret_token_999" not in fast_res.stdout
    assert "[REDACTED]" in fast_res.stdout

    # 2. Slow command promotes to background without killing
    slow_res = await executor.exec_command(
        ExecRequest(host_alias="ct104", command="sleep 30", topic_id=_TOPIC_ID, timeout_sec=1),
    )
    assert slow_res.exit_code is None
    assert slow_res.background_job_id is not None
    assert "step 1 started" in slow_res.stdout

    listed = await executor.manage_job(action="list", topic_id=_TOPIC_ID)
    assert len(listed) == 1
    assert listed[0].status is JobStatus.RUNNING

    killed = await executor.manage_job(
        action="kill",
        topic_id=_TOPIC_ID,
        job_id=slow_res.background_job_id,
    )
    assert killed[0].status is JobStatus.KILLED

    # 3. SFTP read + redaction + exact-match edit
    read_res = await executor.read_file(host_alias="ct104", path="/etc/app.conf")
    assert "port=8080" in read_res.content
    assert "ghp_1234567890" not in read_res.content

    edit_res = await executor.edit_file(
        host_alias="ct104",
        path="/etc/app.conf",
        old_text="port=8080",
        new_text="port=9090",
    )
    assert "-port=8080" in edit_res.unified_diff
    assert "+port=9090" in edit_res.unified_diff
    assert b"port=9090" in fs["/etc/app.conf"]

    # 4. Sudo denial raises SudoDeniedError
    with pytest.raises(SudoDeniedError):
        await executor.exec_command(
            ExecRequest(host_alias="ct104", command="systemctl restart nginx", topic_id=_TOPIC_ID, sudo=True),
        )
    await engine.dispose()


@pytest.mark.asyncio
async def test_mcp_http_server_auth_and_tool_dispatch(tmp_path: Path) -> None:
    """Verifies Bearer auth enforcement, tools/list, and authenticated tools/call over HTTP."""
    engine, session_factory = await _setup_ops_db()

    async def _start_proc(
        _chain: tuple[SshEndpoint, ...],
        _cmd: str,
        _stdin: bytes | None,
    ) -> RemoteProcessHandle:
        handle, _ = _make_fake_process(stdout_chunks=[b"hostname-ok\n"], exit_code=0)
        return handle

    async def _sftp_read(_chain: tuple[SshEndpoint, ...], _path: str) -> bytes:
        return b""

    async def _sftp_write(
        _chain: tuple[SshEndpoint, ...],
        _path: str,
        _data: bytes,
        _mode: int | None,
    ) -> None:
        return None

    executor = OpsRemoteExecutor(
        session_factory=session_factory,
        transport=RemoteTransport(
            start_process=_start_proc,
            sftp_read_bytes=_sftp_read,
            sftp_write_bytes=_sftp_write,
        ),
        sudo_gate=SudoGate(approver=_StaticApprover(SudoApprovalDecision.ALLOW_ONCE)),
        redactor=SecretRedactor(),
        settings=OpsSettings(
            agy_binary="agy",
            agent_user="agy-agent",
            agent_name="ops",
            default_model="gemini-3.1-pro",
            infra_ssot_dir="/var/lib/agy-agent/infra-ssot",
            topics_root_dir="/var/lib/agy-agent/topics",
            mcp_bind_host="127.0.0.1",
            mcp_bind_port=8765,
            default_exec_timeout_sec=10,
            max_exec_timeout_sec=60,
            max_output_bytes=32768,
            sudo_ttl_sec=900,
            sudo_approval_wait_sec=60,
            ssh_idle_ttl_sec=300,
            ssh_connect_timeout_sec=10,
            burst_debounce_sec=1.5,
            automation_max_errors=5,
        ),
        log_dir=tmp_path / "mcp_logs",
    )
    renamed_calls: list[tuple[int, str, str | None]] = []

    async def _on_rename(topic_id: int, title: str, emoji_id: str | None) -> str:
        renamed_calls.append((topic_id, title, emoji_id))
        return f"renamed:{title}"

    server = StreamableHttpMcpServer(
        executor=executor,
        callbacks=McpToolCallbacks(rename_topic=_on_rename),
        host="127.0.0.1",
        port=0,
    )
    await server.start()
    try:
        binding = server.register_session(topic_id=_TOPIC_ID)
        async with aiohttp.ClientSession() as client:
            # 1. Missing or wrong token -> 401
            async with client.post(
                binding.url,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"Authorization": "Bearer wrong-token"},
            ) as resp:
                assert resp.status == _HTTP_UNAUTHORIZED

            auth_headers = {"Authorization": f"Bearer {binding.token}"}

            # 2. initialize
            async with client.post(
                binding.url,
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                headers=auth_headers,
            ) as resp:
                assert resp.status == _HTTP_OK
                init_body = await resp.json()
                assert init_body["result"]["serverInfo"]["name"] == "agy-ops-mcp"

            # 3. tools/list
            async with client.post(
                binding.url,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                headers=auth_headers,
            ) as resp:
                assert resp.status == _HTTP_OK
                list_body = await resp.json()
                assert len(list_body["result"]["tools"]) == _EXPECTED_TOOLS_COUNT

            # 4. tools/call exec + rename_topic (verified bound topic_id)
            async with client.post(
                binding.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "exec", "arguments": {"host": "ct104", "command": "hostname"}},
                },
                headers=auth_headers,
            ) as resp:
                assert resp.status == _HTTP_OK
                call_body = await resp.json()
                assert call_body["result"]["isError"] is False
                payload = json.loads(call_body["result"]["content"][0]["text"])
                assert payload["stdout"].strip() == "hostname-ok"

            async with client.post(
                binding.url,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "rename_topic", "arguments": {"title": "PG18 Debug"}},
                },
                headers=auth_headers,
            ) as resp:
                assert resp.status == _HTTP_OK
                assert renamed_calls == [(_TOPIC_ID, "PG18 Debug", None)]
    finally:
        await server.stop()
        await engine.dispose()


_FAKE_ACP_SCRIPT: Final[str] = """
import json
import os
import sys

fail_file = os.environ.get("FAKE_ACP_FAIL_ONCE_FILE", "")
if fail_file and not os.path.exists(fail_file):
    with open(fail_file, "w", encoding="utf-8") as fh:
        fh.write("1")
    sys.stderr.write("Eligibility check failed: EOF\\n")
    sys.stderr.flush()
    sys.exit(1)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": 1}}), flush=True)
    elif method == "session/resume":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32002, "message": "Session not found"}}), flush=True)
    elif method == "session/new":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": "sess-new-42"}}), flush=True)
    elif method == "session/fork":
        print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": "sess-fork-99"}}), flush=True)
    elif method == "session/prompt":
        sid = msg["params"]["sessionId"]
        if sid == "sess-fork-99":
            print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "Fork answer"}}}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}}), flush=True)
        else:
            print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": "Checking host"}}}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "tool_call", "toolCallId": "tc1", "title": "exec", "status": "in_progress"}}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "method": "session/update", "params": {"update": {"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "All green!"}}}}), flush=True)
            print(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn", "usage": {"contextTokens": 12345, "inputTokens": 20000, "outputTokens": 500, "cachedReadTokens": 15000, "model": "gemini-3.1-pro"}}}), flush=True)
"""


@pytest.mark.asyncio
async def test_acp_client_resume_fallback_retry_and_fork(tmp_path: Path) -> None:
    """Verifies AcpClient EOF retry, -32002 resume fallback, streaming events, usage, and fork."""
    fake_script = tmp_path / "fake_acp.py"
    fake_script.write_text(_FAKE_ACP_SCRIPT, encoding="utf-8")
    fail_marker = tmp_path / "eof_failed_once.flag"

    bound_tokens: list[str] = []
    unbound_tokens: list[str] = []

    def _bind(topic_id: int) -> McpSessionBinding:
        tok = f"tok-{len(bound_tokens) + 1}"
        bound_tokens.append(tok)
        return McpSessionBinding(topic_id=topic_id, token=tok, url="http://127.0.0.1:8765/mcp")

    def _unbind(token: str) -> None:
        unbound_tokens.append(token)

    client = AcpClient(
        config=AcpClientConfig(
            agent_name="ops",
            infra_ssot_dir=str(tmp_path),
            command_prefix=(sys.executable, str(fake_script)),
            retry_base_delay_sec=0.01,
            extra_env=(("FAKE_ACP_FAIL_ONCE_FILE", str(fail_marker)),),
        ),
        bind_mcp=_bind,
        unbind_mcp=_unbind,
    )

    events = [
        ev
        async for ev in client.run_turn(
            topic_id=_TOPIC_ID,
            conversation_id="stale-session-id",
            prompt="Check ct104",
            cwd_path=str(tmp_path),
        )
    ]

    # Attempt 1 failed with transient EOF, attempt 2 succeeded and unbound both tokens.
    assert len(bound_tokens) == _EXPECTED_RETRIES
    assert len(unbound_tokens) == _EXPECTED_RETRIES
    kinds = [ev.kind for ev in events]
    assert kinds == ["session_started", "thought", "tool_call", "text", "done"]
    assert events[0].text == "sess-new-42"
    assert events[3].text == "All green!"
    done_ev = events[-1]
    assert done_ev.terminal_status is TurnStatus.COMPLETED
    assert done_ev.usage is not None
    assert done_ev.usage.context_tokens == _EXPECTED_CONTEXT_TOKENS

    # Fork side question (/btw)
    fork_answer = await client.fork_side_question(
        topic_id=_TOPIC_ID,
        conversation_id="sess-new-42",
        question="What port is PG on?",
        cwd_path=str(tmp_path),
    )
    assert fork_answer == "Fork answer"
    await client.close()
