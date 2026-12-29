"""ACP v1 stdio JSON-RPC client driving `agy acp --process-per-session`.

Responsibility:
    Spawns and communicates with `agy acp --process-per-session --agent ops`
    over newline-delimited JSON-RPC 2.0 on stdin/stdout:
    - Handshakes via `initialize` (`protocolVersion: 1`).
    - Resumes existing topic conversations via `session/resume` (falling back
      to `session/new` cleanly on `-32002` session not found).
    - Injects per-session loopback Streamable HTTP MCP server credentials.
    - Streams normalized `AcpTurnEvent`s (`session_started`, `thought`, `text`,
      `tool_call`, `tool_result`, `done`).
    - Supports native mid-turn steering (`steer_turn`), cancellation
      (`cancel_turn`), and `/btw` branching (`fork_side_question` via `session/fork`).
    - Retries transient `"Eligibility check failed: EOF"` with exponential backoff.

Invariants:
    - Zero `Any`/`object`, zero `# type: ignore`, zero `# noqa`.
    - Child subprocess always receives an explicit `env` mapping and is
      terminated cleanly in `finally` / `close()`.
    - Every JSON-RPC response/notification is validated strictly by type.

Dependencies:
    asyncio, dataclasses, json, os, collections.abc, typing,
    bot_core.domain.ops_enums, bot_core.domain.ops_ports,
    bot_core.infrastructure.mcp.http_server.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Final

from bot_core.domain.ops_enums import TurnStatus
from bot_core.domain.ops_ports import AcpTurnEvent, AcpUsageSnapshot, AcpWorkerSnapshot
from bot_core.infrastructure.mcp.http_server import (
    JsonObject,
    JsonValue,
    McpSessionBinding,
)

__all__: Final[tuple[str, ...]] = (
    "AcpClient",
    "AcpClientConfig",
    "AcpError",
)

_JSONRPC_VERSION: Final[str] = "2.0"
_ACP_PROTOCOL_VERSION: Final[int] = 1
_ERR_SESSION_NOT_FOUND: Final[int] = -32002
_TRANSIENT_EOF_MARKER: Final[str] = "eligibility check failed: eof"
_MAX_RETRY_ATTEMPTS: Final[int] = 3
_STOP_WAIT_SEC: Final[float] = 2.0


class AcpError(RuntimeError):
    """Structured JSON-RPC or transport error returned by `agy acp`."""

    def __init__(self, *, code: int, message: str) -> None:
        """Initializes error with JSON-RPC numeric code and message."""
        self.code = code
        self.detail = message
        super().__init__(f"ACP error ({code}): {message}")


@dataclass(frozen=True, slots=True)
class AcpClientConfig:
    """Configuration for spawning `agy acp --process-per-session`."""

    agent_name: str = "ops"
    infra_ssot_dir: str = "/var/lib/agy-agent/infra-ssot"
    command_prefix: tuple[str, ...] = ("agy", "acp")
    retry_base_delay_sec: float = 1.0
    extra_env: tuple[tuple[str, str], ...] = ()


class _ActiveSession:
    """Tracks one active ACP subprocess and session ID for a running topic turn."""

    __slots__ = ("account_slug", "model_slug", "next_id", "process", "session_id", "write_lock")

    def __init__(
        self,
        *,
        process: asyncio.subprocess.Process,
        model_slug: str | None = None,
        account_slug: str | None = None,
    ) -> None:
        self.process = process
        self.session_id: str | None = None
        self.model_slug = model_slug
        self.account_slug = account_slug
        self.next_id: int = 1
        self.write_lock = asyncio.Lock()

    def alloc_id(self) -> int:
        """Returns a monotonically increasing JSON-RPC request ID."""
        req_id = self.next_id
        self.next_id += 1
        return req_id

    async def send_json(self, payload: JsonObject) -> None:
        """Writes one newline-delimited JSON-RPC frame to subprocess stdin."""
        if self.process.stdin is None:
            msg = "ACP subprocess stdin is not available"
            raise RuntimeError(msg)
        line = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        async with self.write_lock:
            self.process.stdin.write(line)
            await self.process.stdin.drain()


def _parse_int(val: JsonValue, *, default: int = 0) -> int:
    """Safely extracts an integer from a JSON value."""
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return default


def _parse_str(val: JsonValue, *, default: str = "") -> str:
    """Safely extracts a string from a JSON value."""
    return val if isinstance(val, str) else default


def _extract_chunk_text(update: JsonObject) -> str:
    """Extracts text from an ACP `content` block (`{"type": "text", "text": ...}`)."""
    content = update.get("content")
    if isinstance(content, dict):
        return _parse_str(content.get("text"))
    if isinstance(content, str):
        return content
    return _parse_str(update.get("text"))


def _parse_usage_snapshot(result_obj: JsonObject) -> AcpUsageSnapshot | None:
    """Parses optional token usage metadata from an ACP `session/prompt` result."""
    usage = result_obj.get("usage")
    if not isinstance(usage, dict):
        return None
    context_tokens = _parse_int(usage.get("contextTokens"))
    if context_tokens == 0:
        context_tokens = _parse_int(usage.get("inputTokens"))
    return AcpUsageSnapshot(
        context_tokens=context_tokens,
        cumulative_input_tokens=_parse_int(usage.get("inputTokens")),
        cumulative_output_tokens=_parse_int(usage.get("outputTokens")),
        cumulative_cache_read_tokens=_parse_int(usage.get("cachedReadTokens")),
        model=_parse_str(usage.get("model"), default="unknown"),
        account_name=_parse_str(usage.get("accountName")) or None,
    )


def _notification_to_event(params: JsonObject) -> AcpTurnEvent | None:
    """Maps an ACP `session/update` notification payload into `AcpTurnEvent`."""
    update = params.get("update")
    if not isinstance(update, dict):
        return None
    kind = _parse_str(update.get("sessionUpdate"))
    if kind == "agent_thought_chunk":
        return AcpTurnEvent(kind="thought", text=_extract_chunk_text(update))
    if kind == "agent_message_chunk":
        return AcpTurnEvent(kind="text", text=_extract_chunk_text(update))
    if kind == "tool_call":
        return AcpTurnEvent(
            kind="tool_call",
            tool_call_id=_parse_str(update.get("toolCallId")) or None,
            tool_name=_parse_str(update.get("title")) or _parse_str(update.get("name")) or None,
            tool_summary=_parse_str(update.get("status")) or None,
        )
    if kind == "tool_call_update":
        status = _parse_str(update.get("status"))
        return AcpTurnEvent(
            kind="tool_result",
            text=_extract_chunk_text(update),
            tool_call_id=_parse_str(update.get("toolCallId")) or None,
            tool_name=_parse_str(update.get("title")) or None,
            tool_summary=status or None,
            is_error=status == "failed",
        )
    return None


def _is_transient_eof(exc: AcpError) -> bool:
    """Returns True if `exc` matches the known transient ACP eligibility EOF error."""
    return _TRANSIENT_EOF_MARKER in exc.detail.lower()


def _build_mcp_servers_param(binding: McpSessionBinding) -> list[JsonValue]:
    """Builds the ACP `mcpServers` list with per-session Bearer auth header."""
    headers: list[JsonValue] = [
        {"name": h["name"], "value": h["value"]} for h in binding.acp_headers()
    ]
    return [
        {
            "type": "http",
            "name": "agy-ops",
            "url": binding.url,
            "headers": headers,
        },
    ]


class AcpClient:
    """Drives `agy acp --process-per-session` subprocesses over stdio JSON-RPC."""

    def __init__(
        self,
        *,
        config: AcpClientConfig,
        bind_mcp: Callable[[int], McpSessionBinding],
        unbind_mcp: Callable[[str], None],
    ) -> None:
        """Initializes client with subprocess config and per-session MCP binder."""
        self._config = config
        self._bind_mcp = bind_mcp
        self._unbind_mcp = unbind_mcp
        self._active: dict[int, _ActiveSession] = {}

    def _build_command(
        self,
        *,
        model_slug: str | None = None,
        additional_dirs: tuple[str, ...] = (),
    ) -> tuple[str, ...]:
        """Assembles the exact argv for `agy acp --process-per-session`."""
        parts: list[str] = [
            *self._config.command_prefix,
            "--process-per-session",
            "--agent",
            self._config.agent_name,
            "--add-dir",
            self._config.infra_ssot_dir,
        ]
        for extra_dir in additional_dirs:
            parts.extend(["--add-dir", extra_dir])
        if model_slug is not None and model_slug.strip():
            parts.extend(["--model", model_slug.strip()])
        return tuple(parts)

    def _build_env(self, *, account_env: dict[str, str] | None = None) -> dict[str, str]:
        """Creates an explicit environment dictionary for the ACP child process."""
        env = dict(os.environ)
        if account_env is not None:
            env.update(account_env)
        for key, value in self._config.extra_env:
            env[key] = value
        return env

    async def _spawn_session(
        self,
        *,
        cwd_path: str,
        model_slug: str | None = None,
        account_env: dict[str, str] | None = None,
        account_slug: str | None = None,
        additional_dirs: tuple[str, ...] = (),
    ) -> _ActiveSession:
        """Spawns a fresh ACP subprocess and runs the `initialize` handshake."""
        cmd = self._build_command(model_slug=model_slug, additional_dirs=additional_dirs)
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd_path,
            env=self._build_env(account_env=account_env),
        )
        active = _ActiveSession(
            process=proc,
            model_slug=model_slug,
            account_slug=account_slug,
        )
        init_id = active.alloc_id()
        await active.send_json(
            {
                "jsonrpc": _JSONRPC_VERSION,
                "id": init_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": _ACP_PROTOCOL_VERSION,
                    "clientCapabilities": {},
                },
            },
        )
        await self._wait_response(active, expected_id=init_id)
        return active

    async def _read_frame(self, active: _ActiveSession) -> JsonObject:
        """Reads and parses one JSON-RPC line from subprocess stdout."""
        if active.process.stdout is None:
            msg = "ACP subprocess stdout is not available"
            raise RuntimeError(msg)
        while True:
            raw_line = await active.process.stdout.readline()
            if not raw_line:
                stderr_text = ""
                if active.process.stderr is not None:
                    err_bytes = await active.process.stderr.read()
                    stderr_text = err_bytes.decode("utf-8", errors="replace").strip()
                detail = stderr_text if stderr_text else "Eligibility check failed: EOF"
                raise AcpError(code=-1, message=detail)
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            parsed: JsonValue = json.loads(text)
            if isinstance(parsed, dict):
                return parsed

    async def _wait_response(
        self,
        active: _ActiveSession,
        *,
        expected_id: int,
    ) -> JsonObject:
        """Reads frames until the JSON-RPC response for `expected_id` arrives."""
        while True:
            frame = await self._read_frame(active)
            if frame.get("id") != expected_id:
                continue
            err = frame.get("error")
            if isinstance(err, dict):
                raise AcpError(
                    code=_parse_int(err.get("code"), default=-1),
                    message=_parse_str(err.get("message"), default="Unknown ACP error"),
                )
            res = frame.get("result")
            if isinstance(res, dict):
                return res
            return {}

    async def _open_or_resume(
        self,
        active: _ActiveSession,
        *,
        conversation_id: str | None,
        cwd_path: str,
        binding: McpSessionBinding,
    ) -> str:
        """Opens a new ACP session or resumes `conversation_id` (with -32002 fallback)."""
        mcp_servers = _build_mcp_servers_param(binding)
        if conversation_id is not None:
            resume_id = active.alloc_id()
            await active.send_json(
                {
                    "jsonrpc": _JSONRPC_VERSION,
                    "id": resume_id,
                    "method": "session/resume",
                    "params": {
                        "sessionId": conversation_id,
                        "cwd": cwd_path,
                        "mcpServers": mcp_servers,
                    },
                },
            )
            try:
                res = await self._wait_response(active, expected_id=resume_id)
                resolved = _parse_str(res.get("sessionId"), default=conversation_id)
                active.session_id = resolved
                return resolved
            except AcpError as exc:
                if exc.code != _ERR_SESSION_NOT_FOUND:
                    raise

        new_id = active.alloc_id()
        await active.send_json(
            {
                "jsonrpc": _JSONRPC_VERSION,
                "id": new_id,
                "method": "session/new",
                "params": {
                    "cwd": cwd_path,
                    "mcpServers": mcp_servers,
                },
            },
        )
        res = await self._wait_response(active, expected_id=new_id)
        session_id = _parse_str(res.get("sessionId"))
        if not session_id:
            msg = "ACP session/new returned empty sessionId"
            raise AcpError(code=-1, message=msg)
        active.session_id = session_id
        return session_id

    async def _terminate_session(self, active: _ActiveSession) -> None:
        """Gracefully terminates an ACP child subprocess."""
        proc = active.process
        if proc.returncode is not None:
            return
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=_STOP_WAIT_SEC)
        except TimeoutError:
            proc.kill()
            await proc.wait()

    async def _run_turn_once(
        self,
        *,
        topic_id: int,
        conversation_id: str | None,
        prompt: str,
        cwd_path: str,
        attachments: tuple[str, ...],
        model_slug: str | None = None,
        account_env: dict[str, str] | None = None,
        account_slug: str | None = None,
        additional_dirs: tuple[str, ...] = (),
    ) -> AsyncIterator[AcpTurnEvent]:
        """Executes a single ACP turn attempt and yields normalized streaming events."""
        binding = self._bind_mcp(topic_id)
        active: _ActiveSession | None = None
        try:
            active = await self._spawn_session(
                cwd_path=cwd_path,
                model_slug=model_slug,
                account_env=account_env,
                account_slug=account_slug,
                additional_dirs=additional_dirs,
            )
            self._active[topic_id] = active
            session_id = await self._open_or_resume(
                active,
                conversation_id=conversation_id,
                cwd_path=cwd_path,
                binding=binding,
            )
            yield AcpTurnEvent(kind="session_started", text=session_id)

            prompt_blocks: list[JsonValue] = [{"type": "text", "text": prompt}]
            for file_path in attachments:
                prompt_blocks.append({"type": "resource_link", "uri": f"file://{file_path}"})

            prompt_id = active.alloc_id()
            await active.send_json(
                {
                    "jsonrpc": _JSONRPC_VERSION,
                    "id": prompt_id,
                    "method": "session/prompt",
                    "params": {
                        "sessionId": session_id,
                        "prompt": prompt_blocks,
                    },
                },
            )

            while True:
                frame = await self._read_frame(active)
                if frame.get("method") == "session/update":
                    params = frame.get("params")
                    if isinstance(params, dict):
                        event = _notification_to_event(params)
                        if event is not None:
                            yield event
                    continue

                if frame.get("id") != prompt_id:
                    continue

                err = frame.get("error")
                if isinstance(err, dict):
                    raise AcpError(
                        code=_parse_int(err.get("code"), default=-1),
                        message=_parse_str(err.get("message"), default="ACP prompt failed"),
                    )
                res_obj = frame.get("result")
                result_dict: JsonObject = res_obj if isinstance(res_obj, dict) else {}
                stop_reason = _parse_str(result_dict.get("stopReason"), default="end_turn")
                status = (
                    TurnStatus.CANCELLED
                    if stop_reason == "cancelled"
                    else TurnStatus.COMPLETED
                )
                yield AcpTurnEvent(
                    kind="done",
                    usage=_parse_usage_snapshot(result_dict),
                    terminal_status=status,
                )
                return
        finally:
            self._active.pop(topic_id, None)
            self._unbind_mcp(binding.token)
            if active is not None:
                await self._terminate_session(active)

    async def run_turn(
        self,
        *,
        topic_id: int,
        conversation_id: str | None,
        prompt: str,
        cwd_path: str,
        attachments: tuple[str, ...] = (),
        model_slug: str | None = None,
        account_env: dict[str, str] | None = None,
        account_slug: str | None = None,
        additional_dirs: tuple[str, ...] = (),
    ) -> AsyncIterator[AcpTurnEvent]:
        """Streams ACP turn events with exponential backoff on transient EOF errors."""
        for attempt in range(1, _MAX_RETRY_ATTEMPTS + 1):
            emitted_output = False
            try:
                async for event in self._run_turn_once(
                    topic_id=topic_id,
                    conversation_id=conversation_id,
                    prompt=prompt,
                    cwd_path=cwd_path,
                    attachments=attachments,
                    model_slug=model_slug,
                    account_env=account_env,
                    account_slug=account_slug,
                    additional_dirs=additional_dirs,
                ):
                    if event.kind not in ("session_started",):
                        emitted_output = True
                    yield event
                return
            except AcpError as exc:
                if (
                    not emitted_output
                    and _is_transient_eof(exc)
                    and attempt < _MAX_RETRY_ATTEMPTS
                ):
                    delay = self._config.retry_base_delay_sec * (2 ** (attempt - 1))
                    await asyncio.sleep(delay)
                    continue
                raise

    async def steer_turn(self, *, topic_id: int, text: str) -> None:
        """Sends a mid-turn `session/prompt` frame on the active ACP connection."""
        active = self._active.get(topic_id)
        if active is None or active.session_id is None:
            msg = f"No active ACP turn for topic {topic_id}"
            raise RuntimeError(msg)
        steer_id = active.alloc_id()
        await active.send_json(
            {
                "jsonrpc": _JSONRPC_VERSION,
                "id": steer_id,
                "method": "session/prompt",
                "params": {
                    "sessionId": active.session_id,
                    "prompt": [{"type": "text", "text": text}],
                },
            },
        )

    async def cancel_turn(self, *, topic_id: int) -> None:
        """Sends native ACP `session/cancel` notification for the active turn."""
        active = self._active.get(topic_id)
        if active is None or active.session_id is None:
            return
        await active.send_json(
            {
                "jsonrpc": _JSONRPC_VERSION,
                "method": "session/cancel",
                "params": {"sessionId": active.session_id},
            },
        )

    async def fork_side_question(
        self,
        *,
        topic_id: int,
        conversation_id: str,
        question: str,
        cwd_path: str = "/tmp",
    ) -> str:
        """Answers a `/btw` side question via native ACP `session/fork` without mutating main branch."""
        binding = self._bind_mcp(topic_id)
        active: _ActiveSession | None = None
        try:
            active = await self._spawn_session(cwd_path=cwd_path)
            fork_id = active.alloc_id()
            await active.send_json(
                {
                    "jsonrpc": _JSONRPC_VERSION,
                    "id": fork_id,
                    "method": "session/fork",
                    "params": {
                        "sessionId": conversation_id,
                        "cwd": cwd_path,
                        "mcpServers": _build_mcp_servers_param(binding),
                    },
                },
            )
            fork_res = await self._wait_response(active, expected_id=fork_id)
            forked_session_id = _parse_str(fork_res.get("sessionId"))
            if not forked_session_id:
                msg = "ACP session/fork returned empty sessionId"
                raise AcpError(code=-1, message=msg)

            prompt_id = active.alloc_id()
            await active.send_json(
                {
                    "jsonrpc": _JSONRPC_VERSION,
                    "id": prompt_id,
                    "method": "session/prompt",
                    "params": {
                        "sessionId": forked_session_id,
                        "prompt": [{"type": "text", "text": question}],
                    },
                },
            )

            chunks: list[str] = []
            while True:
                frame = await self._read_frame(active)
                if frame.get("method") == "session/update":
                    params = frame.get("params")
                    if isinstance(params, dict):
                        event = _notification_to_event(params)
                        if event is not None and event.kind == "text":
                            chunks.append(event.text)
                    continue
                if frame.get("id") == prompt_id:
                    err = frame.get("error")
                    if isinstance(err, dict):
                        raise AcpError(
                            code=_parse_int(err.get("code"), default=-1),
                            message=_parse_str(err.get("message"), default="Fork prompt failed"),
                        )
                    return "".join(chunks)
        finally:
            self._unbind_mcp(binding.token)
            if active is not None:
                await self._terminate_session(active)

    async def evict_topic(self, *, topic_id: int) -> None:
        """Terminates any active ACP subprocess bound to `topic_id`."""
        active = self._active.pop(topic_id, None)
        if active is not None:
            await self._terminate_session(active)

    def get_pool_snapshots(self) -> tuple[AcpWorkerSnapshot, ...]:
        """Returns read-only snapshots of all active ACP workers for the live dashboard."""
        return tuple(
            AcpWorkerSnapshot(
                topic_id=tid,
                is_active=active.process.returncode is None,
                model_slug=active.model_slug,
                account_slug=active.account_slug,
                session_id=active.session_id,
            )
            for tid, active in sorted(self._active.items())
        )

    async def close(self) -> None:
        """Terminates all active ACP subprocesses cleanly."""
        sessions = list(self._active.values())
        self._active.clear()
        for active in sessions:
            await self._terminate_session(active)
