"""In-process Streamable HTTP MCP server for `agy acp --process-per-session`.

Responsibility:
    Runs an `aiohttp.web` server bound strictly to loopback (`127.0.0.1`) that
    exposes the 8 typed ops tools (`exec`, `read_file`, `edit_file`,
    `write_file`, `task_manage`, `send_file`, `rename_topic`,
    `manage_automation`) over MCP Streamable HTTP JSON-RPC 2.0.

Invariants:
    - Bound exclusively to `127.0.0.1` (never exposed to LAN).
    - Every `POST /mcp` request MUST present a valid per-session Bearer token
      verified with constant-time `hmac.compare_digest`.
    - `topic_id` is derived strictly from the authenticated session token,
      never trusted from LLM tool arguments.
    - Zero `Any`/`object`; uses PEP 695 recursive `JsonValue` types.

Dependencies:
    dataclasses, hmac, json, secrets, collections.abc, typing, aiohttp.web,
    bot_core.domain.ops_ports.
"""

from __future__ import annotations

import hmac
import json
import secrets
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final

from aiohttp import web

from bot_core.domain.ops_ports import ExecRequest, RemoteExecutorPort

__all__: Final[tuple[str, ...]] = (
    "JsonObject",
    "JsonValue",
    "McpSessionBinding",
    "McpToolCallbacks",
    "StreamableHttpMcpServer",
)

type JsonValue = str | int | float | bool | list[JsonValue] | dict[str, JsonValue] | None
type JsonObject = dict[str, JsonValue]

_MCP_PROTOCOL_VERSION: Final[str] = "2025-03-26"
_SERVER_NAME: Final[str] = "agy-ops-mcp"
_SERVER_VERSION: Final[str] = "2.0.0"
_JSONRPC_VERSION: Final[str] = "2.0"
_ERR_PARSE: Final[int] = -32700
_ERR_INVALID_REQ: Final[int] = -32600
_ERR_METHOD_NOT_FOUND: Final[int] = -32601
_ERR_INVALID_PARAMS: Final[int] = -32602


@dataclass(frozen=True, slots=True)
class McpSessionBinding:
    """Per-session loopback MCP endpoint and Bearer token for one ACP session."""

    topic_id: int
    token: str
    url: str

    def acp_headers(self) -> list[dict[str, str]]:
        """Returns ACP `mcpServers[].headers` list with Authorization Bearer header."""
        return [{"name": "Authorization", "value": f"Bearer {self.token}"}]


@dataclass(frozen=True, slots=True)
class McpToolCallbacks:
    """Optional Telegram/automation/host tool callbacks injected into the MCP server."""

    send_file: Callable[[int, str, str | None], Awaitable[str]] | None = None
    send_remote_file: Callable[[int, str, str, str | None], Awaitable[str]] | None = None
    rename_topic: Callable[[int, str, str | None], Awaitable[str]] | None = None
    manage_automation: Callable[[int, JsonObject], Awaitable[JsonObject]] | None = None
    register_remote_host: Callable[[int, JsonObject], Awaitable[JsonObject]] | None = None
    delete_remote_host: Callable[[int, str], Awaitable[JsonObject]] | None = None
    get_bot_ssh_public_key: Callable[[], Awaitable[str]] | None = None
    update_host_knowledge: Callable[[str, str, str], Awaitable[JsonObject]] | None = None
    create_workspace_topic: Callable[[int, JsonObject], Awaitable[JsonObject]] | None = None


def _tool_definitions() -> list[JsonValue]:
    """Returns MCP `tools/list` schema descriptors for all 8 ops tools."""
    return [
        {
            "name": "exec",
            "description": "Execute a non-interactive bash command on a managed host via SSH.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Managed host alias."},
                    "command": {"type": "string", "description": "Shell command to run."},
                    "sudo": {"type": "boolean", "default": False},
                    "timeout_sec": {"type": "integer", "default": 10},
                    "cwd": {"type": "string"},
                    "script_stdin": {"type": "string"},
                },
                "required": ["host", "command"],
            },
        },
        {
            "name": "read_file",
            "description": "Read a remote file (or line range) via SFTP or sudo.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                    "sudo": {"type": "boolean", "default": False},
                },
                "required": ["host", "path"],
            },
        },
        {
            "name": "edit_file",
            "description": "Replace a unique exact match in a remote file atomically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "path": {"type": "string"},
                    "old_text": {"type": "string"},
                    "new_text": {"type": "string"},
                    "sudo": {"type": "boolean", "default": False},
                },
                "required": ["host", "path", "old_text", "new_text"],
            },
        },
        {
            "name": "write_file",
            "description": "Write a remote file atomically via SFTP or sudo.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "mode": {"type": "integer"},
                    "sudo": {"type": "boolean", "default": False},
                },
                "required": ["host", "path", "content"],
            },
        },
        {
            "name": "task_manage",
            "description": "List, inspect, tail, wait on, or kill background remote jobs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "status", "tail", "wait", "kill"],
                    },
                    "job_id": {"type": "string"},
                    "tail_lines": {"type": "integer", "default": 100},
                },
                "required": ["action"],
            },
        },
        {
            "name": "send_file",
            "description": "Send a local or remote (via SFTP when host is given) file to the current Telegram topic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "host": {"type": "string"},
                    "caption": {"type": "string"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "rename_topic",
            "description": "Rename the current Telegram forum topic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "emoji_id": {"type": "string"},
                },
                "required": ["title"],
            },
        },
        {
            "name": "manage_automation",
            "description": "Create, list, pause, resume, or delete zero-token sensors and timers.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "name": {"type": "string"},
                    "kind": {"type": "string"},
                    "host": {"type": "string"},
                    "command": {"type": "string"},
                    "schedule": {"type": "string"},
                    "wake_prompt": {"type": "string"},
                },
                "required": ["action"],
            },
        },
        {
            "name": "register_remote_host",
            "description": "Register or update a managed SSH host, probe its capabilities, and generate its passport.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "alias": {"type": "string"},
                    "hostname": {"type": "string"},
                    "port": {"type": "integer", "default": 22},
                    "identity_name": {"type": "string"},
                    "jump_host_alias": {"type": "string"},
                    "group_tag": {"type": "string", "default": "default"},
                },
                "required": ["alias", "hostname", "identity_name"],
            },
        },
        {
            "name": "delete_remote_host",
            "description": "Delete a managed SSH host and remove its infrastructure passport.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "alias": {"type": "string"},
                },
                "required": ["alias"],
            },
        },
        {
            "name": "get_bot_ssh_public_key",
            "description": "Return the bot's SSH public key (id_ed25519.pub) for onboarding new servers.",
            "inputSchema": {
                "type": "object",
                "properties": {},
            },
        },
        {
            "name": "update_host_knowledge",
            "description": "Append or replace AI Operational Notes in a host's infra-<alias>.md passport.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "alias": {"type": "string"},
                    "section_markdown": {"type": "string"},
                    "mode": {"type": "string", "enum": ["append", "replace"], "default": "append"},
                },
                "required": ["alias", "section_markdown"],
            },
        },
        {
            "name": "create_workspace_topic",
            "description": "Create a new Telegram Forum workspace topic.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "workspace_path": {"type": "string"},
                    "kind": {"type": "string"},
                },
                "required": ["title"],
            },
        },
    ]


def _req_str(args: JsonObject, key: str) -> str:
    """Extracts a required non-empty string argument or raises ValueError."""
    val = args.get(key)
    if not isinstance(val, str) or not val:
        msg = f"Missing or invalid string parameter '{key}'"
        raise ValueError(msg)
    return val


def _opt_str(args: JsonObject, key: str) -> str | None:
    """Extracts an optional string argument or raises ValueError on wrong type."""
    val = args.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        msg = f"Parameter '{key}' must be a string"
        raise ValueError(msg)
    return val


def _opt_int(args: JsonObject, key: str) -> int | None:
    """Extracts an optional integer argument (rejecting bools)."""
    val = args.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int):
        msg = f"Parameter '{key}' must be an integer"
        raise ValueError(msg)
    return val


def _opt_bool(args: JsonObject, key: str, *, default: bool = False) -> bool:
    """Extracts an optional boolean argument."""
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        msg = f"Parameter '{key}' must be a boolean"
        raise ValueError(msg)
    return val


def _jsonrpc_ok(req_id: JsonValue, result: JsonValue) -> web.Response:
    """Builds a JSON-RPC 2.0 success response."""
    payload: JsonObject = {"jsonrpc": _JSONRPC_VERSION, "id": req_id, "result": result}
    return web.json_response(payload)


def _jsonrpc_err(req_id: JsonValue, code: int, message: str) -> web.Response:
    """Builds a JSON-RPC 2.0 error response."""
    payload: JsonObject = {
        "jsonrpc": _JSONRPC_VERSION,
        "id": req_id,
        "error": {"code": code, "message": message},
    }
    return web.json_response(payload)


def _tool_text_result(payload: JsonValue, *, is_error: bool = False) -> JsonObject:
    """Formats a tool return value into MCP `tools/call` content envelope."""
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


class StreamableHttpMcpServer:
    """Loopback Streamable HTTP MCP server with per-session Bearer authentication."""

    def __init__(
        self,
        *,
        executor: RemoteExecutorPort,
        callbacks: McpToolCallbacks | None = None,
        host: str = "127.0.0.1",
        port: int = 8765,
    ) -> None:
        """Initializes server state without binding sockets until `start()` is called."""
        self._executor = executor
        self._callbacks = McpToolCallbacks() if callbacks is None else callbacks
        self._host = host
        self._port = port
        self._tokens: dict[str, int] = {}
        self._runner: web.AppRunner | None = None
        self._bound_port: int = port

    @property
    def url(self) -> str:
        """Returns the loopback `/mcp` endpoint URL for the running server."""
        return f"http://{self._host}:{self._bound_port}/mcp"

    def build_app(self) -> web.Application:
        """Creates the `aiohttp.web.Application` (also usable with `aiohttp.test_utils`)."""
        app = web.Application()
        app.router.add_post("/mcp", self._handle_mcp)
        return app

    async def start(self) -> None:
        """Starts the loopback HTTP listener and resolves ephemeral port if `port=0`."""
        app = self.build_app()
        runner = web.AppRunner(app)
        await runner.setup()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self._host, self._port))
        sock.listen(128)
        sock.setblocking(False)
        self._bound_port = int(sock.getsockname()[1])
        site = web.SockSite(runner, sock)
        await site.start()
        self._runner = runner

    async def stop(self) -> None:
        """Gracefully shuts down the HTTP server and clears active session tokens."""
        self._tokens.clear()
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None

    def register_session(self, *, topic_id: int) -> McpSessionBinding:
        """Mints a fresh high-entropy Bearer token bound to `topic_id`."""
        token = secrets.token_urlsafe(32)
        self._tokens[token] = topic_id
        return McpSessionBinding(topic_id=topic_id, token=token, url=self.url)

    def unregister_session(self, token: str) -> None:
        """Revokes a previously minted session Bearer token."""
        self._tokens.pop(token, None)

    def _authenticate(self, auth_header: str | None) -> int | None:
        """Validates `Authorization: Bearer <token>` in constant time and returns `topic_id`."""
        if auth_header is None or not auth_header.startswith("Bearer "):
            return None
        candidate = auth_header[7:]
        matched_topic: int | None = None
        for stored_token, topic_id in self._tokens.items():
            if hmac.compare_digest(candidate, stored_token):
                matched_topic = topic_id
        return matched_topic

    async def _handle_mcp(self, request: web.Request) -> web.Response:
        """Handles authenticated MCP Streamable HTTP JSON-RPC 2.0 POST requests."""
        topic_id = self._authenticate(request.headers.get("Authorization"))
        if topic_id is None:
            return web.json_response({"error": "Unauthorized"}, status=401)

        try:
            body_text = await request.text()
            raw_obj: JsonValue = json.loads(body_text)
        except json.JSONDecodeError:
            return _jsonrpc_err(None, _ERR_PARSE, "Invalid JSON payload")

        if not isinstance(raw_obj, dict):
            return _jsonrpc_err(None, _ERR_INVALID_REQ, "JSON-RPC payload must be an object")

        req_id = raw_obj.get("id")
        method = raw_obj.get("method")
        if not isinstance(method, str):
            return _jsonrpc_err(req_id, _ERR_INVALID_REQ, "Missing JSON-RPC method")

        return await self._route_method(
            method=method,
            req_id=req_id,
            topic_id=topic_id,
            params=raw_obj.get("params"),
        )

    async def _route_method(
        self,
        *,
        method: str,
        req_id: JsonValue,
        topic_id: int,
        params: JsonValue,
    ) -> web.Response:
        """Routes an authenticated JSON-RPC method to its MCP handler."""
        if method == "notifications/initialized":
            return web.Response(status=202)
        if method == "initialize":
            return _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": _MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": _SERVER_NAME, "version": _SERVER_VERSION},
                },
            )
        if method == "tools/list":
            return _jsonrpc_ok(req_id, {"tools": _tool_definitions()})
        if method == "tools/call":
            return await self._dispatch_tool_call(req_id=req_id, topic_id=topic_id, params=params)
        return _jsonrpc_err(req_id, _ERR_METHOD_NOT_FOUND, f"Unknown method: {method}")

    async def _dispatch_tool_call(
        self,
        *,
        req_id: JsonValue,
        topic_id: int,
        params: JsonValue,
    ) -> web.Response:
        """Validates `tools/call` params and invokes the target ops handler."""
        if not isinstance(params, dict):
            return _jsonrpc_err(req_id, _ERR_INVALID_PARAMS, "tools/call params must be an object")
        name = params.get("name")
        arguments = params.get("arguments")
        if not isinstance(name, str):
            return _jsonrpc_err(req_id, _ERR_INVALID_PARAMS, "Missing tool name")
        args: JsonObject = arguments if isinstance(arguments, dict) else {}

        try:
            result_data = await self._invoke_tool(name=name, topic_id=topic_id, args=args)
        except (ValueError, KeyError) as exc:
            return _jsonrpc_ok(
                req_id,
                _tool_text_result(f"Invalid argument or target: {exc}", is_error=True),
            )
        except PermissionError as exc:
            return _jsonrpc_ok(
                req_id,
                _tool_text_result(f"Permission denied: {exc}", is_error=True),
            )
        except (RuntimeError, OSError) as exc:
            return _jsonrpc_ok(
                req_id,
                _tool_text_result(f"Execution failed ({type(exc).__name__}): {exc}", is_error=True),
            )
        return _jsonrpc_ok(req_id, _tool_text_result(result_data, is_error=False))

    async def _invoke_tool(
        self,
        *,
        name: str,
        topic_id: int,
        args: JsonObject,
    ) -> JsonValue:
        """Routes a single validated tool call to `RemoteExecutorPort` or callbacks."""
        if name == "exec":
            timeout_val = _opt_int(args, "timeout_sec")
            res = await self._executor.exec_command(
                ExecRequest(
                    host_alias=_req_str(args, "host"),
                    command=_req_str(args, "command"),
                    topic_id=topic_id,
                    script_stdin=_opt_str(args, "script_stdin"),
                    sudo=_opt_bool(args, "sudo"),
                    timeout_sec=10 if timeout_val is None else timeout_val,
                    cwd=_opt_str(args, "cwd"),
                ),
            )
            return {
                "host": res.host_alias,
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "duration_sec": res.duration_sec,
                "truncated": res.truncated,
                "total_output_bytes": res.total_output_bytes,
                "background_job_id": res.background_job_id,
                "full_log_path": res.full_log_path,
            }

        if name == "read_file":
            read_res = await self._executor.read_file(
                host_alias=_req_str(args, "host"),
                path=_req_str(args, "path"),
                start_line=_opt_int(args, "start_line"),
                end_line=_opt_int(args, "end_line"),
                sudo=_opt_bool(args, "sudo"),
            )
            return {
                "host": read_res.host_alias,
                "path": read_res.path,
                "content": read_res.content,
                "start_line": read_res.start_line,
                "end_line": read_res.end_line,
                "total_lines": read_res.total_lines,
                "truncated": read_res.truncated,
            }

        if name == "edit_file":
            edit_res = await self._executor.edit_file(
                host_alias=_req_str(args, "host"),
                path=_req_str(args, "path"),
                old_text=_req_str(args, "old_text"),
                new_text=_req_str(args, "new_text"),
                sudo=_opt_bool(args, "sudo"),
            )
            return {
                "host": edit_res.host_alias,
                "path": edit_res.path,
                "unified_diff": edit_res.unified_diff,
                "bytes_written": edit_res.bytes_written,
            }

        if name == "write_file":
            write_res = await self._executor.write_file(
                host_alias=_req_str(args, "host"),
                path=_req_str(args, "path"),
                content=_req_str(args, "content"),
                mode=_opt_int(args, "mode"),
                sudo=_opt_bool(args, "sudo"),
            )
            return {
                "host": write_res.host_alias,
                "path": write_res.path,
                "unified_diff": write_res.unified_diff,
                "bytes_written": write_res.bytes_written,
            }

        if name == "task_manage":
            tail_val = _opt_int(args, "tail_lines")
            jobs = await self._executor.manage_job(
                action=_req_str(args, "action"),
                topic_id=topic_id,
                job_id=_opt_str(args, "job_id"),
                tail_lines=100 if tail_val is None else tail_val,
            )
            return [
                {
                    "job_id": j.job_id,
                    "host": j.host_alias,
                    "status": j.status.value,
                    "exit_code": j.exit_code,
                    "command_preview": j.command_preview,
                    "output_tail": j.output_tail,
                }
                for j in jobs
            ]

        return await self._invoke_callback_tool(name=name, topic_id=topic_id, args=args)

    async def _invoke_callback_tool(
        self,
        *,
        name: str,
        topic_id: int,
        args: JsonObject,
    ) -> JsonValue:
        """Dispatches Telegram/automation callback tools."""
        if name == "send_file":
            remote_host = _opt_str(args, "host")
            if remote_host is not None and remote_host.strip():
                if self._callbacks.send_remote_file is None:
                    msg = "send_remote_file callback is not configured"
                    raise RuntimeError(msg)
                return await self._callbacks.send_remote_file(
                    topic_id,
                    remote_host.strip(),
                    _req_str(args, "path"),
                    _opt_str(args, "caption"),
                )
            if self._callbacks.send_file is None:
                msg = "send_file callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.send_file(
                topic_id,
                _req_str(args, "path"),
                _opt_str(args, "caption"),
            )

        if name == "rename_topic":
            if self._callbacks.rename_topic is None:
                msg = "rename_topic callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.rename_topic(
                topic_id,
                _req_str(args, "title"),
                _opt_str(args, "emoji_id"),
            )

        if name == "manage_automation":
            if self._callbacks.manage_automation is None:
                msg = "manage_automation callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.manage_automation(topic_id, args)

        return await self._invoke_host_and_topic_tool(
            name=name,
            topic_id=topic_id,
            args=args,
        )

    async def _invoke_host_and_topic_tool(
        self,
        *,
        name: str,
        topic_id: int,
        args: JsonObject,
    ) -> JsonValue:
        """Dispatches host onboarding, SSH key, knowledge, and topic creation MCP tools."""
        if name == "register_remote_host":
            if self._callbacks.register_remote_host is None:
                msg = "register_remote_host callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.register_remote_host(topic_id, args)

        if name == "delete_remote_host":
            if self._callbacks.delete_remote_host is None:
                msg = "delete_remote_host callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.delete_remote_host(
                topic_id,
                _req_str(args, "alias"),
            )

        if name == "get_bot_ssh_public_key":
            if self._callbacks.get_bot_ssh_public_key is None:
                msg = "get_bot_ssh_public_key callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.get_bot_ssh_public_key()

        if name == "update_host_knowledge":
            if self._callbacks.update_host_knowledge is None:
                msg = "update_host_knowledge callback is not configured"
                raise RuntimeError(msg)
            mode = _opt_str(args, "mode")
            return await self._callbacks.update_host_knowledge(
                _req_str(args, "alias"),
                _req_str(args, "section_markdown"),
                mode if mode is not None else "append",
            )

        if name == "create_workspace_topic":
            if self._callbacks.create_workspace_topic is None:
                msg = "create_workspace_topic callback is not configured"
                raise RuntimeError(msg)
            return await self._callbacks.create_workspace_topic(topic_id, args)

        msg = f"Unknown ops tool: '{name}'"
        raise ValueError(msg)
