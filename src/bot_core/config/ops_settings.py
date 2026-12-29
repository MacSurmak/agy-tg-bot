"""Strict Pydantic v2 configuration schema for Antigravity Ops runtime parameters.

Responsibility:
    Defines immutable validated configuration for the `agy acp` runner,
    Streamable HTTP MCP server, AsyncSSH pool, sudo TTL cache, and Homelab SSOT
    directory layout.

Invariants:
    - Frozen (`ConfigDict(frozen=True, extra="forbid")`).
    - Enforces `default_exec_timeout_sec <= max_exec_timeout_sec` fail-fast.
    - Zero secrets stored in YAML; SSH keys and sudo passwords live strictly in
      `/etc/agy-bot/` and Fernet-encrypted PG columns.

Dependencies:
    pydantic, typing.
"""

from __future__ import annotations

from typing import Final

from pydantic import BaseModel, ConfigDict, Field, model_validator

__all__: Final[tuple[str, ...]] = ("OpsSettings",)


class OpsSettings(BaseModel):
    """Non-secret runtime parameters for Antigravity Ops Core."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    agy_binary: str = Field(min_length=1)
    agent_user: str = Field(min_length=1)
    agent_name: str = Field(min_length=1)
    default_model: str = Field(min_length=1)
    infra_ssot_dir: str = Field(min_length=1)
    topics_root_dir: str = Field(min_length=1)
    mcp_bind_host: str = Field(min_length=1)
    mcp_bind_port: int = Field(ge=1, le=65535)
    default_exec_timeout_sec: int = Field(ge=1, le=60)
    max_exec_timeout_sec: int = Field(ge=5, le=120)
    max_output_bytes: int = Field(ge=4096, le=1_048_576)
    sudo_ttl_sec: int = Field(ge=60, le=3600)
    sudo_approval_wait_sec: int = Field(ge=15, le=300)
    ssh_idle_ttl_sec: int = Field(ge=30, le=3600)
    ssh_connect_timeout_sec: int = Field(ge=3, le=60)
    burst_debounce_sec: float = Field(ge=0.0, le=10.0)
    automation_max_errors: int = Field(ge=1, le=20)
    forum_chat_id: int | None = None

    @model_validator(mode="after")
    def _validate_timeout_bounds(self) -> OpsSettings:
        if self.default_exec_timeout_sec > self.max_exec_timeout_sec:
            msg = (
                f"default_exec_timeout_sec ({self.default_exec_timeout_sec}) "
                f"must not exceed max_exec_timeout_sec ({self.max_exec_timeout_sec})"
            )
            raise ValueError(msg)
        return self
