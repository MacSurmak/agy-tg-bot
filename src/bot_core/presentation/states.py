"""Core and Ops Finite State Machine (FSM) state groups.

Responsibility:
    Defines strict `StatesGroup` definitions for multi-step flows:
    - `AdminBroadcastState`: media/text broadcast composition and confirmation.
    - `AdminUserSearchState`: searching users by Telegram ID, `@username`, or name.
    - `OpsPanelState`: Control Panel OAuth code, SSH identity, batch hosts, and sudo password input.
    - `OpsTopicState`: Workspace topic side-question (`/btw` replacement) input.

Invariants:
    - Every FSM flow is cleanly escapable via inline Cancel button (zero extra slash commands).

Dependencies:
    aiogram.fsm.state.
"""

from __future__ import annotations

from aiogram.fsm.state import State, StatesGroup


class AdminBroadcastState(StatesGroup):
    """Two-step FSM for composing and confirming an admin broadcast."""

    waiting_content = State()
    confirm = State()


class AdminUserSearchState(StatesGroup):
    """Single-step FSM for searching a user in the admin panel."""

    waiting_query = State()


class OpsPanelState(StatesGroup):
    """Button-first Control Panel interactive input states."""

    await_oauth_code = State()
    await_identity_input = State()
    await_batch_hosts_input = State()
    await_host_sudo_password = State()


class OpsTopicState(StatesGroup):
    """Button-first Workspace Topic interactive input states."""

    await_side_question = State()
