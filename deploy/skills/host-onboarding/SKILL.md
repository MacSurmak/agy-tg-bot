---
name: host-onboarding
description: Onboard a new remote SSH host into Antigravity Ops, record its passport, and maintain durable AI operational notes.
---
# Host Onboarding Workflow

When asked to add or onboard a new server, LXC container, or VM:

1. **Retrieve bot SSH key (if needed):** Call `get_bot_ssh_public_key` so the operator can authorize the bot's key on the target host.
2. **Register host:** Call `register_remote_host` with `alias`, `hostname`, `port` (default 22), `identity_name`, optional `jump_host_alias` for internal LAN/cluster nodes, and `group_tag`.
3. **Verify & document invariants:** Run read-only probes via `exec`, then persist discovered service paths, Docker/Proxmox quirks, and safety rules using `update_host_knowledge` (`mode="append"` or `"replace"`).
4. **Decommission:** Call `delete_remote_host` when a host is permanently retired.
