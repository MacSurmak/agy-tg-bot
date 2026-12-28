#!/usr/bin/env bash
set -euo pipefail

# Idempotent CT 116 cutover script: stops legacy antigravity_core, removes
# legacy tails (rtk, old SSH mux sockets, root-owned skill overrides), prepares
# the 2-user OS trust boundary (agy-bot + agy-agent), initializes infra-ssot git
# repo, runs Alembic migrations, and starts Docker Compose + agy-bot.service.

echo "=== 1. Stopping legacy antigravity_core processes ==="
systemctl stop antigravity-bot.service 2>/dev/null || true
systemctl disable antigravity-bot.service 2>/dev/null || true
pkill -f "antigravity_core.main" 2>/dev/null || true

echo "=== 2. Cleaning up legacy tails on CT 116 ==="
rm -rf /home/agy-agent/.ssh/sockets/* 2>/dev/null || true
rm -rf /home/agy-agent/profiles/*/rtk 2>/dev/null || true
rm -rf /home/agy-agent/inbox /home/agy-agent/remotes /home/agy-agent/workspaces 2>/dev/null || true
rm -f /home/agy-agent/.gemini/config/hooks.json /home/agy-agent/.gemini/config/mcp_config.json 2>/dev/null || true

echo "=== 3. Ensuring 2-process OS users and directory permissions ==="
id -u agy-bot >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin agy-bot
id -u agy-agent >/dev/null 2>&1 || useradd --system --create-home --shell /bin/bash agy-agent

mkdir -p /etc/agy-bot /var/lib/agy-bot /var/lib/agy-agent/topics /var/lib/agy-agent/infra-ssot/hosts /var/lib/agy-agent/infra-ssot/.agents/rules
mkdir -p /home/agy-agent/.gemini/config/agents /home/agy-agent/.gemini/config/skills

# agy-bot owns secrets & SSH keys; agy-agent has ZERO SSH keys
chown -R agy-bot:agy-bot /etc/agy-bot /var/lib/agy-bot
chmod 700 /etc/agy-bot /var/lib/agy-bot
rm -rf /home/agy-agent/.ssh

# agy-agent owns its native skills (no more root:0644 overwrite!)
chown -R agy-agent:agy-agent /home/agy-agent/.gemini/config/skills
install -m 0644 -o root -g agy-agent /opt/agy-bot-v2/deploy/agents/ops.md /home/agy-agent/.gemini/config/agents/ops.md

# infra-ssot local git repository
chown -R agy-bot:agy-agent /var/lib/agy-agent/infra-ssot /var/lib/agy-agent/topics
chmod 2775 /var/lib/agy-agent/infra-ssot /var/lib/agy-agent/infra-ssot/hosts /var/lib/agy-agent/topics
if [ ! -d /var/lib/agy-agent/infra-ssot/.git ]; then
  git -C /var/lib/agy-agent/infra-ssot init -b main
  git -C /var/lib/agy-agent/infra-ssot config user.name "agy-bot"
  git -C /var/lib/agy-agent/infra-ssot config user.email "agy-bot@homelab.local"
fi

echo "=== 4. Running Alembic migrations on PG 18 (CT 104) ==="
set -a
# shellcheck disable=SC1091
source /etc/agy-bot/agy-bot.env
set +a
/opt/agy-bot-v2/.venv/bin/alembic -c /opt/agy-bot-v2/alembic.ini upgrade head

echo "=== 5. Starting Local Telegram Bot API + Redis 8 + agy-bot.service ==="
docker compose -f /opt/agy-bot-v2/deploy/docker-compose.ct116.yml --env-file /etc/agy-bot/agy-bot.env up -d
install -m 0644 /opt/agy-bot-v2/deploy/systemd/agy-bot.service /etc/systemd/system/agy-bot.service
systemctl daemon-reload
systemctl enable --now agy-bot.service
systemctl status --no-pager agy-bot.service
