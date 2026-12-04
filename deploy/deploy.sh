#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."

SERVER="${MCP_SERVER:-162.55.51.87}"
SSH_KEY="${SSH_KEY_FILE:-$HOME/.ssh/hetzner_key}"
REMOTE_DIR="/opt/ipapi.is-mcp"

npm test

echo "[deploy] Syncing ipapi.is-mcp to root@$SERVER:$REMOTE_DIR"
rsync -az --delete \
  --exclude .git --exclude node_modules --exclude .DS_Store \
  -e "ssh -i $SSH_KEY" ./ "root@$SERVER:$REMOTE_DIR/"

echo "[deploy] Installing systemd unit and restarting ipapi-mcp"
ssh -i "$SSH_KEY" "root@$SERVER" "
  cp $REMOTE_DIR/deploy/ipapi-mcp.service /etc/systemd/system/ipapi-mcp.service
  systemctl daemon-reload
  systemctl enable ipapi-mcp >/dev/null 2>&1 || true
  systemctl restart ipapi-mcp
  sleep 1
  systemctl is-active --quiet ipapi-mcp
  curl -fsS http://127.0.0.1:3900/health
  echo
"
