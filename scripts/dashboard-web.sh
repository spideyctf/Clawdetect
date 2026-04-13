#!/bin/bash
# ClawDetect - Web Dashboard Launcher
# Starts the read-only dashboard server with sane defaults.

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
SERVER_JS="$PROJECT_DIR/dashboard/server.js"

HOST="${DASHBOARD_HOST:-127.0.0.1}"
PORT="${DASHBOARD_PORT:-18800}"

if ! command -v node >/dev/null 2>&1; then
  echo "node is required to run the web dashboard."
  echo "Install Node.js then retry."
  exit 1
fi

if [ ! -f "$SERVER_JS" ]; then
  echo "Dashboard server not found: $SERVER_JS"
  exit 1
fi

echo "Starting OpenClaw Security Dashboard (read-only)..."
echo "URL: http://$HOST:$PORT"
DASHBOARD_HOST="$HOST" DASHBOARD_PORT="$PORT" node "$SERVER_JS"



