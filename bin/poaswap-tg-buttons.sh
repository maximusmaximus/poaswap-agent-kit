#!/usr/bin/env bash
# poaswap-tg-buttons.sh — Quick wrapper for POASWAP-AGENT Telegram Kitchen Sink & contextual presets.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${POA_PYTHON:-python3}"
if [ -x "$HOME/.hermes/hermes-agent/venv/bin/python" ]; then
  PY="$HOME/.hermes/hermes-agent/venv/bin/python"
fi

PRESET="${1:-kitchen-sink}"
shift || true

exec "$PY" "$SCRIPT_DIR/poaswap_notify.py" buttons "$PRESET" "$@"
