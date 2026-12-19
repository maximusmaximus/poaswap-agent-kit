#!/usr/bin/env bash
# poaswap_autoupdate.sh — Self-verifying, rollback-safe Continuous Deployment runner for POASWAP-AGENT Kit.
#
# Pulls origin/main, validates shell syntax, Python compilation, full unit tests, and zero-leak
# secret scan (rolling back cleanly if anything fails), re-renders portable SOUL.md + skills +
# inline plugin + systemd units, restarts hermes-gateway whenever Python modules/plugins/config
# change, verifies live post-activation health (rolling back if unhealthy), and records structured
# deploy telemetry in ~/.poaswap/last_deploy.json.
#
# Usage:
#   poaswap_autoupdate.sh [--force-sync] [--no-notify]

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE_NAME="${POA_PROFILE_NAME:-poaswap}"
PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"
STATE_DIR="${POASWAP_HOME:-$HOME/.poaswap}"
LOG_FILE="$STATE_DIR/autoupdate.log"
LOCK_FILE="$STATE_DIR/.autoupdate.lock"
DEPLOY_STATE="$STATE_DIR/last_deploy.json"
PY_BIN="${POA_PYTHON:-}"
if [ -z "$PY_BIN" ]; then
  if [ -x "$HOME/.hermes/hermes-agent/venv/bin/python" ]; then
    PY_BIN="$HOME/.hermes/hermes-agent/venv/bin/python"
  elif [ -x "$REPO_DIR/.venv/bin/python" ]; then
    PY_BIN="$REPO_DIR/.venv/bin/python"
  else
    PY_BIN="$(command -v python3)"
  fi
fi

FORCE_SYNC=0
NO_NOTIFY=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --force-sync) FORCE_SYNC=1; shift ;;
    --no-notify) NO_NOTIFY=1; shift ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK_FILE"
  if ! flock -n 9; then
    echo "Auto-update already running; skipping."
    exit 0
  fi
fi

# Bounded log rotation: keep last 1000 lines when log exceeds 2000 lines
if [ -f "$LOG_FILE" ] && [ "$(wc -l < "$LOG_FILE" 2>/dev/null || echo 0)" -gt 2000 ]; then
  tail -n 1000 "$LOG_FILE" > "${LOG_FILE}.tmp" && mv "${LOG_FILE}.tmp" "$LOG_FILE"
fi

log() {
  local ts
  ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "[$ts] $*" | tee -a "$LOG_FILE"
}

notify_tg() {
  local preset="$1"
  local text="$2"
  if [ "$NO_NOTIFY" -eq 1 ]; then
    return 0
  fi
  "$PY_BIN" "$REPO_DIR/bin/poaswap_notify.py" buttons "$preset" --text "$text" >/dev/null 2>&1 || true
}

render_profile_config() {
  local chat_id cid_eff
  chat_id="$(grep -E '^TELEGRAM_HOME_CHANNEL=' "$PROFILE_DIR/.env" 2>/dev/null | head -n1 | cut -d= -f2- || echo '')"
  cid_eff="${chat_id:-REPLACE_ME_TELEGRAM_CHAT_ID}"
  "$PY_BIN" - "$REPO_DIR/config/config.template.yaml" "$PROFILE_DIR/config.yaml" "$cid_eff" "$REPO_DIR" << 'PYEOF'
import sys, pathlib
src, dst, cid, repo_dir = sys.argv[1:5]
txt = pathlib.Path(src).read_text(encoding="utf-8").replace("__TELEGRAM_CHAT_ID__", cid).replace("__REPO_DIR__", repo_dir)
pathlib.Path(dst).write_text(txt, encoding="utf-8", newline="\n")
PYEOF
  chmod 600 "$PROFILE_DIR/config.yaml"
}

validate_checkout() {
  local f
  for f in "$REPO_DIR"/bin/*.sh; do
    [ -f "$f" ] || continue
    bash -n "$f" >/tmp/poaswap_autoupdate_lint.out 2>&1 || return 1
  done
  local py_targets=("$REPO_DIR"/bin/*.py "$REPO_DIR"/tests/*.py)
  if [ -f "$REPO_DIR/hermes_plugin/poaswap-inline/__init__.py" ]; then
    py_targets+=("$REPO_DIR/hermes_plugin/poaswap-inline/__init__.py")
  fi
  "$PY_BIN" -m py_compile "${py_targets[@]}" >/tmp/poaswap_autoupdate_compile.out 2>&1 || return 1
  "$PY_BIN" -m unittest discover -s "$REPO_DIR/tests" >/tmp/poaswap_autoupdate_test.out 2>&1 || return 1
  "$PY_BIN" "$REPO_DIR/tests/secret_scan.py" "$REPO_DIR" >/tmp/poaswap_autoupdate_scan.out 2>&1 || return 1
  return 0
}

post_activate_health_check() {
  local gw_restarted="$1"
  if [ "$gw_restarted" = "yes" ] && command -v systemctl >/dev/null 2>&1; then
    local i
    local active=0
    for i in $(seq 1 15); do
      if systemctl --user is-active --quiet hermes-gateway.service; then
        active=1
        break
      fi
      sleep 1
    done
    if [ "$active" -ne 1 ]; then
      return 1
    fi
  fi
  if [ -d "$PROFILE_DIR" ]; then
    test -f "$PROFILE_DIR/SOUL.md" || return 1
    test -L "$PROFILE_DIR/plugins/poaswap-inline" || return 1
    grep -q "poaswap-inline" "$PROFILE_DIR/config.yaml" || return 1
  fi
  "$PY_BIN" "$REPO_DIR/bin/poaswap_wallet.py" list >/dev/null 2>&1 || return 1
  "$PY_BIN" "$REPO_DIR/bin/poaswap_cli.py" status --card >/dev/null 2>&1 || return 1
  "$PY_BIN" "$REPO_DIR/bin/poaswap_keys.py" checkpoint-health >/dev/null 2>&1 || return 1
  return 0
}

rollback_to_prev() {
  local reason="$1"
  log "ERROR: $reason — rolling back to $PREV_SHORT!"
  git -C "$REPO_DIR" reset --hard --quiet "$PREV_SHA"
  chmod +x "$REPO_DIR"/bin/*.sh "$REPO_DIR"/bin/*.py || true
  if [ -d "$PROFILE_DIR" ]; then
    bash "$REPO_DIR/bin/poaswap_agent_setup.sh" --update-soul >/dev/null 2>&1 || true
    if [ -f "$REPO_DIR/config/config.template.yaml" ]; then
      render_profile_config >/dev/null 2>&1 || true
    fi
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl --user is-enabled hermes-gateway.service >/dev/null 2>&1; then
    systemctl --user restart hermes-gateway.service >/dev/null 2>&1 || true
  fi
  notify_tg "kitchen-sink" "❌ POASWAP-AGENT Auto-Update Rolled Back\n• Commit $REMOTE_SHORT failed: $reason\n• Safely rolled back to $PREV_SHORT."
}

if ! git -C "$REPO_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  log "ERROR: $REPO_DIR is not a git repository."
  exit 2
fi

PREV_SHA="$(git -C "$REPO_DIR" rev-parse HEAD)"
PREV_SHORT="$(git -C "$REPO_DIR" rev-parse --short HEAD)"

if ! git -C "$REPO_DIR" fetch --quiet origin main; then
  log "WARN: git fetch origin main failed (offline or remote unreachable)."
  exit 0
fi

REMOTE_SHA="$(git -C "$REPO_DIR" rev-parse origin/main)"
REMOTE_SHORT="$(git -C "$REPO_DIR" rev-parse --short origin/main)"

if [ "$PREV_SHA" = "$REMOTE_SHA" ] && [ "$FORCE_SYNC" -eq 0 ]; then
  log "Up-to-date at $PREV_SHORT."
  exit 0
fi

if [ "$PREV_SHA" != "$REMOTE_SHA" ]; then
  if [ -n "$(git -C "$REPO_DIR" status --porcelain --untracked-files=no)" ]; then
    log "ERROR: Local tracked modifications block auto-update ($PREV_SHORT -> $REMOTE_SHORT)."
    notify_tg "kitchen-sink" "⚠️ POASWAP-AGENT Auto-Update Paused\n• Tracked local edits blocked ff-only pull to $REMOTE_SHORT.\n• No files were overwritten."
    exit 2
  fi

  log "Pulling origin/main ($PREV_SHORT -> $REMOTE_SHORT)..."
  if ! git -C "$REPO_DIR" pull --ff-only --quiet origin main; then
    log "ERROR: git pull --ff-only failed ($PREV_SHORT -> $REMOTE_SHORT)."
    notify_tg "kitchen-sink" "⚠️ POASWAP-AGENT Auto-Update Failed\n• Fast-forward pull to $REMOTE_SHORT failed; stayed on $PREV_SHORT."
    exit 2
  fi
fi

# Pre-activation safety gate: bash -n, py_compile (including inline plugin), full unittest, and secret scan
log "Validating shell lint, py_compile, unit tests & secret scan at $REMOTE_SHORT..."
if ! validate_checkout; then
  log "ERROR: Pre-activation validation FAILED at $REMOTE_SHORT — rolling back to $PREV_SHORT!"
  git -C "$REPO_DIR" reset --hard --quiet "$PREV_SHA"
  notify_tg "kitchen-sink" "❌ POASWAP-AGENT Auto-Update Rolled Back\n• Commit $REMOTE_SHORT failed pre-activation lint/tests/secret scan.\n• Safely rolled back to $PREV_SHORT."
  exit 2
fi

CHANGED_FILES=""
if [ "$PREV_SHA" != "$REMOTE_SHA" ]; then
  CHANGED_FILES="$(git -C "$REPO_DIR" diff --name-only "$PREV_SHA" HEAD || true)"
fi

chmod +x "$REPO_DIR"/bin/*.sh "$REPO_DIR"/bin/*.py
mkdir -p "$STATE_DIR/crypto-wallets" "$STATE_DIR/wallets" "$STATE_DIR/hosted" "$STATE_DIR/journal/native" "$STATE_DIR/plans" "$STATE_DIR/cache" "$STATE_DIR/venice_keys" "$STATE_DIR/upstream"
chmod 700 "$STATE_DIR/crypto-wallets" "$STATE_DIR/wallets" "$STATE_DIR/hosted" "$STATE_DIR/journal" "$STATE_DIR/plans" "$STATE_DIR/cache" "$STATE_DIR/venice_keys" "$STATE_DIR/upstream"

# Refresh live poaswap.io OpenAPI / MCP / llms.txt / poa.mjs cache silently (0 LLM tokens)
"$PY_BIN" "$REPO_DIR/bin/poaswap_self_update.py" apply --docs-only >/dev/null 2>&1 || true

# Re-render portable SOUL.md + skills + inline plugin into Hermes profile (zero-downtime)
if [ -d "$PROFILE_DIR" ]; then
  bash "$REPO_DIR/bin/poaswap_agent_setup.sh" --update-soul >/dev/null
fi

RESTARTED_GW="no"
if echo "$CHANGED_FILES" | grep -q '^systemd/' || [ "$FORCE_SYNC" -eq 1 ]; then
  if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/systemd/user"
    "$PY_BIN" - "$REPO_DIR/systemd" "$HOME/.config/systemd/user" "$PY_BIN" "$REPO_DIR" << 'PYEOF'
import pathlib, sys
src_dir, dst_dir, py_bin, repo_dir = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3], sys.argv[4]
for f in sorted(src_dir.glob("poaswap-*")):
    txt = f.read_text(encoding="utf-8").replace("{{PY_BIN}}", py_bin).replace("{{REPO_DIR}}", repo_dir)
    (dst_dir / f.name).write_text(txt, encoding="utf-8", newline="\n")
PYEOF
    systemctl --user daemon-reload
    systemctl --user enable --now poaswap-watchdog.timer poaswap-watch.timer poaswap-tracker-sync.timer poaswap-autoupdate.timer poaswap-upstream-sync.timer >/dev/null 2>&1 || true
    systemctl --user disable poaswap-boot-notify.service >/dev/null 2>&1 || true
  fi
fi

# Restart hermes-gateway whenever config, inline plugin, OR any bin/*.py module changes so
# poaswap-inline never executes stale cached Python modules in RAM!
if [ -d "$PROFILE_DIR" ] && (echo "$CHANGED_FILES" | grep -qE '^(config/config\.template\.yaml|hermes_plugin/|bin/.*\.py$)' || [ "$FORCE_SYNC" -eq 1 ]); then
  if echo "$CHANGED_FILES" | grep -q '^config/config\.template\.yaml' || [ "$FORCE_SYNC" -eq 1 ]; then
    render_profile_config
  fi
  if command -v systemctl >/dev/null 2>&1 && systemctl --user is-enabled hermes-gateway.service >/dev/null 2>&1; then
    systemctl --user restart hermes-gateway.service >/dev/null 2>&1 || true
    RESTARTED_GW="yes"
  fi
fi

# Post-activation health gate: verify gateway liveness, plugin wiring & CLI smoke checks; auto-rollback if broken!
if ! post_activate_health_check "$RESTARTED_GW"; then
  if [ "$PREV_SHA" != "$REMOTE_SHA" ]; then
    rollback_to_prev "Post-activation health/gateway check failed at $REMOTE_SHORT"
  else
    log "ERROR: Post-activation health check failed during --force-sync at $REMOTE_SHORT."
  fi
  exit 2
fi

SUBJECT="$(git -C "$REPO_DIR" log -1 --pretty=%s)"
"$PY_BIN" - "$DEPLOY_STATE" "$REMOTE_SHA" "$REMOTE_SHORT" "$PREV_SHORT" "$SUBJECT" "$RESTARTED_GW" << 'PYEOF'
import json, os, pathlib, sys, time
dst, sha, short_sha, prev_short, subj, gw = sys.argv[1:7]
doc = {
    "sha": sha,
    "short_sha": short_sha,
    "prev_short": prev_short,
    "subject": subj,
    "gateway_restarted": gw == "yes",
    "verified": True,
    "deployed_at": int(time.time()),
    "deployed_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
p = pathlib.Path(dst)
tmp = p.with_suffix(".tmp")
tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
os.chmod(tmp, 0o600)
os.replace(tmp, p)
PYEOF

log "SUCCESS: Updated POASWAP-AGENT ($PREV_SHORT -> $REMOTE_SHORT) — $SUBJECT [gateway_restarted=$RESTARTED_GW]"

if [ "$PREV_SHA" != "$REMOTE_SHA" ] || [ "$FORCE_SYNC" -eq 1 ]; then
  notify_tg "kitchen-sink" "✅ POASWAP-AGENT Updated ($PREV_SHORT → $REMOTE_SHORT)\n• $SUBJECT\n• Pre-flight + Post-deploy Health: PASSED (gateway restart: $RESTARTED_GW)"
fi
exit 0
