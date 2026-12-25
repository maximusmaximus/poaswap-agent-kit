#!/usr/bin/env bash
# poaswap_agent_setup.sh — Portable Installer, Updater & Verifier for POASWAP-AGENT Kit.
#
# Supports:
# - Full Hermes Agent + Telegram profile install with automatic template rendering
#   ({{PY_BIN}}, {{REPO_DIR}}, {{STATE_DIR}}, __TELEGRAM_CHAT_ID__) — zero hardcoded usernames/paths
# - Standalone CLI-only setup (`--install-cli` / `--verify-cli`) without Hermes or systemd
# - Optional systemd --user timers on Linux hosts (auto-skipped if systemd is unavailable)
#
# Usage:
#   poaswap_agent_setup.sh --install [--venice-key <K>] [--planner-key <K>] [--telegram-token <T>] [--chat-id <ID>]
#   poaswap_agent_setup.sh --install-cli
#   poaswap_agent_setup.sh --claim-venice --main-token <vclm_...> [--planner-token <vclm_...>]
#   poaswap_agent_setup.sh --set-telegram-token <TOK> --chat-id <ID>
#   poaswap_agent_setup.sh --update-soul
#   poaswap_agent_setup.sh --list-models
#   poaswap_agent_setup.sh --status
#   poaswap_agent_setup.sh --verify [--cli-only]

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROFILE_NAME="${POA_PROFILE_NAME:-poaswap}"
PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"
STATE_DIR="${POASWAP_HOME:-$HOME/.poaswap}"

HERMES_BIN="${HERMES_BIN:-$HOME/.hermes/hermes-agent/venv/bin/hermes}"
if [ ! -x "$HERMES_BIN" ]; then
  HERMES_BIN="$(command -v hermes 2>/dev/null || echo "$HOME/.local/bin/hermes")"
fi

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

DEFAULT_MODEL="deepseek-v4-1-flash-1017-uncensored"
CHAT_ID="${TELEGRAM_HOME_CHANNEL:-}"
VENICE_KEY=""
PLANNER_KEY=""
MAIN_CLAIM_TOKEN=""
PLANNER_CLAIM_TOKEN=""
TG_TOKEN=""
MODEL="$DEFAULT_MODEL"
MODE=""
CLI_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --install) MODE="install"; shift ;;
    --install-cli) MODE="install-cli"; shift ;;
    --update-soul) MODE="update-soul"; shift ;;
    --set-telegram-token) MODE="set-tg"; TG_TOKEN="$2"; shift 2 ;;
    --claim-venice) MODE="claim-venice"; shift ;;
    --list-models) MODE="list-models"; shift ;;
    --auto-update) MODE="auto-update"; shift ;;
    --status) MODE="status"; shift ;;
    --verify) MODE="verify"; shift ;;
    --cli-only) CLI_ONLY=1; shift ;;
    --venice-key) VENICE_KEY="$2"; shift 2 ;;
    --planner-key) PLANNER_KEY="$2"; shift 2 ;;
    --main-token) MAIN_CLAIM_TOKEN="$2"; shift 2 ;;
    --planner-token) PLANNER_CLAIM_TOKEN="$2"; shift 2 ;;
    --telegram-token) TG_TOKEN="$2"; shift 2 ;;
    --chat-id) CHAT_ID="$2"; shift 2 ;;
    --model) MODEL="$2"; shift 2 ;;
    --profile) PROFILE_NAME="$2"; PROFILE_DIR="$HOME/.hermes/profiles/$PROFILE_NAME"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

render_profile_docs() {
  mkdir -p "$PROFILE_DIR/skills"
  "$PY_BIN" - "$REPO_DIR" "$PROFILE_DIR" "$PY_BIN" "$STATE_DIR" << 'PYEOF'
import pathlib, shutil, sys
repo = pathlib.Path(sys.argv[1])
prof = pathlib.Path(sys.argv[2])
py_bin = sys.argv[3]
state_dir = sys.argv[4]

def render(txt: str) -> str:
    return (
        txt.replace("{{PY_BIN}}", py_bin)
           .replace("{{REPO_DIR}}", str(repo))
           .replace("{{STATE_DIR}}", state_dir)
    )

(prof / "SOUL.md").write_text(render((repo / "SOUL.md").read_text(encoding="utf-8")), encoding="utf-8", newline="\n")

skills_dst = prof / "skills"
if skills_dst.exists():
    for child in skills_dst.iterdir():
        if child.is_symlink() or child.is_file():
            child.unlink()
        elif child.is_dir():
            shutil.rmtree(child)

for sk_src in sorted((repo / "skills").iterdir()):
    if not sk_src.is_dir():
        continue
    dst_dir = skills_dst / sk_src.name
    dst_dir.mkdir(parents=True, exist_ok=True)
    for src_file in sk_src.rglob("*"):
        if not src_file.is_file():
            continue
        rel = src_file.relative_to(sk_src)
        out_f = dst_dir / rel
        out_f.parent.mkdir(parents=True, exist_ok=True)
        if src_file.suffix.lower() in (".md", ".txt", ".json"):
            out_f.write_text(render(src_file.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
        else:
            shutil.copy2(src_file, out_f)
PYEOF
  rm -f "$PROFILE_DIR/.skills_prompt_snapshot.json"
  if [ -d "$REPO_DIR/hermes_plugin/poaswap-inline" ]; then
    mkdir -p "$HOME/.hermes/plugins" "$PROFILE_DIR/plugins"
    ln -sfn "$REPO_DIR/hermes_plugin/poaswap-inline" "$HOME/.hermes/plugins/poaswap-inline"
    ln -sfn "$REPO_DIR/hermes_plugin/poaswap-inline" "$PROFILE_DIR/plugins/poaswap-inline"
    if [ -x "$HERMES_BIN" ]; then
      "$HERMES_BIN" plugins enable poaswap-inline >/dev/null 2>&1 || true
      HERMES_HOME="$PROFILE_DIR" "$HERMES_BIN" plugins enable poaswap-inline >/dev/null 2>&1 || true
    fi
  fi
}

install_systemd_units() {
  if ! command -v systemctl >/dev/null 2>&1 || ! systemctl --user show-environment >/dev/null 2>&1; then
    echo "ℹ️ systemd --user not available on this host — skipping background timer install."
    return 0
  fi
  mkdir -p "$HOME/.config/systemd/user"
  "$PY_BIN" - "$REPO_DIR/systemd" "$HOME/.config/systemd/user" "$PY_BIN" "$REPO_DIR" << 'PYEOF'
import pathlib, sys
src_dir = pathlib.Path(sys.argv[1])
dst_dir = pathlib.Path(sys.argv[2])
py_bin = sys.argv[3]
repo_dir = sys.argv[4]
for f in sorted(src_dir.glob("poaswap-*")):
    txt = f.read_text(encoding="utf-8").replace("{{PY_BIN}}", py_bin).replace("{{REPO_DIR}}", repo_dir)
    (dst_dir / f.name).write_text(txt, encoding="utf-8", newline="\n")
PYEOF
  systemctl --user daemon-reload
  systemctl --user enable --now poaswap-watchdog.timer poaswap-watch.timer poaswap-tracker-sync.timer poaswap-autoupdate.timer poaswap-upstream-sync.timer >/dev/null 2>&1 || true
  systemctl --user disable poaswap-boot-notify.service >/dev/null 2>&1 || true
}

init_state_dirs() {
  mkdir -p "$STATE_DIR/crypto-wallets" "$STATE_DIR/wallets" "$STATE_DIR/hosted" "$STATE_DIR/journal/native" "$STATE_DIR/plans" "$STATE_DIR/cache" "$STATE_DIR/venice_keys" "$STATE_DIR/upstream"
  chmod 700 "$STATE_DIR" "$STATE_DIR/crypto-wallets" "$STATE_DIR/wallets" "$STATE_DIR/hosted" "$STATE_DIR/journal" "$STATE_DIR/plans" "$STATE_DIR/cache" "$STATE_DIR/venice_keys" "$STATE_DIR/upstream"
  chmod +x "$REPO_DIR"/bin/*.sh "$REPO_DIR"/bin/*.py
}

case "$MODE" in
  list-models)
    "$PY_BIN" "$REPO_DIR/bin/poa_venice_keys.py" list-models --card
    exit 0
    ;;

  auto-update)
    exec bash "$REPO_DIR/bin/poaswap_autoupdate.sh" --force-sync
    ;;

  install-cli)
    echo "🚀 Setting up POASWAP-AGENT standalone CLI in $REPO_DIR..."
    if [ ! -x "$REPO_DIR/.venv/bin/python" ]; then
      python3 -m venv "$REPO_DIR/.venv"
    fi
    PY_BIN="$REPO_DIR/.venv/bin/python"
    "$PY_BIN" -m pip install --upgrade pip >/dev/null
    "$PY_BIN" -m pip install -r "$REPO_DIR/requirements.txt"
    init_state_dirs
    "$PY_BIN" "$REPO_DIR/bin/poaswap_self_update.py" sync-docs --quiet || true
    echo "✅ Standalone CLI ready! Use: $PY_BIN $REPO_DIR/bin/poaswap_cli.py status --card"
    exit 0
    ;;

  update-soul)
    render_profile_docs
    echo "✅ Rendered portable SOUL.md and skills for profile '$PROFILE_NAME'."
    exit 0
    ;;

  claim-venice)
    if [ -n "$MAIN_CLAIM_TOKEN" ]; then
      "$PY_BIN" "$REPO_DIR/bin/poa_venice_keys.py" claim --token "$MAIN_CLAIM_TOKEN" --slot main --bootstrap
    fi
    if [ -n "$PLANNER_CLAIM_TOKEN" ]; then
      "$PY_BIN" "$REPO_DIR/bin/poa_venice_keys.py" claim --token "$PLANNER_CLAIM_TOKEN" --slot planner --bootstrap
    fi
    exit 0
    ;;

  set-tg)
    if [ -z "$TG_TOKEN" ] || [ -z "$CHAT_ID" ]; then
      echo "❌ Both --set-telegram-token <TOK> and --chat-id <NUMERIC_ID> are required." >&2
      exit 1
    fi
    mkdir -p "$PROFILE_DIR"
    ENV_FILE="$PROFILE_DIR/.env"
    touch "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    "$PY_BIN" - "$ENV_FILE" "$TG_TOKEN" "$CHAT_ID" << 'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
tok, cid = sys.argv[2], sys.argv[3]
lines = [l for l in p.read_text(encoding="utf-8", errors="replace").splitlines()
         if not l.startswith(("TELEGRAM_BOT_TOKEN=", "TELEGRAM_ALLOWED_USERS=", "TELEGRAM_HOME_CHANNEL="))]
lines.extend([
    f"TELEGRAM_BOT_TOKEN={tok}",
    f"TELEGRAM_ALLOWED_USERS={cid}",
    f"TELEGRAM_HOME_CHANNEL={cid}",
])
p.write_text("\n".join(lines) + "\n", encoding="utf-8")
PYEOF
    chmod 600 "$ENV_FILE"
    echo "✅ Saved TELEGRAM_BOT_TOKEN and chat ID (0600) to $ENV_FILE."
    if command -v systemctl >/dev/null 2>&1 && systemctl --user is-enabled hermes-gateway.service >/dev/null 2>&1; then
      echo "🔄 Restarting hermes-gateway.service..."
      systemctl --user restart hermes-gateway.service
      sleep 4
    fi
    "$PY_BIN" "$REPO_DIR/bin/poaswap_notify.py" buttons kitchen-sink \
      --text "🟢 Started: POASWAP-AGENT ($PROFILE_NAME)\n• Kitchen Sink menu is pinned below." || true
    exit 0
    ;;

  status)
    if [ -x "$HERMES_BIN" ]; then
      echo "=== Hermes Profiles ==="
      "$HERMES_BIN" profile list || true
      echo "=== Hermes Gateways ==="
      "$HERMES_BIN" gateway list || true
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
      echo "=== Background Timers ==="
      systemctl --user list-timers 'poaswap-*' --no-pager || true
    fi
    echo "=== POASwap Upstream Protocol Sync ==="
    "$PY_BIN" "$REPO_DIR/bin/poaswap_self_update.py" summary --card || true
    echo "=== POASwap Live Status ==="
    "$PY_BIN" "$REPO_DIR/bin/poaswap_cli.py" status --card || true
    echo "=== Exclusive Agent Crypto Wallets ==="
    "$PY_BIN" "$REPO_DIR/bin/poaswap_wallet.py" list --card || true
    echo "=== Vaulted POA Keys ==="
    "$PY_BIN" "$REPO_DIR/bin/poaswap_keys.py" list --card || true
    exit 0
    ;;

  verify)
    echo "🔍 Running POASWAP-AGENT verification..."
    "$PY_BIN" -m unittest discover -s "$REPO_DIR/tests" -v
    "$PY_BIN" "$REPO_DIR/tests/secret_scan.py" "$REPO_DIR"
    "$PY_BIN" "$REPO_DIR/bin/poaswap_cli.py" status --card >/dev/null
    "$PY_BIN" "$REPO_DIR/bin/poaswap_status.py" board --card >/dev/null
    "$PY_BIN" "$REPO_DIR/bin/poaswap_wallet.py" list >/dev/null
    if [ "$CLI_ONLY" -eq 0 ]; then
      test -f "$PROFILE_DIR/SOUL.md"
      test -f "$PROFILE_DIR/config.yaml"
      test -f "$PROFILE_DIR/.env"
      test -d "$STATE_DIR/crypto-wallets"
      if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
        for unit in poaswap-watchdog.timer poaswap-watch.timer poaswap-tracker-sync.timer poaswap-autoupdate.timer poaswap-upstream-sync.timer; do
          systemctl --user is-enabled "$unit" >/dev/null
          systemctl --user is-active "$unit" >/dev/null
        done
      fi
    fi
    echo "✅ All verification checks PASSED."
    exit 0
    ;;

  install)
    case "$MODEL" in
      deepseek-v4-1-flash-1017-uncensored|e2ee-deepseek-v4-1-flash-1017-abliterated|abliteration-abliterated-model-large-v2|glm-5-3-flash-uncensored) ;;
      *) echo "❌ Model '$MODEL' is not in the approved uncensored allowlist." >&2; exit 1 ;;
    esac

    echo "🚀 Installing POASWAP-AGENT Hermes profile '$PROFILE_NAME'..."
    init_state_dirs
    render_profile_docs

    CID_EFF="${CHAT_ID:-REPLACE_ME_TELEGRAM_CHAT_ID}"
    "$PY_BIN" - "$REPO_DIR/config/config.template.yaml" "$PROFILE_DIR/config.yaml" "$MODEL" "$CID_EFF" "$REPO_DIR" << 'PYEOF'
import sys, pathlib
src, dst, model, cid, repo_dir = sys.argv[1:6]
txt = pathlib.Path(src).read_text(encoding="utf-8")
txt = txt.replace("__TELEGRAM_CHAT_ID__", cid).replace("__REPO_DIR__", repo_dir)
txt = txt.replace("default: deepseek-v4-1-flash-1017-uncensored", f"default: {model}", 1)
pathlib.Path(dst).write_text(txt, encoding="utf-8", newline="\n")
PYEOF
    chmod 600 "$PROFILE_DIR/config.yaml"

    ENV_FILE="$PROFILE_DIR/.env"
    touch "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    "$PY_BIN" - "$ENV_FILE" "$VENICE_KEY" "$PLANNER_KEY" "$TG_TOKEN" "$CHAT_ID" "$PROFILE_NAME" "$STATE_DIR" << 'PYEOF'
import sys, pathlib
p = pathlib.Path(sys.argv[1])
vkey, pkey, ttok, cid, prof, sdir = sys.argv[2:8]
kv = {}
for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()
if vkey:
    kv["VENICE_API_KEY"] = vkey
if pkey:
    kv["VENICE_PLANNER_API_KEY"] = pkey
elif kv.get("VENICE_API_KEY") and not kv.get("VENICE_PLANNER_API_KEY"):
    kv["VENICE_PLANNER_API_KEY"] = kv["VENICE_API_KEY"]
if kv.get("VENICE_API_KEY"):
    kv["OPENAI_API_KEY"] = kv["VENICE_API_KEY"]
kv.setdefault("VENICE_BASE_URL", "https://api.venice.ai/api/v1")
kv.setdefault("OPENAI_BASE_URL", "https://api.venice.ai/api/v1")
if ttok:
    kv["TELEGRAM_BOT_TOKEN"] = ttok
if cid:
    kv["TELEGRAM_ALLOWED_USERS"] = cid
    kv["TELEGRAM_HOME_CHANNEL"] = cid
kv["POASWAP_ORIGIN"] = "https://poaswap.io"
kv["POA_BASE_URL"] = "https://minepoa.com"
kv["POASCAN_BASE_URL"] = "https://poascan.io"
kv["POASWAP_HOME"] = sdir
kv["POA_PROFILE_NAME"] = prof
kv.setdefault("POA_CONFIRM_MIN_AGE_S", "8")
p.write_text("\n".join(f"{k}={v}" for k, v in kv.items()) + "\n", encoding="utf-8")
PYEOF
    chmod 600 "$ENV_FILE"

    "$PY_BIN" "$REPO_DIR/bin/poaswap_self_update.py" sync-docs --quiet || true
    install_systemd_units

    if [ -x "$HERMES_BIN" ]; then
      "$HERMES_BIN" --profile "$PROFILE_NAME" profile describe "POASWAP-AGENT: poaswap.io order book, self-custody POA/SOL/EVM wallet & batch swap operator" >/dev/null 2>&1 || true
    fi

    if [ -n "$TG_TOKEN" ] && [ -n "$CHAT_ID" ]; then
      if command -v systemctl >/dev/null 2>&1 && systemctl --user is-enabled hermes-gateway.service >/dev/null 2>&1; then
        systemctl --user restart hermes-gateway.service || true
        sleep 4
      fi
      "$PY_BIN" "$REPO_DIR/bin/poaswap_notify.py" buttons kitchen-sink \
        --text "🟢 Started: POASWAP-AGENT ($PROFILE_NAME)\n• Kitchen Sink menu is ready below." || true
    fi

    echo "✅ Installation complete! Run: bash $REPO_DIR/bin/poaswap_agent_setup.sh --verify"
    exit 0
    ;;

  *)
    echo "Usage: $0 [--install | --install-cli | --claim-venice | --set-telegram-token <TOK> --chat-id <ID> | --update-soul | --auto-update | --list-models | --status | --verify [--cli-only]]" >&2
    exit 1
    ;;
esac
