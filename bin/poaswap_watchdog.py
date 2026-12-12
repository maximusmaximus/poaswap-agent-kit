#!/usr/bin/env python3
"""
poaswap_watchdog.py — Quiet Always-Up 5-Minute Health Watchdog for POASWAP-AGENT on Raspberry Pi.

Runs every 5 minutes via `poaswap-watchdog.timer`:
1. Verifies `hermes-gateway.service` is active (auto-restarts silently if down).
2. Verifies `poaswap-watch.timer` is active (restarts silently if stopped).
3. Records `poaswap.io/api/v1/swaps/status`, Venice credits, checkpoint health, and disk usage to
   journald and `~/.poaswap/watchdog_state.json`.
4. Order/Tx-Only Notification Policy: background runs are SILENT in Telegram by default so non-order
   status blips, checkpoint lags, and infra notices never spam chat. Pass `--notify` explicitly if
   diagnostic alerts are desired.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import redact_secrets
from poa_http import http_request_json
from poa_tx_guard import inspect_checkpoint_health, load_watch_queue
from poa_venice_keys import fetch_key_rate_limits
from poaswap_cli import POASWAP_API
from poaswap_notify import _load_profile_env, notify_process_completed, notify_process_failed, send_telegram

COOLDOWN_S = 1800
STREAK_REQUIRED = 2
CHECKPOINT_STALL_ALERT_MIN = 90.0


def _state_file() -> Path:
    return get_state_dir() / "watchdog_state.json"


def _load_state() -> Dict[str, Any]:
    p = _state_file()
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {"alerts": {}, "last_swap_state": None}


def _save_state(st: Dict[str, Any]) -> None:
    _state_file().write_text(json.dumps(st, indent=2) + "\n", encoding="utf-8")


def _can_alert(st: Dict[str, Any], key: str, cooldown_s: int = COOLDOWN_S) -> bool:
    last = float(st.get("alerts", {}).get(key, 0))
    now = time.time()
    if now - last >= cooldown_s:
        st.setdefault("alerts", {})[key] = now
        return True
    return False


def check_hermes_gateway(st: Dict[str, Any], *, notify: bool = False) -> Dict[str, Any]:
    try:
        r = subprocess.run(["systemctl", "--user", "is-active", "hermes-gateway.service"], capture_output=True, text=True, timeout=5)
        active = r.stdout.strip() == "active"
    except Exception as e:
        return {"ok": False, "error": str(e)}

    if not active:
        subprocess.run(["systemctl", "--user", "restart", "hermes-gateway.service"], capture_output=True, timeout=20)
        time.sleep(4)
        r2 = subprocess.run(["systemctl", "--user", "is-active", "hermes-gateway.service"], capture_output=True, text=True, timeout=5)
        ok = r2.stdout.strip() == "active"
        if notify:
            if ok and _can_alert(st, "gateway_restarted"):
                notify_process_completed("Watchdog Auto-Restart (hermes-gateway)", summary="Gateway recovered cleanly.", preset="kitchen-sink")
            elif not ok and _can_alert(st, "gateway_failed"):
                notify_process_failed("Watchdog Auto-Restart (hermes-gateway)", error_code="SERVICE_DOWN", reason="Gateway failed auto-restart.", safety_status="🛡️ 0 POA spent — manual check needed.")
        return {"ok": ok, "restarted": ok}
    return {"ok": True, "active": True}


def check_watcher_timer(st: Dict[str, Any]) -> Dict[str, Any]:
    q = load_watch_queue()
    try:
        r = subprocess.run(["systemctl", "--user", "is-active", "poaswap-watch.timer"], capture_output=True, text=True, timeout=5)
        active = r.stdout.strip() == "active"
        if not active:
            subprocess.run(["systemctl", "--user", "start", "poaswap-watch.timer"], capture_output=True, timeout=10)
            r2 = subprocess.run(["systemctl", "--user", "is-active", "poaswap-watch.timer"], capture_output=True, text=True, timeout=5)
            active = r2.stdout.strip() == "active"
        return {"ok": active, "timer_active": active, "watched": {"txs": len(q["items"]), "jobs": len(q["jobs"]), "swaps": len(q["swaps"])}}
    except Exception as e:
        return {"ok": False, "error": redact_secrets(str(e))}


def check_poaswap_status(st: Dict[str, Any], *, notify: bool = False) -> Dict[str, Any]:
    code, sw, _ = http_request_json("GET", f"{POASWAP_API}/swaps/status", timeout=10.0)
    if code == 200 and isinstance(sw, dict):
        st["swap_fail_streak"] = 0
        avail = bool(sw.get("available"))
        state_key = "live" if avail else str(sw.get("status") or "paused")
        st["last_swap_state"] = state_key
        if avail:
            st["swap_pause_streak"] = 0
            if st.get("swap_pause_alerted"):
                st["swap_pause_alerted"] = False
                if notify:
                    send_telegram(f"🟢 POASwap is live again ({sw.get('open_offer_count', 0)} open offers).")
        else:
            streak = int(st.get("swap_pause_streak") or 0) + 1
            st["swap_pause_streak"] = streak
            if notify and streak >= STREAK_REQUIRED and not st.get("swap_pause_alerted") and _can_alert(st, "poaswap_paused", cooldown_s=3600):
                st["swap_pause_alerted"] = True
                send_telegram(f"🟡 POASwap status: {state_key} — {sw.get('message') or sw.get('reason') or 'swaps unavailable'}")
        return {"ok": True, "state": state_key, "open_offers": sw.get("open_offer_count", 0)}

    streak = int(st.get("swap_fail_streak") or 0) + 1
    st["swap_fail_streak"] = streak
    if notify and streak >= STREAK_REQUIRED and _can_alert(st, "poaswap_unreachable", cooldown_s=7200):
        notify_process_failed("poaswap.io unreachable", error_code=f"HTTP_{code}", reason=redact_secrets(str(sw)[:140]), safety_status="🛡️ 0 POA spent.")
    return {"ok": False, "http_status": code}


def check_venice_balances(st: Dict[str, Any], *, notify: bool = False) -> Dict[str, Any]:
    env = _load_profile_env()
    main_k = (env.get("VENICE_API_KEY") or "").strip()
    if not main_k or "REPLACE_ME" in main_k:
        return {"ok": False, "skipped": True, "reason": "No VENICE_API_KEY"}
    res = fetch_key_rate_limits(main_k)
    if res.get("ok"):
        total = float(res.get("usd", 0)) + float(res.get("diem", 0))
        if notify:
            if total <= 0.05 and _can_alert(st, "venice_out", cooldown_s=3600):
                notify_process_failed("Venice credits depleted", error_code="CREDITS_DEPLETED", reason=f"${res['usd']:.2f} USD left — top up or rotate VENICE_API_KEY.", safety_status="🛡️ Wallets safe; inference paused.")
            elif total < 1.00 and _can_alert(st, "venice_low", cooldown_s=6 * 3600):
                send_telegram(f"🟡 Venice credits low (${res['usd']:.2f} USD) — top up or rotate VENICE_API_KEY.")
        return {"ok": True, "usd": res["usd"], "diem": res["diem"]}
    return {"ok": False, "error": res.get("error")}


def check_checkpoint(st: Dict[str, Any], *, notify: bool = False) -> Dict[str, Any]:
    h = inspect_checkpoint_health()
    age_m = h.get("checkpoint_age_min")
    if notify and h.get("verdict") == "LAGGING_PAST_NOMINAL" and age_m is not None and float(age_m) >= CHECKPOINT_STALL_ALERT_MIN and _can_alert(st, "checkpoint_lag", cooldown_s=3 * 3600):
        send_telegram(f"⏳ PoA checkpoint stalled: h{h.get('checkpoint_height')} is {int(round(float(age_m)))}m old (normal ~30m).")
    return h


def check_disk(st: Dict[str, Any], *, notify: bool = False) -> Dict[str, Any]:
    total, used, _ = shutil.disk_usage(Path.home())
    pct = round((used / total) * 100, 1) if total else 0.0
    if notify and pct >= 90.0 and _can_alert(st, "disk_high"):
        notify_process_failed("Raspberry Pi Disk Critical", error_code="DISK_CRITICAL", reason=f"Home partition {pct}% full.", safety_status="🛡️ Free space so SQLite & journals remain durable.")
    return {"ok": pct < 90.0, "disk_pct": pct}


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT quiet health & self-healing watchdog")
    parser.add_argument("--notify", action="store_true", help="Send Telegram diagnostic alerts (off by default — order/tx notifications only)")
    args = parser.parse_args()
    st = _load_state()
    rep = {
        "ts": int(time.time()),
        "notify": bool(args.notify),
        "gateway": check_hermes_gateway(st, notify=args.notify),
        "watcher": check_watcher_timer(st),
        "poaswap": check_poaswap_status(st, notify=args.notify),
        "venice": check_venice_balances(st, notify=args.notify),
        "checkpoint": check_checkpoint(st, notify=args.notify),
        "disk": check_disk(st, notify=args.notify),
    }
    _save_state(st)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
