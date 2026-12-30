#!/usr/bin/env python3
"""
poaswap_status.py — Unified Live Status, Countdown/ETA Engine & State-Aware Button Router.

Answers three questions in one fast, zero-LLM call:
1. What is happening RIGHT NOW? (pending approvals, active buys, txs, 202 jobs, buy queue, POASwap v1/v2)
2. How much time is left? (approval expiry countdown, seller hold left, live `/timings` median/p90 ETA,
   next poll countdown, 202 job expiry ETA, epoch close countdown, upstream sync ETA)
3. What button should the user tap next? (state-specific <=64-byte inline `psw:*` buttons covering
   approval_needed, receipt_ready, awaiting_receipt, in_flight_tx_or_job, stale_wave_approval,
   swaps_upgrading_v2, swaps_paused, queue_watching, needs_direction, blocked_upstream, retry_safe,
   partial_batch, and idle)

Safety: `check-stale --heal` ONLY clears expired `pending_*.json` pointers and stuck
`buy_queue.awaiting_user_tap` flags (0 funds spent, never broadcasts, never submits).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_http import format_poa_human, http_request_json, short_id

POASWAP_ORIGIN = os.environ.get("POASWAP_ORIGIN", "https://poaswap.io").rstrip("/")
TIMINGS_CACHE_TTL_S = 300
DEFAULT_STALE_WAVE_S = 900
DEFAULT_HOLD_S = 1800
JOB_EXPIRY_S = 1800
UPSTREAM_SYNC_INTERVAL_S = 3600

OP_LABELS: Dict[str, str] = {
    "sc_swap_take": "Buy POA (receipt-first)",
    "sc_take_complete": "Complete swap take (pay + fill)",
    "sc_swap_offer": "Sell POA offer",
    "sc_chains_update": "Verify chain link",
    "sc_chains_batch": "Batch chain-link updates",
    "sc_offers_batch": "Batch sell offers",
    "sc_cancels_batch": "Batch cancel expired offers",
    "poaswap_intent_post": "Post Buy Intent (RFQ)",
    "sol_nonce_init": "Initialize Solana nonce slot",
    "sol_transfer": "Send SOL transfer",
}

OP_CONFIRM_HINT: Dict[str, str] = {
    "sc_swap_take": "swap",
    "sc_take_complete": "sc_take_complete",
    "sc_swap_offer": "swap",
    "sc_chains_update": "key",
    "sc_chains_batch": "batch",
    "sc_offers_batch": "batch",
    "sc_cancels_batch": "batch",
    "poaswap_intent_post": "key",
    "sol_nonce_init": "crypto",
    "sol_transfer": "crypto",
}


def format_countdown(seconds: Optional[float]) -> str:
    """Format a duration in seconds into compact plain English (e.g. '45s', '2m 15s', '1h 12m', '2d 3h')."""
    if seconds is None:
        return "unknown"
    try:
        s = int(round(float(seconds)))
    except Exception:
        return "unknown"
    if s <= 0:
        return "now"
    if s < 60:
        return f"{s}s"
    if s < 3600:
        m, rem = divmod(s, 60)
        return f"{m}m {rem}s" if (m < 10 and rem > 0) else f"{m}m"
    if s < 86400:
        h, rem = divmod(s, 3600)
        m = rem // 60
        return f"{h}h {m}m" if m > 0 else f"{h}h"
    d, rem = divmod(s, 86400)
    h = rem // 3600
    return f"{d}d {h}h" if h > 0 else f"{d}d"


def format_progress_bar(done: int, total: int, width: int = 8) -> str:
    """Render a compact Unicode progress bar like '▓▓░░░░░░ 2/8'."""
    t = max(1, int(total or 1))
    d = max(0, min(t, int(done or 0)))
    w = max(4, min(16, int(width)))
    filled = int(round((d / t) * w))
    if d > 0 and filled == 0:
        filled = 1
    if d < t and filled == w:
        filled = w - 1
    return f"{'▓' * filled}{'░' * (w - filled)} {d}/{t}"


def format_clock_hm(ts: Optional[float]) -> str:
    if not ts:
        return "?"
    return time.strftime("%H:%M", time.localtime(float(ts)))


def format_clock_hms(ts: Optional[float]) -> str:
    if not ts:
        return "?"
    return time.strftime("%H:%M:%S", time.localtime(float(ts)))


def _read_json_safe(path: Path) -> Optional[Dict[str, Any]]:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _write_json_atomic(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _rfq_callback() -> str:
    try:
        from poaswap_exec import build_rfq_fallback_callback

        return build_rfq_fallback_callback()
    except Exception:
        return "psw:stage_rfq:SOL-solana:2000000:0.0045"


def fetch_live_swap_timings(
    state_dir: Optional[Path] = None,
    *,
    ttl_s: int = TIMINGS_CACHE_TTL_S,
    use_network: bool = True,
    now_ts: Optional[int] = None,
) -> Dict[str, Any]:
    """Fetch & cache `/api/v1/timings` (5m TTL, fail-soft) for real seller/fill ETA medians & p90s."""
    sd = state_dir or get_state_dir()
    now_s = int(now_ts if now_ts is not None else time.time())
    cache_p = sd / "cache" / "timings.json"
    cached = _read_json_safe(cache_p)
    if cached and (now_s - int(cached.get("_cached_at") or 0)) < max(30, int(ttl_s)):
        return cached

    raw: Optional[Dict[str, Any]] = None
    if use_network:
        code, body, _ = http_request_json("GET", f"{POASWAP_ORIGIN}/api/v1/timings", timeout=6.0)
        if code == 200 and isinstance(body, dict):
            raw = body

    segs = (raw or {}).get("segments") if isinstance((raw or {}).get("segments"), dict) else {}
    if segs:
        out: Dict[str, Any] = {
            "_cached_at": now_s,
            "source": "live",
            "take_to_receipt_med_s": (segs.get("take_to_receipt") or {}).get("median_s"),
            "take_to_receipt_p90_s": (segs.get("take_to_receipt") or {}).get("p90_s"),
            "receipt_to_pay_med_s": (segs.get("receipt_to_payment_sent") or {}).get("median_s"),
            "receipt_to_pay_p90_s": (segs.get("receipt_to_payment_sent") or {}).get("p90_s"),
            "landed_to_fill_med_s": (segs.get("landed_to_fill") or {}).get("median_s"),
            "landed_to_fill_p90_s": (segs.get("landed_to_fill") or {}).get("p90_s"),
        }
        try:
            _write_json_atomic(cache_p, out)
        except Exception:
            pass
        return out

    if cached:
        return cached
    return {
        "source": "default",
        "take_to_receipt_med_s": 120,
        "take_to_receipt_p90_s": 2300,
        "receipt_to_pay_med_s": 50,
        "receipt_to_pay_p90_s": 190,
        "landed_to_fill_med_s": 30,
        "landed_to_fill_p90_s": 50,
    }


def fetch_live_poaswap_window(*, use_network: bool = True) -> Dict[str, Any]:
    """Read `/swaps/status`, `/health`, and `/netfacts` to distinguish Swap v1 pause vs Swap v2 live."""
    if not use_network:
        return {"ok": False, "source": "offline"}

    c_sw, sw, _ = http_request_json("GET", f"{POASWAP_ORIGIN}/api/v1/swaps/status", timeout=6.0)
    c_hl, hl, _ = http_request_json("GET", f"{POASWAP_ORIGIN}/api/v1/health", timeout=6.0)
    c_nf, nf, _ = http_request_json("GET", f"{POASWAP_ORIGIN}/api/v1/netfacts", timeout=6.0)

    sw_d = sw if (c_sw == 200 and isinstance(sw, dict)) else {}
    hl_d = hl if (c_hl == 200 and isinstance(hl, dict)) else {}
    nf_d = nf if (c_nf == 200 and isinstance(nf, dict)) else {}
    tw = sw_d.get("trade_window") if isinstance(sw_d.get("trade_window"), dict) else {}
    hl_sw = hl_d.get("swaps") if isinstance(hl_d.get("swaps"), dict) else {}
    nc = nf_d.get("next_close") if isinstance(nf_d.get("next_close"), dict) else {}

    v2_write_ok = bool(sw_d.get("v2_write_ok") or hl_sw.get("v2_write_ok"))
    v2_take_ok = bool(sw_d.get("v2_take_ok") or hl_sw.get("v2_take_ok"))
    since_obj = sw_d.get("since") if isinstance(sw_d.get("since"), dict) else {}
    available = sw_d.get("available")
    return {
        "ok": bool(sw_d or hl_d),
        "source": "live",
        "http_swaps_status": c_sw,
        "swap_available": bool(available) if available is not None else None,
        "swaps_code": str(sw_d.get("code") or ""),
        "swaps_state": str(sw_d.get("state") or sw_d.get("status") or ""),
        "swaps_reason": str(sw_d.get("reason") or sw_d.get("message") or ""),
        "swaps_since_pt": str(since_obj.get("pt") or ""),
        "health_swaps_state": str(hl_sw.get("state") or ""),
        "v2_write_ok": v2_write_ok,
        "v2_take_ok": v2_take_ok,
        "open_offer_count": sw_d.get("open_offer_count") if sw_d.get("open_offer_count") is not None else hl_sw.get("open_offer_count"),
        "trade_window_state": str(tw.get("state") or ""),
        "trade_window_light": str(tw.get("light") or ""),
        "next_close_in_s": tw.get("next_close_in_s") if tw.get("next_close_in_s") is not None else nc.get("in_s"),
        "open_epoch": nf_d.get("open_epoch"),
        "cadence_text": str(nf_d.get("cadence_text") or "~6h"),
        "attesters": nf_d.get("attesters"),
        "api_version": str(hl_d.get("api_version") or ""),
        "sdk_latest": str(hl_sw.get("sdk_latest") or ""),
        "cli_latest": str(hl_sw.get("cli_latest") or ""),
    }


def _pending_summary(doc: Dict[str, Any]) -> str:
    if doc.get("summary"):
        return str(doc["summary"])
    op = str(doc.get("op") or "action")
    lbl = OP_LABELS.get(op, op)
    if op == "sc_swap_take":
        offs = doc.get("offers_info") or []
        cnt = len(offs) or int(doc.get("ready") or len(doc.get("offers") or []) or 1)
        return f"{lbl} ({cnt} offer(s), {doc.get('wallet') or 'default'})"
    if op == "sc_take_complete":
        cnt = int(doc.get("ready") or len(doc.get("offers") or []) or 1)
        return f"{lbl} ({cnt} take(s))"
    if op == "sc_cancels_batch":
        return f"{lbl} ({doc.get('ready') or 0} offer(s), {format_poa_human(doc.get('total_poa'))} POA)"
    if op == "sc_offers_batch":
        return f"{lbl} ({doc.get('ready') or 0} offer(s), {format_poa_human(doc.get('total_poa'))} POA)"
    if op == "sc_swap_offer":
        return f"{lbl} ({format_poa_human(doc.get('amount'))} POA -> {doc.get('want_amount')} {doc.get('asset')})"
    if op == "poaswap_intent_post":
        return f"{lbl} ({format_poa_human(doc.get('size'))} POA <= {doc.get('max_price')})"
    if op in ("sc_chains_update", "sc_chains_batch"):
        who = doc.get("wallet") or f"{doc.get('ready', 0)} wallet(s)"
        return f"{lbl} ({who})"
    return lbl


def heal_stale_approvals_and_queue(
    state_dir: Optional[Path] = None,
    *,
    now_ts: Optional[int] = None,
    stale_wave_after_s: int = DEFAULT_STALE_WAVE_S,
) -> Dict[str, Any]:
    """
    Safely clear expired `pending_*.json` pointers and stuck `buy_queue.awaiting_user_tap` flags.
    NEVER broadcasts, submits, cancels open on-chain orders, or spends funds.
    """
    sd = state_dir or get_state_dir()
    now_s = int(now_ts if now_ts is not None else time.time())
    pruned_pending: List[Dict[str, Any]] = []
    active_ops: List[str] = []

    for p in sorted(sd.glob("pending_*.json")):
        doc = _read_json_safe(p)
        if not doc or not doc.get("confirm_token"):
            continue
        exp = int(doc.get("expires_at") or 0)
        op = str(doc.get("op") or "unknown")
        if exp and now_s >= exp:
            pruned_pending.append({
                "file": p.name,
                "op": op,
                "expired_ago_s": now_s - exp,
                "summary": _pending_summary(doc),
            })
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass
        else:
            active_ops.append(op)

    healed_wave = False
    wave_info: Optional[Dict[str, Any]] = None
    q_path = sd / "sc_takes" / "buy_queue.json"
    q_doc = _read_json_safe(q_path)
    if q_doc and q_doc.get("active") and q_doc.get("awaiting_user_tap"):
        has_live_wave_pending = any(op in ("sc_swap_take", "sc_take_complete", "sol_nonce_init") for op in active_ops)
        last_prompt = int(q_doc.get("last_prompt_at") or 0)
        age_s = max(0, now_s - last_prompt) if last_prompt > 0 else 0
        if not has_live_wave_pending and last_prompt > 0 and age_s >= int(stale_wave_after_s):
            q_doc["awaiting_user_tap"] = False
            q_doc["last_expired_wave_at"] = now_s
            q_doc["stale_healed_count"] = int(q_doc.get("stale_healed_count") or 0) + 1
            _write_json_atomic(q_path, q_doc)
            healed_wave = True
            wave_info = {
                "waves_staged": int(q_doc.get("waves_staged") or 0),
                "completed_fills": int(q_doc.get("completed_fills") or 0),
                "target_fills": int(q_doc.get("target_fills") or 1),
                "stuck_for_s": age_s,
            }

    return {
        "ok": True,
        "healed": bool(pruned_pending or healed_wave),
        "pruned_pending": pruned_pending,
        "healed_wave": healed_wave,
        "wave_info": wave_info,
        "active_pending_ops": active_ops,
        "funds_spent": 0,
    }


def collect_live_state(
    state_dir: Optional[Path] = None,
    *,
    include_network: bool = True,
    now_ts: Optional[int] = None,
    stale_wave_after_s: int = DEFAULT_STALE_WAVE_S,
) -> Dict[str, Any]:
    """Snapshot every live POASWAP-AGENT workflow, approval countdown, ETA, and upstream status."""
    sd = state_dir or get_state_dir()
    now_s = int(now_ts if now_ts is not None else time.time())
    timings = fetch_live_swap_timings(sd, use_network=include_network, now_ts=now_s)
    poaswap = fetch_live_poaswap_window(use_network=include_network)

    pending_active: List[Dict[str, Any]] = []
    pending_expired: List[Dict[str, Any]] = []
    for p in sorted(sd.glob("pending_*.json")):
        doc = _read_json_safe(p)
        if not doc or not doc.get("confirm_token"):
            continue
        exp = int(doc.get("expires_at") or 0)
        rem_s = (exp - now_s) if exp else None
        entry = {
            "file": p.name,
            "op": str(doc.get("op") or "unknown"),
            "confirm_hint": OP_CONFIRM_HINT.get(str(doc.get("op") or ""), "auto"),
            "summary": _pending_summary(doc),
            "ready": int(doc.get("ready") or 1),
            "created_at": int(doc.get("created_at") or 0) or None,
            "expires_at": exp or None,
            "remaining_s": rem_s,
            "wallet": doc.get("wallet"),
        }
        if exp and now_s >= exp:
            entry["expired_ago_s"] = now_s - exp
            pending_expired.append(entry)
        else:
            pending_active.append(entry)

    # Self-custody takes
    takes_dir = sd / "sc_takes"
    takes_active: List[Dict[str, Any]] = []
    takes_recent_done: List[Dict[str, Any]] = []
    if takes_dir.is_dir():
        for tp in sorted(takes_dir.glob("*.json")):
            if tp.name in ("buy_queue.json", "progress_card.json") or tp.name.startswith("voided_"):
                continue
            t = _read_json_safe(tp)
            if not t or not t.get("offer_id"):
                continue
            st = str(t.get("stage") or "")
            created_at = int(t.get("created_at") or now_s)
            updated_at = int(t.get("updated_at") or created_at)
            age_s = max(0, now_s - created_at)
            if st in ("awaiting_receipt", "receipt_ready", "broadcast_sent", "v2_reserved", "v2_broadcast", "v2_landed"):
                hold_s = int(t.get("ttl_s") or t.get("hold_s") or DEFAULT_HOLD_S)
                hold_until = int(t.get("hold_until") or (created_at + hold_s))
                hold_left_s = max(0, hold_until - now_s)
                last_poll = int(t.get("last_receipt_poll_ts") or 0)
                next_poll_in_s = max(0, 60 - (now_s - last_poll)) if last_poll else 0
                med_s = timings.get("take_to_receipt_med_s") if st == "awaiting_receipt" else timings.get("landed_to_fill_med_s")
                p90_s = timings.get("take_to_receipt_p90_s") if st == "awaiting_receipt" else timings.get("landed_to_fill_p90_s")
                takes_active.append({
                    "offer_id": str(t["offer_id"]),
                    "stage": st,
                    "swap_version": int(t.get("swap_version") or (2 if st.startswith("v2_") else 1)),
                    "poa_amount": t.get("taker_receives_poa") or t.get("poa_amount"),
                    "want_amount": t.get("want_amount"),
                    "asset": t.get("asset") or "SOL",
                    "wallet": t.get("taker_wallet") or "default",
                    "nonce_slot": t.get("nonce_slot"),
                    "broadcast": bool(t.get("broadcast")),
                    "elapsed_s": age_s,
                    "hold_until": hold_until,
                    "hold_left_s": hold_left_s,
                    "next_poll_in_s": next_poll_in_s,
                    "typical_eta_s": int(med_s) if isinstance(med_s, (int, float)) else None,
                    "p90_eta_s": int(p90_s) if isinstance(p90_s, (int, float)) else None,
                })
            elif st in ("fill_submitted", "voided") and (now_s - updated_at) <= 3600:
                takes_recent_done.append({
                    "offer_id": str(t["offer_id"]),
                    "stage": st,
                    "poa_amount": t.get("taker_receives_poa") or t.get("poa_amount"),
                    "want_amount": t.get("want_amount"),
                    "asset": t.get("asset") or "SOL",
                    "updated_at": updated_at,
                })

    # Buy queue + stale approval detection
    q_doc = _read_json_safe(takes_dir / "buy_queue.json")
    has_live_wave_pending = any(
        p["op"] in ("sc_swap_take", "sc_take_complete", "sol_nonce_init") for p in pending_active
    )
    buy_queue: Dict[str, Any] = {"active": False}
    if q_doc:
        last_prompt = int(q_doc.get("last_prompt_at") or 0)
        prompt_age_s = max(0, now_s - last_prompt) if last_prompt else None
        is_stale_wave = bool(
            q_doc.get("active")
            and q_doc.get("awaiting_user_tap")
            and not has_live_wave_pending
            and (prompt_age_s is None or prompt_age_s >= int(stale_wave_after_s))
        )
        buy_queue = {
            "active": bool(q_doc.get("active")),
            "pair": str(q_doc.get("pair") or "SOL-solana"),
            "wallet": q_doc.get("wallet") or "default",
            "target_fills": int(q_doc.get("target_fills") or 0),
            "completed_fills": int(q_doc.get("completed_fills") or 0),
            "waves_staged": int(q_doc.get("waves_staged") or 0),
            "wave_size": int(q_doc.get("wave_size") or 2),
            "max_price": q_doc.get("max_price"),
            "skip_afk": bool(q_doc.get("skip_afk")),
            "awaiting_user_tap": bool(q_doc.get("awaiting_user_tap")),
            "last_prompt_at": last_prompt or None,
            "last_prompt_age_s": prompt_age_s,
            "stale_wave_approval": is_stale_wave,
        }

    # Watch queue (native txs, 202 jobs, hosted/maker swaps)
    wq = _read_json_safe(sd / "watch_queue.json") or {}
    wq_txs: List[Dict[str, Any]] = []
    for tid, it in (wq.get("items") or {}).items():
        if not isinstance(it, dict):
            continue
        created_at = int(it.get("created_at") or now_s)
        next_poll = int(it.get("next_poll_ts") or now_s)
        wq_txs.append({
            "txid": str(tid),
            "tx_type": str(it.get("tx_type") or "transfer"),
            "state": str(it.get("state") or "UNKNOWN"),
            "wallet": str(it.get("wallet_alias") or "?"),
            "amount_poa": it.get("amount_poa"),
            "elapsed_s": max(0, now_s - created_at),
            "next_poll_in_s": max(0, next_poll - now_s),
        })
    wq_jobs: List[Dict[str, Any]] = []
    for jid, job in (wq.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        created_at = int(job.get("created_at") or now_s)
        age_s = max(0, now_s - created_at)
        next_poll = int(job.get("next_poll_ts") or now_s)
        wq_jobs.append({
            "job_prefix": str(jid)[:8],
            "op": str(job.get("op") or "job"),
            "elapsed_s": age_s,
            "expires_in_s": max(0, JOB_EXPIRY_S - age_s),
            "next_poll_in_s": max(0, next_poll - now_s),
        })
    wq_swaps_count = sum(
        1 for sw in (wq.get("swaps") or {}).values()
        if isinstance(sw, dict) and str(sw.get("role") or "") != "sc_taker"
    )

    # Deploy & upstream sync status
    deploy_doc = _read_json_safe(sd / "last_deploy.json") or {}
    sync_doc = _read_json_safe(sd / "upstream" / "sync_state.json") or {}
    last_sync_ts = int(sync_doc.get("synced_at") or sync_doc.get("last_checked_at") or sync_doc.get("synced_at_ts") or 0)
    next_sync_in_s = max(0, UPSTREAM_SYNC_INTERVAL_S - (now_s - last_sync_ts)) if last_sync_ts else None
    raw_mcp = sync_doc.get("mcp_tools")
    mcp_count = len(raw_mcp) if isinstance(raw_mcp, list) else (int(raw_mcp) if isinstance(raw_mcp, (int, float)) else None)

    return {
        "ts": now_s,
        "clock_hms": format_clock_hms(now_s),
        "pending_active": pending_active,
        "pending_expired": pending_expired,
        "takes_active": takes_active,
        "takes_recent_done": takes_recent_done,
        "buy_queue": buy_queue,
        "watch_txs": wq_txs,
        "watch_jobs": wq_jobs,
        "watch_swaps_count": wq_swaps_count,
        "timings": timings,
        "poaswap": poaswap,
        "deploy": {
            "commit": str(
                deploy_doc.get("short_sha")
                or deploy_doc.get("sha")
                or deploy_doc.get("commit")
                or deploy_doc.get("after_sha")
                or ""
            )[:7],
            "ok": deploy_doc.get("verified") if deploy_doc.get("verified") is not None else deploy_doc.get("ok"),
            "ts": deploy_doc.get("deployed_at") or deploy_doc.get("ts"),
        },
        "upstream_sync": {
            "api_version": str(sync_doc.get("api_version") or poaswap.get("api_version") or ""),
            "routes": sync_doc.get("route_count") if sync_doc.get("route_count") is not None else sync_doc.get("routes"),
            "mcp_tools": mcp_count,
            "next_sync_in_s": next_sync_in_s,
        },
    }


def classify_action_state(live: Dict[str, Any]) -> Dict[str, Any]:
    """Classify the highest-priority user-facing state and attach secondary warning flags."""
    takes_active = live.get("takes_active") or []
    ready_takes = [t for t in takes_active if t.get("stage") == "receipt_ready"]
    awaiting_takes = [t for t in takes_active if t.get("stage") == "awaiting_receipt"]
    sent_takes = [t for t in takes_active if t.get("stage") in ("broadcast_sent", "v2_reserved", "v2_broadcast", "v2_landed")]
    pending_active = live.get("pending_active") or []
    q = live.get("buy_queue") or {}
    pw = live.get("poaswap") or {}
    swaps_paused = pw.get("swap_available") is False
    v2_upgrading = swaps_paused and (
        pw.get("swaps_code") == "v1_off"
        or pw.get("swaps_state") == "upgrading"
        or bool(pw.get("v2_write_ok"))
    )
    stale_wave = bool(q.get("stale_wave_approval"))
    has_in_flight = bool(sent_takes or (live.get("watch_txs") or []) or (live.get("watch_jobs") or []))

    if ready_takes:
        primary = "receipt_ready"
    elif pending_active:
        primary = "approval_needed"
    elif awaiting_takes:
        primary = "awaiting_receipt"
    elif has_in_flight:
        primary = "in_flight_tx_or_job"
    elif stale_wave:
        primary = "stale_wave_approval"
    elif v2_upgrading:
        primary = "swaps_upgrading_v2"
    elif swaps_paused:
        primary = "swaps_paused"
    elif q.get("active"):
        primary = "queue_watching"
    else:
        primary = "idle"

    return {
        "primary": primary,
        "swaps_paused": swaps_paused,
        "swaps_upgrading_v2": v2_upgrading,
        "stale_wave_approval": stale_wave,
        "pending_count": len(pending_active),
        "ready_receipt_count": len(ready_takes),
        "awaiting_receipt_count": len(awaiting_takes),
        "in_flight_count": len(sent_takes) + len(live.get("watch_txs") or []) + len(live.get("watch_jobs") or []),
        "queue_active": bool(q.get("active")),
    }


def _swaps_status_line(pw: Dict[str, Any]) -> str:
    if not pw or not pw.get("ok"):
        return "• POASwap: Live status unreachable right now"
    ep = f" · Epoch {pw['open_epoch']}" if pw.get("open_epoch") is not None else ""
    close_s = f" (next close in {format_countdown(pw['next_close_in_s'])})" if pw.get("next_close_in_s") is not None else ""
    offers = f" · {pw['open_offer_count']} open offer(s)" if pw.get("open_offer_count") is not None else ""
    if pw.get("swap_available") is False:
        if pw.get("swaps_code") == "v1_off" or pw.get("swaps_state") == "upgrading":
            v2_note = "Swap v2 is LIVE (`v2_write_ok`)" if pw.get("v2_write_ok") else "Swap v2 cutover in progress"
            since = f" since {pw['swaps_since_pt']}" if pw.get("swaps_since_pt") else ""
            return f"• POASwap: Swap v1 paused{since} — {v2_note}{offers}{ep}{close_s}"
        return f"• POASwap: Paused ({pw.get('swaps_reason') or 'upstream pause'}){offers}{ep}{close_s}"
    light = "🟢" if pw.get("trade_window_light") == "green" else "🟡"
    return f"• POASwap: {light} Live & ready{offers}{ep}{close_s}"


def render_state_buttons(
    state_key: str,
    *,
    text: Optional[str] = None,
    live: Optional[Dict[str, Any]] = None,
) -> Tuple[str, List[List[Dict[str, str]]]]:
    """Return `(message_text, inline_rows)` tailored to any POASWAP-AGENT task state."""
    key = str(state_key or "idle").strip().lower().replace("_", "-")
    rfq_cb = _rfq_callback()
    pending_active = (live or {}).get("pending_active") or []
    first_hint = str((pending_active[0] or {}).get("confirm_hint") or "auto") if pending_active else "auto"

    if key in ("receipt-ready",):
        msg = text or "⚡ Seller signed your release receipt — complete this swap before the hold expires."
        rows = [
            [{"text": "✅ Complete Swap Take", "callback_data": "psw:confirm:sc_take_complete"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}],
            [{"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        ]
    elif key in ("approval-needed", "confirm"):
        msg = text or "⚠️ Approval needed — review the details above and tap before the countdown ends (0 funds spent yet)."
        rows = [
            [{"text": "✅ Approve Pending", "callback_data": f"psw:confirm:{first_hint}"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
            [{"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}],
        ]
    elif key in ("awaiting-receipt",):
        msg = text or "⏳ Waiting on seller receipt (0 SOL spent yet) — auto-checks every ~1m."
        rows = [
            [{"text": "🔄 Check Now", "callback_data": "psw:takes_poll"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}],
            [{"text": "📊 Book & Price", "callback_data": "psw:book"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
        ]
    elif key in ("in-flight", "in-flight-tx-or-job"):
        msg = text or "📡 Transaction / job is in-flight — DO NOT RESEND while confirmations settle."
        rows = [
            [{"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
            [{"text": "💳 Wallet Balances", "callback_data": "psw:balances"}],
        ]
    elif key in ("stale-wave", "stale-wave-approval"):
        msg = text or "⚠️ Previous wave approval expired before tap (0 funds spent). Choose how to proceed:"
        rows = [
            [{"text": "⚡ Re-Stage Wave", "callback_data": "psw:restage_wave"}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}],
            [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
        ]
    elif key in ("swaps-upgrading-v2",):
        msg = text or (
            "🟢 Swap v2 Ready (Swap v1 paused on poaswap.io).\n"
            "• New buys/sells automatically use Swap v2 (`v: 2`, attested release — no seller receipt wait).\n"
            "• Choose your next action:"
        )
        rows = [
            [{"text": "⚡ Buy Best 2 POA (v2)", "callback_data": "psw:stage_buy2"}, {"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}],
            [{"text": "📊 Book & Price", "callback_data": "psw:book"}, {"text": "🧭 Other Actions", "callback_data": "psw:direction_menu"}],
        ]
    elif key in ("blocked-upstream", "swaps-paused"):
        msg = text or "⚠️ Upstream service is temporarily paused or busy (0 funds spent). Choose how to proceed:"
        rows = [
            [{"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}],
            [{"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
        ]
    elif key in ("retry-safe",):
        msg = text or "⚠️ Transient error — 0 funds spent. Safe to retry or switch route:"
        rows = [
            [{"text": "🔄 Refresh & Retry", "callback_data": "psw:refresh_all"}, {"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}],
            [{"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}],
        ]
    elif key in ("partial-batch",):
        msg = text or "🟡 Batch finished with some items needing attention — pick your next step:"
        rows = [
            [{"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}, {"text": "🧹 Scan Expired Offers", "callback_data": "psw:stage_cancels"}],
            [{"text": "📜 My Swaps", "callback_data": "psw:my_swaps"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
        ]
    elif key in ("needs-direction", "direction"):
        msg = text or "🧭 Choose how you want POASWAP-AGENT to proceed:"
        rows = [
            [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}],
            [{"text": "🔁 Wave Queue (8 asks)", "callback_data": "psw:queue_pick:8"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}],
            [{"text": "🧹 Cancel Expired", "callback_data": "psw:stage_cancels"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}],
        ]
    elif key in ("queue-watching",):
        msg = text or "🔁 Wave Queue is watching for matching sellers (0 unapproved spends)."
        rows = [
            [{"text": "⚡ Stage Wave Now", "callback_data": "psw:restage_wave"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}],
            [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
        ]
    else:
        msg = text or "✅ All clear — no stuck tasks or pending approvals."
        rows = [
            [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🔁 Wave Queue (8 asks)", "callback_data": "psw:queue_pick:8"}],
            [{"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}, {"text": "📊 Book & Price", "callback_data": "psw:book"}],
        ]
    return msg, rows


def render_live_status_board(live: Dict[str, Any]) -> Tuple[str, List[List[Dict[str, str]]]]:
    """Build the unified Live Status & ETA Board with exact countdowns and state-aware buttons."""
    cls = classify_action_state(live)
    primary = cls["primary"]
    pw = live.get("poaswap") or {}
    q = live.get("buy_queue") or {}
    timings = live.get("timings") or {}
    pending = live.get("pending_active") or []
    takes = live.get("takes_active") or []
    txs = live.get("watch_txs") or []
    jobs = live.get("watch_jobs") or []

    header_map = {
        "receipt_ready": "⚡ Action Needed NOW — Receipt Ready",
        "approval_needed": "⏳ Approval Needed — Countdown Active",
        "awaiting_receipt": "⏳ Active POA Buy — Waiting on Seller",
        "in_flight_tx_or_job": "📡 In-Flight Tx / Job — Settling",
        "stale_wave_approval": "⚠️ Wave Approval Expired — Choose Next Step",
        "swaps_upgrading_v2": "🟢 Swap v2 Live · Swap v1 Paused",
        "swaps_paused": "⏸️ POASwap Temporarily Paused",
        "queue_watching": "🔁 Wave Queue Active — Watching Book",
        "idle": "✅ POASWAP-AGENT — Live Status (All Clear)",
    }
    lines: List[str] = [f"{header_map.get(primary, '📊 Live Status')} ({live.get('clock_hms', '?')})"]
    lines.append(_swaps_status_line(pw))

    # Pending approvals with expiry countdowns
    if pending:
        lines.append("")
        lines.append(f"🔐 Pending Approvals ({len(pending)} — 0 funds spent yet):")
        for p in pending[:3]:
            rem = format_countdown(p.get("remaining_s"))
            eta_hm = format_clock_hm(p.get("expires_at"))
            lines.append(f"• {p['summary']} — expires in {rem} (~{eta_hm})")

    # Active self-custody takes with elapsed, hold remaining, and live median/p90 ETAs
    if takes:
        lines.append("")
        lines.append(f"🛒 Active Buys ({len(takes)}):")
        for t in takes[:4]:
            oid = short_id(t["offer_id"], 6, 4)
            poa_s = format_poa_human(t.get("poa_amount"))
            pay_s = f"{t.get('want_amount')} {t.get('asset')}"
            if t["stage"] == "receipt_ready":
                lines.append(
                    f"• ⚡ {oid}: {poa_s} POA ({pay_s}) — Receipt verified! "
                    f"{format_countdown(t.get('hold_left_s'))} left to finish"
                )
            elif t["stage"] == "v2_reserved":
                lines.append(
                    f"• ⏳ {oid}: {poa_s} POA ({pay_s}) — v2 reserved · node broadcasting payment "
                    f"({format_countdown(t.get('hold_left_s'))} window)"
                )
            elif t["stage"] == "v2_broadcast":
                lines.append(
                    f"• 📡 {oid}: {poa_s} POA ({pay_s}) — v2 payment broadcast {format_countdown(t.get('elapsed_s'))} ago "
                    f"(finality ~1–2m)"
                )
            elif t["stage"] == "v2_landed":
                lines.append(
                    f"• ⏳ {oid}: {poa_s} POA ({pay_s}) — v2 payment landed · node writing attested fill"
                )
            elif t["stage"] == "broadcast_sent":
                eta_s = format_countdown(t.get("typical_eta_s"))
                lines.append(
                    f"• 📡 {oid}: {poa_s} POA ({pay_s}) — Payment sent {format_countdown(t.get('elapsed_s'))} ago "
                    f"(typical fill ~{eta_s})"
                )
            else:
                med_s = format_countdown(t.get("typical_eta_s"))
                p90_s = format_countdown(t.get("p90_eta_s"))
                lines.append(
                    f"• ⏳ {oid}: {poa_s} POA ({pay_s}) — waiting {format_countdown(t.get('elapsed_s'))} · "
                    f"hold left {format_countdown(t.get('hold_left_s'))} · seller ETA ~{med_s} (p90 {p90_s})"
                )

    # Active multi-wave buy queue + stuck-flag warning
    if q.get("active"):
        bar = format_progress_bar(q.get("completed_fills") or 0, q.get("target_fills") or 1)
        skip_s = " · Skip AFK ON" if q.get("skip_afk") else ""
        cap_s = f" <= {q['max_price']}" if q.get("max_price") is not None else ""
        lines.append("")
        lines.append(f"🔁 Wave Queue: {bar}{cap_s}{skip_s} ({q.get('pair', 'SOL-solana')})")
        if q.get("stale_wave_approval"):
            stuck_for = format_countdown(q.get("last_prompt_age_s"))
            lines.append(f"• ⚠️ Wave #{q.get('waves_staged', 0)} approval expired {stuck_for} ago (0 funds spent) — tap Heal/Re-Stage or Stop!")
        elif q.get("awaiting_user_tap"):
            lines.append(f"• Waiting for your ✅ Approve Swap tap (staged {format_countdown(q.get('last_prompt_age_s'))} ago)")
        else:
            lines.append("• Auto-stages next 2-offer wave when open slot & matching seller exist")

    # Background ledger txs & 202 queued jobs
    if txs or jobs or live.get("watch_swaps_count"):
        lines.append("")
        lines.append("📡 Background Watches (DO NOT RESEND):")
        for tx in txs[:3]:
            lines.append(
                f"• Tx {short_id(tx['txid'], 6, 4)} ({tx['wallet']}): {tx['state']} · "
                f"{format_countdown(tx['elapsed_s'])} elapsed · next check {format_countdown(tx['next_poll_in_s'])}"
            )
        for job in jobs[:3]:
            lines.append(
                f"• Job {job['job_prefix']}… ({job['op']}): "
                f"{format_countdown(job['elapsed_s'])} elapsed · expires in {format_countdown(job['expires_in_s'])}"
            )
        if live.get("watch_swaps_count"):
            lines.append(f"• Tracking {live['watch_swaps_count']} hosted/maker swap(s)")

    # Expired pending pointers waiting cleanup
    exp_list = live.get("pending_expired") or []
    if exp_list:
        lines.append(f"• 🧹 {len(exp_list)} expired approval pointer(s) ready to clear (0 funds spent)")

    # Compact market timing & deploy/sync footer
    med_rcpt = format_countdown(timings.get("take_to_receipt_med_s"))
    p90_rcpt = format_countdown(timings.get("take_to_receipt_p90_s"))
    dep = live.get("deploy") or {}
    up = live.get("upstream_sync") or {}
    meta_parts: List[str] = []
    if dep.get("commit"):
        meta_parts.append(f"Build {dep['commit']}")
    if up.get("api_version"):
        meta_parts.append(f"API v{up['api_version']}")
    if up.get("next_sync_in_s") is not None:
        meta_parts.append(f"sync in {format_countdown(up['next_sync_in_s'])}")
    lines.append("")
    lines.append(f"⏱️ Typical seller sign: ~{med_rcpt} (p90 {p90_rcpt})")
    if meta_parts:
        lines.append("• " + " · ".join(meta_parts))

    _, rows = render_state_buttons(primary, live=live)
    # Surface Heal button when stuck wave or expired pointers exist while another primary state wins
    if (cls["stale_wave_approval"] or exp_list) and primary != "stale_wave_approval":
        rows.append([{"text": "🧹 Heal Stale Queue", "callback_data": "psw:heal_queue"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}])
    # Always cap message length cleanly for Telegram
    text_out = "\n".join(lines)[:3780]
    return text_out, rows


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Live Status, ETA & State-Aware Button Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("board", help="Render or send the live status & ETA board")
    p_b.add_argument("--card", action="store_true")
    p_b.add_argument("--notify", action="store_true")
    p_b.add_argument("--json", action="store_true")
    p_b.add_argument("--offline", action="store_true")

    p_s = sub.add_parser("check-stale", help="Detect (and optionally heal) expired approvals & stuck wave flags")
    p_s.add_argument("--heal", action="store_true")
    p_s.add_argument("--notify", action="store_true")
    p_s.add_argument("--json", action="store_true")
    p_s.add_argument("--offline", action="store_true")
    p_s.add_argument("--stale-after", type=int, default=DEFAULT_STALE_WAVE_S)

    p_n = sub.add_parser("next-buttons", help="Emit state-specific inline buttons for approval or direction")
    p_n.add_argument("--state", default="auto")
    p_n.add_argument("--text", default=None)
    p_n.add_argument("--notify", action="store_true")
    p_n.add_argument("--json", action="store_true")
    p_n.add_argument("--offline", action="store_true")

    args = parser.parse_args()
    if args.cmd == "board":
        live = collect_live_state(include_network=not args.offline)
        text, rows = render_live_status_board(live)
        tg_res = None
        if args.notify:
            from poaswap_notify import send_inline

            tg_res = send_inline(text, rows)
        if args.card and not args.json:
            print(text)
        else:
            out: Dict[str, Any] = {"ok": True, "state": classify_action_state(live), "text": text, "inline_rows": rows, "live": live}
            if tg_res is not None:
                out["telegram_sent"] = bool(tg_res.get("ok"))
            print(json.dumps(out, indent=2))
        return 0

    if args.cmd == "check-stale":
        if args.heal:
            res = heal_stale_approvals_and_queue(stale_wave_after_s=args.stale_after)
        else:
            live = collect_live_state(include_network=not args.offline, stale_wave_after_s=args.stale_after)
            res = {
                "ok": True,
                "healed": False,
                "stale_wave_approval": bool((live.get("buy_queue") or {}).get("stale_wave_approval")),
                "expired_pending": live.get("pending_expired") or [],
                "wave_queue": live.get("buy_queue") or {},
                "funds_spent": 0,
            }
        if args.notify and (res.get("healed") or res.get("stale_wave_approval") or res.get("expired_pending")):
            from poaswap_notify import send_inline

            live_now = collect_live_state(include_network=not args.offline, stale_wave_after_s=args.stale_after)
            cls = classify_action_state(live_now)
            state_k = "swaps-upgrading-v2" if cls["swaps_upgrading_v2"] else "stale-wave"
            msg_t, btn_rows = render_state_buttons(state_k, live=live_now)
            if args.heal:
                notes = []
                if res.get("pruned_pending"):
                    notes.append(f"cleared {len(res['pruned_pending'])} expired approval(s)")
                if res.get("healed_wave"):
                    notes.append("unstuck Wave Queue awaiting flag")
                msg_t = f"🧹 Healed ({', '.join(notes)} · 0 funds spent).\n{msg_t}"
            tg_res = send_inline(msg_t, btn_rows)
            res["telegram_sent"] = bool(tg_res.get("ok"))
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "next-buttons":
        live = collect_live_state(include_network=not args.offline)
        state_key = args.state
        if state_key == "auto":
            state_key = classify_action_state(live)["primary"]
        msg_t, btn_rows = render_state_buttons(state_key, text=args.text, live=live)
        tg_res = None
        if args.notify:
            from poaswap_notify import send_inline

            tg_res = send_inline(msg_t, btn_rows)
        out_n: Dict[str, Any] = {"ok": True, "state": state_key, "text": msg_t, "inline_rows": btn_rows}
        if tg_res is not None:
            out_n["telegram_sent"] = bool(tg_res.get("ok"))
        print(json.dumps(out_n, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
