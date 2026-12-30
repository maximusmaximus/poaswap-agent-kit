#!/usr/bin/env python3
"""
poaswap_watch.py — 1-Minute Non-Blocking Background POASwap Order & Transaction Watcher.

Advances every entry in `~/.poaswap/watch_queue.json` while keeping minepoa.com request volume tiny
and sending Telegram notifications STRICTLY for POASwap orders, swaps, and POA transactions:
1. `items`: Advances active native POA / swap txs, retires `PEER_FINAL` / `CHECKPOINT_COVERED` /
   `REJECTED_DEFINITIVE` cleanly (plus stale >24h entries), and throttles per-tx polls (120s, max
   15/tick) so finalized txs never accumulate or hammer `minepoa.com`.
2. `jobs`: Polls persisted `202` minepoa queued jobs strictly same-origin (`allow_redirects=False`).
3. `swaps`: Fetches live `https://minepoa.com/api/swaps` ONCE per tick for authoritative maker
   offer states (batched single `expired-offers` button card when offers lapse; immediate fill
   alerts) and checks taker `receipt_ready` with `receipt-ready` buttons.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import format_micros_to_poa, parse_poa_to_micros
from poa_http import format_poa_human, http_request_json, short_id
from poa_tx_guard import (
    MINEPOA_BASE,
    STATE_CHECKPOINT_COVERED,
    STATE_PEER_FINAL,
    STATE_REJECTED_DEFINITIVE,
    classify_tx_state,
    fetch_receipt_guarded,
    http_get_json_with_headers,
    inspect_checkpoint_health,
    load_watch_queue,
    save_watch_queue,
    validate_minepoa_job_url,
)
from poaswap_cli import rest_get
from poaswap_keys import load_hosted_account
from poaswap_notify import notify_process_completed, notify_process_failed, send_inline, send_preset, send_telegram
from poaswap_status import (
    classify_action_state,
    collect_live_state,
    format_countdown,
    heal_stale_approvals_and_queue,
    render_state_buttons,
)

TERMINAL_SWAP_STAGES = frozenset({"filled", "released", "expired", "cancelled", "refunded", "failed", "delisted"})
TX_POLL_INTERVAL_S = 120
TX_STALE_RETIRE_S = 86400
MAX_TX_CHECKS_PER_TICK = 15


def _update_native_journal(txid: str, new_state: str, meta: Dict[str, Any]) -> None:
    p = get_state_dir() / "journal" / "native" / f"{txid}.json"
    if not p.exists():
        return
    try:
        rec = json.loads(p.read_text(encoding="utf-8"))
        rec["state"] = new_state
        rec["do_not_resend"] = meta.get("do_not_resend", True)
        rec["last_checked_at"] = int(time.time())
        rec["last_check"] = meta
        p.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def process_txs(q: Dict[str, Any]) -> Dict[str, Any]:
    items = q.get("items") or {}
    if not items:
        return {"checked": 0, "retired": 0}
    now_s = int(time.time())
    retired = 0

    # 1. Immediately retire already-finalized or >24h stale entries without burning HTTP calls
    for txid in list(items.keys()):
        it = items[txid]
        st = str(it.get("state") or "")
        created_at = int(it.get("created_at") or now_s)
        if st == STATE_CHECKPOINT_COVERED:
            del items[txid]
            retired += 1
        elif st == STATE_PEER_FINAL and (it.get("notified_peer_final") or it.get("quiet_watch")):
            del items[txid]
            retired += 1
        elif now_s - created_at >= TX_STALE_RETIRE_S:
            del items[txid]
            retired += 1

    due_ids = [
        txid
        for txid, it in sorted(items.items(), key=lambda kv: int((kv[1] or {}).get("updated_at") or 0))
        if now_s >= int((it or {}).get("next_poll_ts") or 0)
    ][:MAX_TX_CHECKS_PER_TICK]
    if not due_ids:
        return {"checked": 0, "retired": retired, "remaining": len(items)}

    cp = inspect_checkpoint_health()
    cp_h = cp.get("checkpoint_height")
    k_q = int(cp.get("quorum_k") or 5)
    unique_addrs = sorted({str(items[tid].get("from_addr") or "") for tid in due_ids if items[tid].get("from_addr")})
    addr_cache: Dict[str, Dict[str, Any]] = {}

    def _fetch_addr(a: str) -> None:
        c, d, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{a}", timeout=8)
        addr_cache[a] = d if (c == 200 and isinstance(d, dict)) else {}

    with ThreadPoolExecutor(max_workers=min(4, max(1, len(unique_addrs)))) as ex:
        list(ex.map(_fetch_addr, unique_addrs))

    peer_final_alerts: List[Dict[str, Any]] = []
    for txid in due_ids:
        it = items[txid]
        ad = addr_cache.get(it.get("from_addr", ""), {})
        addr_tx = next((t for t in (ad.get("txs") or []) if isinstance(t, dict) and t.get("id") == txid), None)
        rcpt_res = fetch_receipt_guarded(txid)
        verdict = classify_tx_state(
            receipt=rcpt_res.get("receipt") if rcpt_res.get("ok") else None,
            addr_tx=addr_tx,
            current_checkpoint_height=cp_h,
            k_quorum=k_q,
            prior_state=it.get("state"),
            tx_nonce=it.get("nonce") if isinstance(it.get("nonce"), int) else None,
            receipt_not_found=bool(rcpt_res.get("not_found")),
        )
        new_st = verdict["state"]
        it["state"] = new_st
        it["do_not_resend"] = verdict.get("do_not_resend", True)
        it["updated_at"] = now_s
        it["next_poll_ts"] = now_s + TX_POLL_INTERVAL_S
        _update_native_journal(txid, new_st, verdict)

        is_quiet = bool(it.get("quiet_watch")) or str(it.get("tx_type") or "") == "chains-update"
        if new_st == STATE_REJECTED_DEFINITIVE:
            if not is_quiet:
                el_s = format_countdown(max(0, now_s - int(it.get("created_at") or now_s)))
                notify_process_failed(
                    f"POA Tx {short_id(txid)} ({el_s})",
                    error_code=str(verdict.get("reject_code") or "REJECTED"),
                    reason=str(verdict.get("reject_hint") or "Rejected by ledger"),
                    safety_status="🛡️ 0 POA spent — safe to rebuild with fresh nonce.",
                    preset="retry-safe",
                )
            del items[txid]
            retired += 1
        elif new_st in (STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED):
            if not it.get("notified_peer_final") and not is_quiet:
                it["notified_peer_final"] = True
                peer_final_alerts.append(it)
            del items[txid]
            retired += 1

    if len(peer_final_alerts) == 1:
        it = peer_final_alerts[0]
        el_s = format_countdown(max(0, now_s - int(it.get("created_at") or now_s)))
        notify_process_completed(
            f"POA {it.get('tx_type', 'transfer')} final ({it.get('wallet_alias')} · {el_s})",
            summary=f"{format_poa_human(it.get('amount_poa'))} POA -> {short_id(it.get('to_addr'))}",
            receipt=short_id(it.get("txid")),
            preset="live-status",
        )
    elif len(peer_final_alerts) > 1:
        send_preset("live-status", text=f"✅ {len(peer_final_alerts)} POA transactions confirmed peer-final.")
    return {"checked": len(due_ids), "retired": retired, "remaining": len(items)}


def process_jobs(q: Dict[str, Any]) -> Dict[str, Any]:
    jobs = q.get("jobs") or {}
    if not jobs:
        return {"checked": 0}
    now_s = int(time.time())
    done_cnt = 0
    for jid in list(jobs.keys()):
        job = jobs[jid]
        if now_s < int(job.get("next_poll_ts") or 0):
            continue
        ok_u, resolved = validate_minepoa_job_url(str(job.get("poll_url") or ""))
        if not ok_u:
            del jobs[jid]
            continue
        c, resp, _ = http_request_json("GET", resolved, timeout=12.0, allow_redirects=False)
        job["updated_at"] = now_s
        if c == 202 and isinstance(resp, dict):
            ra = max(5, int(resp.get("retry_after_seconds") or job.get("retry_after_s") or 10))
            job["next_poll_ts"] = now_s + ra
            continue
        if c == 200 and isinstance(resp, dict) and resp.get("state") == "done":
            notify_process_completed(f"Queued {job.get('op')} finished", summary=short_id(job.get("offer_id") or jid[:8]))
            del jobs[jid]
            done_cnt += 1
        elif c == 408:
            el_s = format_countdown(max(0, now_s - int(job.get("created_at") or now_s)))
            notify_process_failed(
                f"Queued {job.get('op')} expired ({el_s})",
                error_code="JOB_EXPIRED_408",
                reason="Sat in queue past 30m — do not auto-resubmit; check state first.",
                safety_status="🔒 Verify live status before taking any new action.",
                preset="in-flight-watch",
            )
            del jobs[jid]
            done_cnt += 1
        elif c in (404, 410):
            el_s = format_countdown(max(0, now_s - int(job.get("created_at") or now_s)))
            send_preset("in-flight-watch", text=f"🟡 Queued {job.get('op')} job forgotten after {el_s} (HTTP {c}) — verify live status before acting.")
            del jobs[jid]
            done_cnt += 1
        else:
            if now_s - int(job.get("created_at") or now_s) > 2100:
                send_preset("in-flight-watch", text=f"🟡 Queued {job.get('op')} status UNKNOWN after 35m — DO NOT resubmit; tap Refresh Status.")
                del jobs[jid]
                done_cnt += 1
            else:
                job["next_poll_ts"] = now_s + 60
    return {"checked": len(jobs) + done_cnt, "completed": done_cnt}


def _fetch_live_swaps_map() -> Dict[str, Dict[str, Any]]:
    """Fetch authoritative `minepoa.com/api/swaps` once per watcher cycle."""
    code, body, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swaps", timeout=15.0)
    raw = body if isinstance(body, list) else ((body.get("offers") or body.get("swaps") or []) if isinstance(body, dict) else [])
    if code != 200 or not isinstance(raw, list):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for o in raw:
        if isinstance(o, dict):
            oid = str(o.get("offer_id") or o.get("id") or "").strip().lower()
            if oid:
                out[oid] = o
    return out


def process_swaps(q: Dict[str, Any]) -> Dict[str, Any]:
    swaps = q.get("swaps") or {}
    if not swaps:
        return {"checked": 0, "retired": 0}
    now_s = int(time.time())
    due_keys = [k for k, sw in swaps.items() if now_s >= int((sw or {}).get("next_poll_ts") or 0)]
    if not due_keys:
        return {"checked": 0, "retired": 0, "remaining": len(swaps)}

    live_map = _fetch_live_swaps_map()
    retired = 0
    newly_expired: List[Dict[str, Any]] = []
    newly_filled_swaps: List[Dict[str, Any]] = []

    for key in due_keys:
        sw = swaps[key]
        oid = str(sw.get("offer_id") or "").strip().lower()
        ref = str(sw.get("ref") or "")
        role = str(sw.get("role") or "taker")
        prev_stage = str(sw.get("last_stage") or "")

        # 1. Taker receipt_ready check (immediate button alert when seller signs)
        if role == "sc_taker":
            # Self-custody takes are tracked & polled directly by process_sc_takes()
            continue
        receipt_ready = False
        if role == "taker" and ref and sw.get("account_alias"):
            try:
                _, doc = load_hosted_account(sw["account_alias"])
                qs = urllib.parse.urlencode({"offer": oid, "ref": ref})
                cr, rr, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/hosted/swap-receipt?{qs}", headers={"Authorization": f"Bearer {doc['api_key']}"}, timeout=10.0)
                if cr == 200 and isinstance(rr, dict) and rr.get("receipt_ready") is True:
                    receipt_ready = True
            except Exception:
                pass

        # 2. Authoritative live state: use single-fetch minepoa.com/api/swaps for makers; fallback to /check for takers
        live_offer = live_map.get(oid)
        if role == "maker" and live_offer is not None:
            stage = str(live_offer.get("state") or live_offer.get("status") or prev_stage or "Unknown")
        elif role == "maker" and live_map and oid not in live_map:
            # Offer disappeared from live /api/swaps (settled or cancelled); confirm via /check once before retiring
            c, chk = rest_get("/check", {"offer": oid})
            stage = str((chk or {}).get("stage") or "cancelled") if (c == 200 and isinstance(chk, dict)) else "cancelled"
        else:
            params: Dict[str, Any] = {"offer": oid}
            if ref:
                params["ref"] = ref
            c, chk = rest_get("/check", params)
            stage = str((chk or {}).get("stage") or prev_stage or "Unknown") if (c == 200 and isinstance(chk, dict)) else (prev_stage or "Unknown")

        if receipt_ready and not sw.get("receipt_ready_notified"):
            sw["receipt_ready_notified"] = True
            send_preset(
                "receipt-ready",
                text=(
                    f"⚡ Swap Receipt Ready ({short_id(oid, 6, 4)})\n"
                    f"• Seller signed your release receipt for {format_poa_human(sw.get('poa_amount'))} POA ({sw.get('want_summary')}).\n"
                    f"• Tap Complete Swap Take to run final broadcast & settle:"
                ),
            )
        elif stage and stage.lower() != prev_stage.lower():
            sw["last_stage"] = stage
            sw["poll_interval_s"] = 60
            low = stage.lower()
            if any(term in low for term in TERMINAL_SWAP_STAGES):
                if "fill" in low or "release" in low:
                    newly_filled_swaps.append({
                        "offer_id": oid,
                        "role": role,
                        "wallet": sw.get("account_alias") or "?",
                        "stage": stage,
                        "poa_amount": (live_offer or {}).get("poa_locked") or sw.get("poa_amount") or "0",
                        "want_summary": sw.get("want_summary") or "",
                    })
                elif role == "maker" and "expir" in low:
                    newly_expired.append({
                        "offer_id": oid,
                        "wallet": sw.get("account_alias") or "?",
                        "poa_amount": (live_offer or {}).get("poa_locked") or sw.get("poa_amount") or "0",
                    })
                elif "cancel" not in low and "refund" not in low:
                    send_telegram(f"ℹ️ Swap {short_id(oid, 6, 4)} -> {stage}")
                del swaps[key]
                retired += 1
                continue
            elif role == "taker":
                send_telegram(f"🔄 Swap {short_id(oid, 6, 4)} stage: {stage}")

        iv = min(300, max(120, int(sw.get("poll_interval_s") or 120) + 60))
        sw["poll_interval_s"] = iv
        sw["next_poll_ts"] = now_s + iv
        sw["updated_at"] = now_s

    if newly_filled_swaps:
        if len(newly_filled_swaps) == 1:
            it = newly_filled_swaps[0]
            notify_process_completed(
                f"Swap {it['stage']}",
                summary=f"{short_id(it['offer_id'], 6, 4)} ({it['wallet']}) · {format_poa_human(it['poa_amount'])} POA",
            )
        else:
            tot_m = 0
            for it in newly_filled_swaps:
                try:
                    tot_m += parse_poa_to_micros(str(it["poa_amount"]), allow_zero=True)
                except Exception:
                    pass
            lines_f = [
                f"✅ {len(newly_filled_swaps)} Stacked Swap Order(s) Settled",
                f"• Total: {format_poa_human(format_micros_to_poa(tot_m))} POA",
            ]
            for it in newly_filled_swaps[:10]:
                ws = f" ({it['want_summary']})" if it.get("want_summary") else ""
                lines_f.append(f"• {it['wallet']} {short_id(it['offer_id'], 6, 4)}: {format_poa_human(it['poa_amount'])} POA{ws}")
            if len(newly_filled_swaps) > 10:
                lines_f.append(f"• …+{len(newly_filled_swaps) - 10} more")
            send_preset("live-status", text="\n".join(lines_f))

    if newly_expired:
        tot_m = 0
        for it in newly_expired:
            try:
                tot_m += parse_poa_to_micros(str(it["poa_amount"]), allow_zero=True)
            except Exception:
                pass
        wallets = sorted({str(it["wallet"]) for it in newly_expired if it.get("wallet")})
        w_str = ", ".join(wallets) if len(wallets) <= 6 else f"{wallets[0]}–{wallets[-1]} ({len(wallets)} wallets)"
        send_preset(
            "expired-offers",
            text=(
                f"🧹 {len(newly_expired)} POASwap Offer(s) Expired\n"
                f"• Locked in escrow: {format_poa_human(format_micros_to_poa(tot_m))} POA ({w_str})\n"
                f"• Tap Cancel Expired Offers to unlock all in one batch (0% fee):"
            ),
        )

    return {"checked": len(due_keys), "retired": retired, "expired_notified": len(newly_expired), "remaining": len(swaps)}


def process_sc_takes(q: Dict[str, Any]) -> Dict[str, Any]:
    """
    Poll awaiting_receipt self-custody POA buys (`POST /api/swap-receipt-read` via signed coord-req),
    verify maker receipts cryptographically offline, stage 1-tap `pending_sc_complete.json`,
    send `receipt-ready` Telegram buttons (or clean 0-SOL-spent voided alerts), and auto-stage
    the next wave of any active `sc-buy-queue` whenever slots free up (NEVER unapproved spends).
    """
    from poaswap_exec import (
        _stage_sc_complete_pointer,
        build_rfq_fallback_callback,
        list_sc_takes,
        load_buy_queue,
        maybe_prompt_next_buy_wave,
        poll_sc_take_receipt,
        poll_sc_take_v2,
        resign_sc_take_v2,
        save_buy_queue,
        save_sc_take,
        upsert_sc_takes_progress_card,
    )

    heal_rep = heal_stale_approvals_and_queue()
    healed_wave = bool(heal_rep.get("healed_wave"))
    if healed_wave:
        q_healed = load_buy_queue() or {}
        now_h = int(time.time())
        last_notif = int(q_healed.get("last_expired_wave_notified_at") or 0)
        if not last_notif or (now_h - last_notif) >= 900:
            live_h = collect_live_state(include_network=True, now_ts=now_h)
            cls_h = classify_action_state(live_h)
            st_key = "swaps-upgrading-v2" if cls_h["swaps_upgrading_v2"] else "stale-wave"
            w_info = heal_rep.get("wave_info") or {}
            stuck_s = format_countdown(w_info.get("stuck_for_s"))
            head_msg = (
                f"⚠️ Wave #{w_info.get('waves_staged', 0)} approval expired {stuck_s} ago (0 funds spent) — queue unstuck.\n"
                + (
                    "• POASwap Swap v1 is paused while Swap v2 is live (`v2_write_ok`). Stop queue or wait for Swap v2 update."
                    if cls_h["swaps_upgrading_v2"]
                    else "• Choose below to re-stage a fresh wave, skip AFK sellers, post an RFQ, or stop the queue:"
                )
            )
            msg_h, rows_h = render_state_buttons(st_key, text=head_msg, live=live_h)
            send_inline(msg_h, rows_h)
            q_healed["last_expired_wave_notified_at"] = now_h
            save_buy_queue(q_healed)
            return {
                "checked": 0,
                "receipt_ready": 0,
                "voided": 0,
                "healed": heal_rep,
                "stale_wave_notified": True,
                "swaps_upgrading_v2": bool(cls_h["swaps_upgrading_v2"]),
            }

    takes = list_sc_takes()
    if not takes:
        q_doc = load_buy_queue()
        if q_doc and q_doc.get("active"):
            wres = maybe_prompt_next_buy_wave(completed_delta=0, notify=True, force_stage=False)
            out_empty: Dict[str, Any] = {"checked": 0, "receipt_ready": 0, "voided": 0, "wave_queue": wres}
            if heal_rep.get("healed"):
                out_empty["healed"] = heal_rep
            return out_empty
        return {"checked": 0, "receipt_ready": 0, "voided": 0, **({"healed": heal_rep} if heal_rep.get("healed") else {})}
    checked = 0
    newly_ready: List[Dict[str, Any]] = []
    newly_filled_v2: List[Dict[str, Any]] = []
    newly_voided_v2: List[Dict[str, Any]] = []
    manual_resign_needed: List[Dict[str, Any]] = []
    auto_resigned_wallets: set[str] = set()
    auto_resigned_count = 0
    auto_resign_posted_this_tick = False
    v2_backoff_until = int(q.get("v2_resign_backoff_until") or 0)
    voided = 0
    swaps = q.get("swaps") or {}
    now_s = int(time.time())

    for t in sorted(takes, key=lambda x: int(x.get("created_at") or 0)):
        st = str(t.get("stage") or "")
        oid = str(t.get("offer_id") or "").lower()
        if st in ("fill_submitted", "voided"):
            # Retire stale sc_taker watch_queue shadow entry if present
            for k in list(swaps.keys()):
                if oid and oid in k.lower() and str((swaps.get(k) or {}).get("role") or "") == "sc_taker":
                    del swaps[k]
            continue
        if st in ("v2_reserved", "v2_broadcast", "v2_landed"):
            pr2 = poll_sc_take_v2(t, min_interval_s=15)
            st2 = pr2.get("status")
            if st2 == "throttled":
                continue
            checked += 1
            if st2 == "fill_submitted" and not t.get("v2_filled_notified"):
                t["v2_filled_notified"] = True
                save_sc_take(t)
                newly_filled_v2.append(t)
            elif st2 == "voided" and not t.get("voided_notified"):
                t["voided_notified"] = True
                save_sc_take(t)
                voided += 1
                newly_voided_v2.append(t)
            elif st2 == "v2_resign_needed":
                w_key = str(t.get("taker_address") or t.get("taker_wallet") or "")
                attempts = int(t.get("auto_resign_attempts") or 0)
                last_try = int(t.get("last_auto_resign_ts") or 0)
                if attempts < 3:
                    # Global 429 backoff + max 1 auto-resign POST per tick so we never re-trip minepoa rate limits
                    if auto_resign_posted_this_tick or now_s < v2_backoff_until:
                        continue
                    if w_key in auto_resigned_wallets or (last_try and now_s - last_try < 180):
                        continue
                    auto_resign_posted_this_tick = True
                    r_auto = resign_sc_take_v2(t, dry_run=False)
                    t["last_auto_resign_ts"] = now_s
                    if w_key:
                        auto_resigned_wallets.add(w_key)
                    if r_auto.get("ok"):
                        t["auto_resign_attempts"] = attempts + 1
                        t["v2_resign_notified"] = False
                        t["last_auto_resign_error"] = None
                        save_sc_take(t)
                        q.pop("v2_resign_backoff_until", None)
                        q.pop("v2_resign_backoff_step", None)
                        v2_backoff_until = 0
                        auto_resigned_count += 1
                        continue
                    err_auto = str(r_auto.get("error") or r_auto.get("code") or "resign failed")[:180]
                    code_auto = str(r_auto.get("code") or "").upper()
                    http_auto = int(r_auto.get("http_status") or 0)
                    err_low = err_auto.lower()
                    is_rl = http_auto == 429 or "rate limit" in err_low or "too many" in err_low
                    is_transient = (
                        is_rl
                        or code_auto == "UPSTREAM_UNAVAILABLE"
                        or http_auto in (0, 502, 503, 504)
                        or any(tok in err_low for tok in ("timeout", "timed out", "busy", "temporar"))
                    )
                    if is_rl:
                        # Exponential quiet cooldown: 15m -> 30m -> 60m (no POSTs at all while cooling)
                        step = min(2, int(q.get("v2_resign_backoff_step") or 0))
                        cool_s = (900, 1800, 3600)[step]
                        v2_backoff_until = now_s + cool_s
                        q["v2_resign_backoff_until"] = v2_backoff_until
                        q["v2_resign_backoff_step"] = min(2, step + 1)
                    if not is_transient:
                        t["auto_resign_attempts"] = attempts + 1
                    t["last_auto_resign_error"] = err_auto
                    t["v2_resign_retry_after"] = v2_backoff_until if is_rl else (now_s + 180)
                    save_sc_take(t)
                    if int(t.get("auto_resign_attempts") or 0) < 3 or is_transient:
                        continue
                if not t.get("v2_resign_notified"):
                    t["v2_resign_notified"] = True
                    save_sc_take(t)
                    err_clean = str(t.get("last_auto_resign_error") or pr2.get("error") or "fill receipt missing").strip().rstrip(".")
                    manual_resign_needed.append({"take": t, "reason": err_clean})
            continue
        if st != "awaiting_receipt":
            continue
        pr = poll_sc_take_receipt(t, min_interval_s=15)
        if pr.get("status") == "throttled":
            continue
        checked += 1
        if pr.get("status") == "receipt_ready":
            newly_ready.append(t)
        elif pr.get("status") == "voided" and not t.get("voided_notified"):
            t["voided_notified"] = True
            save_sc_take(t)
            voided += 1
            pair_s = f"{t.get('asset', 'SOL')}-{t.get('chain', 'solana')}"
            try:
                poa_i = max(100, min(5_000_000, int(float(t.get("poa_amount") or 2_000_000))))
                want_f = float(t.get("want_amount") or 0)
                est_px = round(max((want_f * 1_000_000 / poa_i) * 1.25, 0.004), 6) if (want_f > 0 and poa_i > 0) else 0.0045
            except Exception:
                poa_i, est_px = 2_000_000, 0.0045
            rfq_cb = build_rfq_fallback_callback(pair=pair_s, poa_size=max(2_000_000, poa_i), max_price=est_px)
            send_inline(
                f"🚫 Buy order {short_id(oid, 6, 4)} expired before seller signed — 0 {t.get('asset', 'SOL')} spent.\n"
                f"• That seller is now deprioritized. Try the next best seller or post a Buy Intent (RFQ) so active sellers fill you:",
                [
                    [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}],
                    [{"text": "🔁 Wave Queue (8 asks)", "callback_data": "psw:queue_pick:8"}],
                ],
            )

    if newly_filled_v2:
        from decimal import Decimal

        bal_cache: Dict[str, str] = {}
        for t in newly_filled_v2:
            da = str(t.get("taker_address") or "")
            if da and da not in bal_cache:
                try:
                    c_ac, ac_d, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/account/{da}", timeout=6.0)
                    if c_ac == 200 and isinstance(ac_d, dict) and ac_d.get("spendable") is not None:
                        bal_cache[da] = format_poa_human(ac_d["spendable"])
                except Exception:
                    pass
        if len(newly_filled_v2) == 1:
            t = newly_filled_v2[0]
            oid_f = str(t.get("offer_id") or "").lower()
            dest_alias = str(t.get("taker_wallet") or "?")
            dest_addr = str(t.get("taker_address") or "")
            dest_lbl = f"{dest_alias} ({short_id(dest_addr, 6, 4)})" if dest_addr else dest_alias
            fill_id = str(t.get("fill_txid") or "")
            sol_ref = str(t.get("ref") or "")
            live_bal_line = f"\n• Live Balance ({dest_alias}): {bal_cache[dest_addr]} POA" if dest_addr in bal_cache else ""
            tx_lines = ""
            if fill_id:
                tx_lines += f"\n• PoA TX: {short_id(fill_id, 6, 4)} · https://poascan.io/tx/{fill_id}"
            if sol_ref and str(t.get("chain") or "solana").lower() == "solana":
                tx_lines += f"\n• SOL TX: {short_id(sol_ref, 6, 4)} · https://solscan.io/tx/{sol_ref}"
            send_preset(
                "live-status",
                text=(
                    f"✅ Swap v2 Fill Complete ({short_id(oid_f, 6, 4)})\n"
                    f"• Received: +{format_poa_human(t.get('taker_receives_poa'))} POA net ({t.get('want_amount')} {t.get('asset')})\n"
                    f"• Sent To: {dest_lbl}"
                    f"{live_bal_line}"
                    f"{tx_lines}"
                ),
            )
        else:
            net_sum = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in newly_filled_v2)
            sol_sum = sum(Decimal(str(t.get("want_amount") or "0")) for t in newly_filled_v2 if str(t.get("asset") or "SOL").upper() == "SOL")
            sol_p = f" ({format_poa_human(str(sol_sum))} SOL)" if sol_sum > 0 else ""
            lines_v2 = [
                f"✅ {len(newly_filled_v2)} Stacked Swap v2 Fills Complete",
                f"• Total Received: +{format_poa_human(str(net_sum))} POA net{sol_p}",
            ]
            seen_b: set[str] = set()
            for t in newly_filled_v2[:8]:
                oid_f = str(t.get("offer_id") or "").lower()
                wa = str(t.get("taker_wallet") or "?")
                da = str(t.get("taker_address") or "")
                blk = f"• {wa} {short_id(oid_f, 6, 4)}: +{format_poa_human(t.get('taker_receives_poa'))} POA ({t.get('want_amount')} {t.get('asset')})"
                if t.get("fill_txid"):
                    blk += f"\n   · PoA TX: {short_id(t['fill_txid'], 6, 4)} · https://poascan.io/tx/{t['fill_txid']}"
                if da and da in bal_cache and wa not in seen_b:
                    seen_b.add(wa)
                    blk += f"\n   · Live Balance ({wa}): {bal_cache[da]} POA"
                lines_v2.append(blk)
            if len(newly_filled_v2) > 8:
                lines_v2.append(f"• …+{len(newly_filled_v2) - 8} more (tap 📜 View All Fills)")
            send_inline(
                "\n".join(lines_v2)[:3750],
                [
                    [{"text": "📜 View All Fills", "callback_data": "psw:fills_all"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
                    [{"text": "🔄 Live Status", "callback_data": "psw:live_status"}],
                ],
            )

    if newly_voided_v2:
        if len(newly_voided_v2) == 1:
            t = newly_voided_v2[0]
            oid_v = str(t.get("offer_id") or "").lower()
            send_preset(
                "retry-safe",
                text=(
                    f"🚫 Swap v2 Order Expired ({short_id(oid_v, 6, 4)}) — 0 {t.get('asset', 'SOL')} spent\n"
                    f"• {t.get('why') or 'Payment never landed'}; offer released."
                ),
            )
        else:
            lines_vd = [
                f"🚫 {len(newly_voided_v2)} Swap v2 Order(s) Expired — 0 SOL spent",
                "• Payments never landed; all offers released cleanly:",
            ]
            for t in newly_voided_v2[:8]:
                lines_vd.append(f"• {t.get('taker_wallet') or '?'} {short_id(str(t.get('offer_id') or ''), 6, 4)}: {format_poa_human(t.get('taker_receives_poa'))} POA ({t.get('want_amount')} {t.get('asset')})")
            if len(newly_voided_v2) > 8:
                lines_vd.append(f"• …+{len(newly_voided_v2) - 8} more")
            send_preset("retry-safe", text="\n".join(lines_vd))

    if manual_resign_needed:
        from decimal import Decimal

        r_net = sum(Decimal(str(x["take"].get("taker_receives_poa") or "0")) for x in manual_resign_needed)
        r_sol = sum(Decimal(str(x["take"].get("want_amount") or "0")) for x in manual_resign_needed if str(x["take"].get("asset") or "SOL").upper() == "SOL")
        r_sol_p = f" · {format_poa_human(str(r_sol))} SOL paid" if r_sol > 0 else ""
        lines_mr = [
            f"⚠️ {len(manual_resign_needed)} Paid Swap v2 Order(s) Need Manual Re-Sign",
            f"• At risk: 0 extra SOL (auto-resign tried 3×) · +{format_poa_human(str(r_net))} POA net{r_sol_p}",
        ]
        for x in manual_resign_needed[:8]:
            t = x["take"]
            lines_mr.append(
                f"• {t.get('taker_wallet') or '?'} {short_id(str(t.get('offer_id') or ''), 6, 4)}: "
                f"+{format_poa_human(t.get('taker_receives_poa'))} POA ({t.get('want_amount')} {t.get('asset')}) — {x['reason']}"
            )
        if len(manual_resign_needed) > 8:
            lines_mr.append(f"• …+{len(manual_resign_needed) - 8} more")
        lines_mr.append("• Tap 🔄 Auto-Rescue Stuck Fills below to retry safely (0 extra SOL).")
        send_inline(
            "\n".join(lines_mr)[:3750],
            [
                [{"text": "🔄 Auto-Rescue Stuck Fills", "callback_data": "psw:v2_resign"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status"}],
                [{"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
            ],
        )

    if newly_ready:
        _stage_sc_complete_pointer(newly_ready, ttl_s=1800)

    if checked > 0 or newly_ready or voided > 0 or auto_resigned_count > 0:
        upsert_sc_takes_progress_card(increment_check=(checked > 0), silent=True)

    if newly_ready:
        lines = [f"⚡ Seller Receipt Verified ({len(newly_ready)} POA buy(s) ready!)"]
        for t in newly_ready[:4]:
            lines.append(
                f"• {short_id(t['offer_id'], 6, 4)}: Pay {t['want_amount']} {t['asset']} -> "
                f"{format_poa_human(t.get('taker_receives_poa'))} POA ({t.get('taker_wallet')})"
            )
        lines.append("\nTap ✅ Complete Swap Take to send payment & claim your POA:")
        send_preset("receipt-ready", text="\n".join(lines))

    wave_res: Dict[str, Any] = {}
    q_doc = load_buy_queue()
    if q_doc and q_doc.get("active") and not newly_ready:
        wave_res = maybe_prompt_next_buy_wave(completed_delta=0, notify=True, force_stage=(voided > 0))

    rep_out: Dict[str, Any] = {
        "checked": checked,
        "receipt_ready": len(newly_ready),
        "v2_filled": len(newly_filled_v2),
        "auto_resigned": auto_resigned_count,
        "manual_resign": len(manual_resign_needed),
        "voided": voided,
    }
    if v2_backoff_until > now_s:
        rep_out["rate_limit_backoff_s"] = v2_backoff_until - now_s
    if wave_res:
        rep_out["wave_queue"] = wave_res
    return rep_out


def main() -> int:
    q = load_watch_queue()
    rep = {
        "ts": int(time.time()),
        "txs": process_txs(q),
        "jobs": process_jobs(q),
        "swaps": process_swaps(q),
        "sc_takes": process_sc_takes(q),
    }
    save_watch_queue(q)
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
