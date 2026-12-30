#!/usr/bin/env python3
"""
poaswap_exec.py — Cryptographically Gated Swap Settlement, Signed RFQ Intents & Emblem Direct Signer.

Implements every write operation that poaswap.io itself refuses to perform (since poaswap.io is
read-only and holds zero keys):
1. Mandatory Pre-Write Safety Gate (`preflight_write_safety`):
   - Refuses writes when poaswap.io/api/v1/swaps/status `available != True`.
   - Refuses writes when minepoa.com/api/notices has an active critical/pause notice.
   - Refuses hosted writes when minepoa.com/api/hosted/me does not respond 200.
2. Hosted Swap Execution (`minepoa.com/api/hosted/*`, Authorization Bearer + Idempotency-Key + 202 job persistence):
   - `offer-create` (verifies payout_check before locking POA)
   - `offer-cancel` (cancels expired offer to refund POA in full)
   - `swap-take` (2-stage receipt-before-broadcast; never pays first; stops on 409 durable-in-flight!)
   - `swap-receipt` & `pending-receipts` (maker auto-signs pending receipts on check-in)
   - `swap-intent`, `swap-broadcast`, `swap-fill` (coordinated manual flow ONLY — never uncoordinated pay-first!)
3. Self-Custody On-Ledger Swap & Chain Txs (`minepoa.com/api/submit` with `?dry=1` preflight):
   - `sc-offer-create`, `sc-offer-cancel`, `sc-chains-update`, `sc-identity-link`
4. Signed POASwap.io RFQ Buy Intents (local Ed25519 signing + confirm token + POASwap action_id):
   - `intent-post`, `intent-cancel`
5. Emblem Direct Signer (`poaswap.io/start/guide#withdraw-sol` exact protocol):
   - `emblem-info`, `emblem-withdraw-sol` (memory-only JWT to auth.emblemvault.ai, verifies vault address ==
     minepoa.com/api/links/<poa1>, builds Solana v0 VersionedTransaction, signs with broadcast=false, verifies
     signed message bytes match unsigned bytes bit-for-bit before broadcasting ONCE!).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import (
    CHAIN_ID,
    b58decode,
    b58encode,
    format_micros_to_poa,
    parse_poa_to_micros,
    redact_secrets,
    sign_chains_update_tx,
    sign_coord_req,
    sign_identity_link_tx,
    sign_poaswap_intent,
    sign_swap_cancel_tx,
    sign_swap_fill_tx,
    sign_swap_fill_v2_tx,
    sign_swap_offer_tx,
    verify_swap_receipt_offline,
)
from poa_http import format_asset_human, format_poa_human, http_request_json, short_id
from poa_tx_guard import (
    STATE_BROADCAST_UNKNOWN,
    STATE_INCLUDED_OPEN_WINDOW,
    enqueue_job_watch,
    enqueue_swap_watch,
    enqueue_tx_watch,
    load_watch_queue,
    save_watch_queue,
    validate_minepoa_job_url,
)
from poaswap_cli import _format_alias_list, fetch_my_live_offers, rest_get, rest_post
from poaswap_keys import (
    fetch_hosted_me,
    fetch_shared_chain_tip,
    load_hosted_account,
    load_wallet,
    mint_agentconnect_bearer,
    resolve_tx_params,
    sign_and_submit_with_nonce_heal,
    submit_ledger_tx,
)
from poaswap_notify import (
    edit_telegram_message,
    notify_process_completed,
    notify_process_failed,
    notify_process_in_flight,
    notify_process_started,
    send_inline,
    send_preset,
)

MINEPOA_BASE = os.environ.get("POA_BASE_URL", "https://minepoa.com").rstrip("/")
EMBLEM_AUTH_URL = "https://auth.emblemvault.ai/api/auth/password/verify"
EMBLEM_API_BASE = "https://api.emblemvault.ai"
EMBLEM_POA_APP_ID = "3c027687-96e2-4146-8390-63b92917498a"
SOLANA_RPC_URL = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
SYSTEM_PROGRAM_ID = b"\x00" * 32
SWAP_V2_CUTOFF_S = {"solana": 900, "ethereum": 3600, "base": 3600}
ACTIVE_TAKE_STAGES = ("awaiting_receipt", "receipt_ready", "broadcast_sent", "v2_reserved", "v2_broadcast", "v2_landed")


def make_idempotency_key(prefix: str, parts: List[str]) -> str:
    """Deterministic Idempotency-Key matching minepoa [A-Za-z0-9._:-]{1,128}."""
    raw = "|".join(str(x) for x in parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    clean_p = re.sub(r"[^A-Za-z0-9._:-]", "-", prefix)[:24]
    return f"{clean_p}-{digest}"


def preflight_write_safety(
    *,
    require_swaps_live: bool = True,
    allow_v2: bool = False,
    hosted_api_key: Optional[str] = None,
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Mandatory pre-write safety check per poaswap.io/llms.txt & minepoa.com/go.md:
    1. Swaps must be `available: true` on poaswap.io/api/v1/swaps/status — OR, when
       `allow_v2=True` and v1 reports `v1_off`/`upgrading`, `/health` must report
       `swaps.v2_write_ok: true` (returns `(True, "OK_V2", diag)`).
    2. No active critical or pause notice on minepoa.com/api/notices.
    3. For hosted writes, minepoa.com/api/hosted/me must answer 200 with no pause system_notice.
    """
    diag: Dict[str, Any] = {}
    ok_label = "OK"
    if require_swaps_live:
        c_sw, sw = 0, {}
        for att in range(3):
            c_sw, sw = rest_get("/swaps/status")
            if c_sw == 200 and isinstance(sw, dict):
                break
            if c_sw in (0, 429, 502, 503, 504) and att < 2:
                time.sleep(1.0 * (att + 1))
                continue
            break
        diag["swaps_status"] = sw if isinstance(sw, dict) else {"http_status": c_sw}
        if c_sw != 200 or not isinstance(sw, dict) or not sw.get("available"):
            reason = (sw or {}).get("reason") or (sw or {}).get("message") or f"HTTP {c_sw}"
            if c_sw in (0, 429, 502, 503, 504):
                return False, f"UPSTREAM_TIMEOUT: poaswap.io status check timed out ({reason})", diag
            sw_code = str((sw or {}).get("code") or "").lower()
            sw_state = str((sw or {}).get("state") or "").lower()
            if sw_code == "v1_off" or sw_state == "upgrading":
                c_hl, hl = rest_get("/health")
                hl_sw = (hl or {}).get("swaps") if (c_hl == 200 and isinstance(hl, dict)) else {}
                hl_reason = str((hl_sw or {}).get("reason") or "").strip()
                v2_ok = bool((sw or {}).get("v2_write_ok") or (hl_sw or {}).get("v2_write_ok"))
                diag["v2_write_ok"] = v2_ok
                diag["v2_take_ok"] = bool((sw or {}).get("v2_take_ok") or (hl_sw or {}).get("v2_take_ok"))
                if hl_reason:
                    diag["health_reason"] = hl_reason
                since_pt = str(((sw or {}).get("since") or {}).get("pt") or "")
                since_s = f" since {since_pt}" if since_pt else ""
                if v2_ok and allow_v2:
                    ok_label = "OK_V2"
                elif v2_ok:
                    return (
                        False,
                        f"SWAPS_UPGRADING_V2: Swap v1 is paused (v1_off{since_s}) while Swap v2 is live (v2_write_ok: true). 0 funds spent — migrate to Swap v2 before placing new swaps.",
                        diag,
                    )
                elif hl_reason and hl_reason.lower() != str(reason).strip().lower():
                    return (
                        False,
                        f"SWAPS_TEMPORARY_PAUSE: {hl_reason} (Swap v2 write probe paused — retry in a few minutes; 0 funds spent).",
                        diag,
                    )
                else:
                    return False, f"SWAPS_UNAVAILABLE: {reason}", diag
            else:
                return False, f"SWAPS_UNAVAILABLE: {reason}", diag

    c_n, notices, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/notices", timeout=6.0)
    if c_n == 200 and isinstance(notices, dict):
        active = notices.get("notices") or notices.get("active") or []
        for n in active if isinstance(active, list) else []:
            if not isinstance(n, dict):
                continue
            sev = str(n.get("severity") or "").lower()
            msg = str(n.get("msg") or "").lower()
            if sev == "critical" or "pause" in msg or "halt" in msg:
                diag["blocking_notice"] = n
                return False, f"CRITICAL_NOTICE_STOP: {n.get('msg') or sev}", diag

    if hosted_api_key:
        me = fetch_hosted_me(hosted_api_key)
        diag["hosted_me_ok"] = me.get("ok")
        if not me.get("ok"):
            return False, f"HOSTED_ME_UNAVAILABLE: HTTP {me.get('http_status')} — no write while /api/hosted/me does not answer.", diag
        sn = (me.get("data") or {}).get("system_notice")
        if isinstance(sn, dict):
            sev = str(sn.get("severity") or "").lower()
            msg = str(sn.get("msg") or "").lower()
            if sev == "critical" or "pause" in msg:
                diag["blocking_system_notice"] = sn
                return False, f"SYSTEM_NOTICE_STOP: {sn.get('msg') or sev}", diag

    return True, ok_label, diag


def _handle_hosted_response(
    *,
    code: int,
    resp: Any,
    op: str,
    account_alias: str,
    offer_id: str = "",
) -> Dict[str, Any]:
    """Handle 202 queued jobs, 409 durable-in-flight/duplicate_in_flight, 401/403 key errors, 503 warming."""
    if code == 202 and isinstance(resp, dict) and resp.get("job_id") and resp.get("poll_url"):
        ok_u, resolved = validate_minepoa_job_url(str(resp["poll_url"]))
        if not ok_u:
            return {"ok": False, "code": "INVALID_JOB_URL", "error": resolved}
        enqueue_job_watch(
            job_id=str(resp["job_id"]),
            poll_url=resolved,
            op=op,
            account_alias=account_alias,
            offer_id=offer_id,
            retry_after_s=int(resp.get("retry_after_seconds") or 5),
        )
        # Never expose raw job_id or poll_url (private per poaswap.io safety spec)
        return {
            "ok": True,
            "queued": True,
            "http_status": 202,
            "job_prefix": str(resp["job_id"])[:8] + "…",
            "retry_after_seconds": int(resp.get("retry_after_seconds") or 5),
            "note": "Accepted (202 queued). Saved persistently for background polling — DO NOT resubmit.",
        }
    if code == 409:
        err_s = redact_secrets(str(resp)[:240])
        if "durable" in err_s.lower():
            return {"ok": False, "http_status": 409, "code": "DURABLE_IN_FLIGHT", "error": f"STOP — durable take already in flight; never retry or clear it: {err_s}"}
        return {"ok": False, "http_status": 409, "code": "CONFLICT_409", "error": f"Conflict 409 — read /api/hosted/me before any retry: {err_s}"}
    if code in (401, 403):
        return {"ok": False, "http_status": code, "code": "AUTH_ERROR", "error": "Credential missing, expired, or unauthorized. Refresh AgentConnect bearer or check hosted key."}
    if code in (429, 503):
        return {"ok": False, "http_status": code, "code": f"BUSY_{code}", "retry_after_seconds": (resp.get("retry_after_seconds") if isinstance(resp, dict) else 15), "error": redact_secrets(str(resp)[:240])}
    return {"ok": code in (200, 201), "http_status": code, "response": resp}


# ── Hosted Swap Offer / Cancel / Take / Receipts ─────────────────────────────


def cmd_offer_create(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.account)
    amt_micros = parse_poa_to_micros(args.amount, allow_zero=False)
    amt_norm = format_micros_to_poa(amt_micros)
    chain = args.chain.strip().lower()
    asset = args.asset.strip()
    want_amt = str(args.want_amount).strip()
    ttl = int(args.ttl)
    memo = str(args.memo or "")
    actor_addr = doc.get("address") or ""

    # Verify payout address via POASwap payout-check when address known
    pay_to = (args.to or "").strip()
    payout_info: Dict[str, Any] = {}
    if actor_addr:
        c_pc, pc = rest_get("/payout-check", {"agent": actor_addr, "chain": chain})
        if c_pc == 200 and isinstance(pc, dict):
            payout_info = pc
            if not pay_to and pc.get("address"):
                pay_to = str(pc["address"])
    if not pay_to:
        raise ValueError("Missing --to verified receiving address (link vault first via `hosted-link-vault` or supply --to).")

    idem = args.idem or make_idempotency_key("offer", [alias, amt_norm, chain, asset, want_amt, pay_to, str(ttl), str(int(time.time() // 300))])
    binding = canonical_binding(
        op="hosted_swap_offer",
        wallet_alias=alias,
        actor=actor_addr or alias,
        target=f"{chain}:{asset}:{want_amt}",
        amount_micros=amt_micros,
        params={"to": pay_to, "ttl": ttl, "memo": memo, "idem": idem},
    )

    req_ver = str(getattr(args, "version", "auto") or "auto").lower()
    use_v2 = req_ver == "2" or (req_ver == "auto" and asset.upper() in ("SOL", "ETH"))
    if args.dry_run or not args.confirm:
        ok_pre, pre_msg, pre_diag = preflight_write_safety(require_swaps_live=True, allow_v2=use_v2, hosted_api_key=doc["api_key"])
        if pre_msg == "OK_V2":
            use_v2 = True
        tok = mint_token(binding, summary=f"Sell {format_poa_human(amt_norm)} POA for {want_amt} {asset} on {chain}" + (" (v2)" if use_v2 else "")) if ok_pre else None
        out = {
            "ok": ok_pre,
            "dry_run": True,
            "preflight": pre_msg,
            "swap_version": 2 if use_v2 else 1,
            "account": alias,
            "amount_poa": amt_norm,
            "want": {"chain": chain, "asset": asset, "amount": want_amt, "to": pay_to},
            "ttl": ttl,
            "payout_check": payout_info,
            "idempotency_key": idem,
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not ok_pre:
                notify_process_failed("Sell Offer Preflight", error_code="PREFLIGHT_BLOCKED", reason=pre_msg)
            else:
                v_lbl = "Swap v2 · attested release (no receipt needed after posting)" if use_v2 else "Swap v1 · receipt release"
                card = (
                    f"🏷️ Verify Sell POA Offer (Dry Run)\n"
                    f"• Account: {alias} [hosted] · {v_lbl}\n"
                    f"• Lock Escrow: {format_poa_human(amt_norm)} POA\n"
                    f"• Want: {format_asset_human(want_amt)} {asset} ({chain})\n"
                    f"• Pay To: {short_id(pay_to, 8, 5)} ({payout_info.get('state', 'check')})\n"
                    f"• TTL: {ttl}s (1% buyer fee on fill; full refund on cancel)\n\n"
                    f"Tap Approve Swap to post offer:"
                )
                send_preset("confirm-swap", text=card)
        return 0 if ok_pre else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True, allow_v2=use_v2, hosted_api_key=doc["api_key"])
    if not ok_pre:
        print(json.dumps({"ok": False, "code": "PREFLIGHT_BLOCKED", "error": pre_msg}, indent=2))
        return 2

    if args.notify:
        notify_process_started("Post Swap Sell Offer", wallet=alias, details=f"{format_poa_human(amt_norm)} POA -> {want_amt} {asset} ({chain})")

    q_params: Dict[str, Any] = {"amount": amt_norm, "chain": chain, "asset": asset, "want_amount": want_amt, "to": pay_to, "ttl": ttl, "memo": memo}
    if use_v2:
        q_params["v"] = "2"
    q = urllib.parse.urlencode(q_params)
    c, resp, _ = http_request_json(
        "GET",
        f"{MINEPOA_BASE}/api/hosted/swap-offer?{q}",
        headers={"Authorization": f"Bearer {doc['api_key']}", "Idempotency-Key": idem},
        timeout=20.0,
    )
    handled = _handle_hosted_response(code=c, resp=resp, op="hosted_swap_offer", account_alias=alias)
    if handled.get("ok") and not handled.get("queued") and isinstance(resp, dict):
        oid = str(resp.get("offer_id") or resp.get("offer") or resp.get("txid") or "")
        if oid:
            enqueue_swap_watch(
                offer_id=oid,
                role="maker",
                account_alias=alias,
                pair=f"{asset}-{chain}",
                poa_amount=amt_norm,
                want_summary=f"{want_amt} {asset}",
                last_stage="Open",
            )
    print(json.dumps(handled, indent=2))
    if args.notify:
        if handled.get("queued"):
            notify_process_in_flight("Sell Offer Queued", state="202_QUEUED", details="Watcher polling job automatically.")
        elif handled.get("ok"):
            oid = str((resp or {}).get("offer_id") or (resp or {}).get("txid") or "")
            notify_process_completed("Posted Sell Offer", summary=f"{format_poa_human(amt_norm)} POA -> {want_amt} {asset}", receipt=short_id(oid, 8, 4))
        else:
            notify_process_failed("Sell Offer", error_code=str(handled.get("code") or f"HTTP_{c}"), reason=str(handled.get("error") or redact_secrets(str(resp)[:160])))
    return 0 if handled.get("ok") else 2


def cmd_offer_cancel(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.account)
    oid = args.offer.strip().lower()
    idem = args.idem or make_idempotency_key("cancel", [alias, oid])
    binding = canonical_binding(op="hosted_swap_cancel", wallet_alias=alias, actor=doc.get("address") or alias, target=oid, params={"idem": idem})
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Cancel swap offer {short_id(oid)}")
        print(json.dumps({"ok": True, "dry_run": True, "account": alias, "offer": oid, "idempotency_key": idem, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-swap", text=f"🧹 Cancel Expired Swap Offer\n• Account: {alias}\n• Offer: {short_id(oid, 10, 6)}\n• Refunds escrowed POA in full (0% fee).")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    q = urllib.parse.urlencode({"offer": oid})
    c, resp, _ = http_request_json(
        "GET",
        f"{MINEPOA_BASE}/api/hosted/swap-cancel?{q}",
        headers={"Authorization": f"Bearer {doc['api_key']}", "Idempotency-Key": idem},
        timeout=20.0,
    )
    handled = _handle_hosted_response(code=c, resp=resp, op="hosted_swap_cancel", account_alias=alias, offer_id=oid)
    print(json.dumps(handled, indent=2))
    if args.notify:
        if handled.get("ok"):
            notify_process_completed("Cancelled Swap Offer", summary=short_id(oid, 8, 4))
        else:
            notify_process_failed("Cancel Swap Offer", error_code=str(handled.get("code") or f"HTTP_{c}"), reason=str(handled.get("error") or redact_secrets(str(resp)[:160])))
    return 0 if handled.get("ok") else 2


def cmd_swap_take(args: argparse.Namespace) -> int:
    """
    One-call vault swap-take (receipt-before-broadcast ONLY).
    First call signs & HOLDS external leg (`stage: pending_receipt`), adds to background watcher.
    Second call (only after `receipt_ready: true`) broadcasts & settles!
    """
    alias, doc = load_hosted_account(args.account)
    oid = args.offer.strip().lower()

    # Re-check offer live on minepoa.com before acting (mandatory safety rule)
    c_off, off_live, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swaps/{oid}", timeout=12.0)
    if c_off != 200 or not isinstance(off_live, dict):
        print(json.dumps({"ok": False, "code": "OFFER_UNREADABLE", "error": f"Live minepoa offer read returned HTTP {c_off}"}, indent=2))
        return 2
    state = str(off_live.get("state") or off_live.get("status") or "").lower()
    if state not in ("open", "live") and not args.resume_receipt:
        print(json.dumps({"ok": False, "code": "OFFER_NOT_OPEN", "state": state, "error": f"Offer {short_id(oid)} is '{state}', not takeable."}, indent=2))
        return 2

    poa_amt = str(off_live.get("amount") or off_live.get("poa") or "0.000000")
    want = off_live.get("want") if isinstance(off_live.get("want"), dict) else {}
    idem = args.idem or make_idempotency_key("take", [alias, oid, "resume" if args.resume_receipt else "init"])
    binding = canonical_binding(
        op="hosted_swap_take",
        wallet_alias=alias,
        actor=doc.get("address") or alias,
        target=oid,
        amount_micros=parse_poa_to_micros(poa_amt, allow_zero=True) if re.match(r"^[0-9]+(?:\.[0-9]+)?$", poa_amt) else 0,
        params={"want": want, "resume_receipt": bool(args.resume_receipt), "idem": idem},
    )

    if args.dry_run or not args.confirm:
        ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True, hosted_api_key=doc["api_key"])
        tok = mint_token(binding, summary=f"Take swap offer {short_id(oid)} ({format_poa_human(poa_amt)} POA)") if ok_pre else None
        out = {
            "ok": ok_pre,
            "dry_run": True,
            "preflight": pre_msg,
            "account": alias,
            "offer_id": oid,
            "offer_state": state,
            "poa_gross": poa_amt,
            "want": want,
            "resume_receipt": bool(args.resume_receipt),
            "safety": "Receipt-before-broadcast: external payment is held until seller signs release receipt.",
            "idempotency_key": idem,
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not ok_pre:
                notify_process_failed("Swap Take Preflight", error_code="PREFLIGHT_BLOCKED", reason=pre_msg)
            else:
                mode_lbl = "Complete Swap Take (Receipt Ready)" if args.resume_receipt else "Buy POA — Swap Take (Dry Run)"
                card = (
                    f"⚡ {mode_lbl}\n"
                    f"• Account: {alias} [hosted vault]\n"
                    f"• Offer: {short_id(oid, 8, 4)}\n"
                    f"• Receive: {format_poa_human(poa_amt)} POA gross (-1% fee on settle)\n"
                    f"• Pay: {want.get('amount')} {want.get('asset')} ({want.get('chain')})\n"
                    f"• Guard: Receipt-before-broadcast (never pays first)\n\n"
                    f"Tap Approve Swap to execute:"
                )
                send_preset("confirm-swap", text=card)
        return 0 if ok_pre else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True, hosted_api_key=doc["api_key"])
    if not ok_pre:
        print(json.dumps({"ok": False, "code": "PREFLIGHT_BLOCKED", "error": pre_msg}, indent=2))
        return 2

    auth = mint_agentconnect_bearer(alias)
    if not auth.get("ok"):
        print(json.dumps(auth, indent=2))
        return 2

    if args.notify:
        notify_process_started("Swap Take", wallet=alias, details=f"Offer {short_id(oid, 8, 4)} · receipt-before-broadcast")

    c, resp, _ = http_request_json(
        "POST",
        f"{MINEPOA_BASE}/api/hosted/swap-take",
        headers={"Authorization": f"Bearer {auth['bearer']}", "Idempotency-Key": idem},
        body={"offer": oid},
        timeout=25.0,
    )
    if c == 401:
        auth = mint_agentconnect_bearer(alias, force_refresh=True)
        if auth.get("ok"):
            c, resp, _ = http_request_json(
                "POST",
                f"{MINEPOA_BASE}/api/hosted/swap-take",
                headers={"Authorization": f"Bearer {auth['bearer']}", "Idempotency-Key": idem},
                body={"offer": oid},
                timeout=25.0,
            )

    handled = _handle_hosted_response(code=c, resp=resp, op="hosted_swap_take", account_alias=alias, offer_id=oid)
    if handled.get("ok") and not handled.get("queued") and isinstance(resp, dict):
        stage = str(resp.get("stage") or "")
        ref = str(resp.get("ref") or resp.get("broadcast_sig") or "")
        enqueue_swap_watch(
            offer_id=oid,
            role="taker",
            account_alias=alias,
            ref=ref,
            pair=f"{want.get('asset', '')}-{want.get('chain', '')}",
            poa_amount=poa_amt,
            want_summary=f"{want.get('amount', '')} {want.get('asset', '')}",
            last_stage="Payment signed and held" if stage == "pending_receipt" else stage.title(),
        )
    print(json.dumps(handled, indent=2))
    if args.notify:
        if handled.get("queued"):
            notify_process_in_flight("Swap Take Queued", state="202_QUEUED")
        elif handled.get("ok") and isinstance(resp, dict):
            stage = resp.get("stage")
            if stage == "pending_receipt":
                notify_process_in_flight(
                    f"Swap Take Held ({short_id(oid, 6, 4)})",
                    process_id=str(resp.get("ref") or ""),
                    state="pending_receipt",
                    details="Payment signed & HELD (not broadcast). Watcher will alert when seller signs receipt.",
                    safety_status="🔒 Held, NOT paid — wait for receipt_ready.",
                )
            elif stage == "filled":
                notify_process_completed("Swap Filled", summary=f"{format_poa_human(poa_amt)} POA · offer {short_id(oid, 6, 4)}", receipt=short_id(str(resp.get("broadcast_sig") or "")))
        else:
            notify_process_failed("Swap Take", error_code=str(handled.get("code") or f"HTTP_{c}"), reason=str(handled.get("error") or redact_secrets(str(resp)[:160])))
    return 0 if handled.get("ok") else 2


def cmd_pending_receipts(args: argparse.Namespace) -> int:
    """Maker check-in: calls /api/hosted/swap-pending-receipts with AgentConnect bearer so pending takes get signed."""
    alias, _ = load_hosted_account(args.account)
    auth = mint_agentconnect_bearer(alias)
    if not auth.get("ok"):
        print(json.dumps(auth, indent=2))
        return 2
    c, resp, _ = http_request_json(
        "GET",
        f"{MINEPOA_BASE}/api/hosted/swap-pending-receipts",
        headers={"Authorization": f"Bearer {auth['bearer']}"},
        timeout=15.0,
    )
    print(json.dumps({"ok": c == 200, "http_status": c, "pending_receipts": resp}, indent=2))
    return 0 if c == 200 else 2


def cmd_swap_receipt(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.account)
    q = urllib.parse.urlencode({"offer": args.offer.strip().lower(), "ref": args.ref.strip()})
    c, resp, _ = http_request_json(
        "GET",
        f"{MINEPOA_BASE}/api/hosted/swap-receipt?{q}",
        headers={"Authorization": f"Bearer {doc['api_key']}"},
        timeout=15.0,
    )
    print(json.dumps({"ok": c == 200, "http_status": c, "receipt": resp}, indent=2))
    return 0 if c == 200 else 2


# ── Self-Custody On-Ledger Swap & Chain Transactions ─────────────────────────


def _atomic_write_state(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _load_plan_rows(plan_file: str, *, csv_fields: Tuple[str, ...]) -> List[Dict[str, Any]]:
    raw_txt = Path(plan_file).expanduser().read_text(encoding="utf-8").strip()
    if not raw_txt:
        raise ValueError(f"Plan file '{plan_file}' is empty.")
    if raw_txt.startswith("["):
        rows = json.loads(raw_txt)
        if not isinstance(rows, list) or not rows:
            raise ValueError("JSON plan file must be a non-empty array of objects.")
        return rows
    rows = []
    for idx, line in enumerate(raw_txt.splitlines()):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = [c.strip() for c in s.split(",")]
        if idx == 0 and parts[0].lower() in ("wallet", "poa_wallet", "alias"):
            continue
        row: Dict[str, Any] = {}
        for i, key in enumerate(csv_fields):
            if i < len(parts) and parts[i] != "":
                row[key] = parts[i]
        rows.append(row)
    if not rows:
        raise ValueError(f"Plan file '{plan_file}' contained no rows.")
    return rows


def _sign_vault_ownership_proof(crypto_alias: str, poa_address: str, *, chain_hint: Optional[str] = None) -> Tuple[str, str, str]:
    """Sign `poa-owns:<poa_address>` using an exclusive vaulted Solana or EVM wallet."""
    from poa_chain_crypto import evm_personal_sign, sol_sign_bytes
    from poaswap_wallet import load_crypto_wallet

    _, doc = load_crypto_wallet(crypto_alias, chain=chain_hint)
    msg_str = f"poa-owns:{poa_address}"
    if doc["chain"] == "solana":
        sig = b58encode(sol_sign_bytes(doc["privkey_b58"], msg_str.encode("utf-8")))
        return "solana", str(doc["address"]), sig
    sig = evm_personal_sign(doc["privkey_hex"], msg_str)
    return "ethereum", str(doc["address"]), sig


def _minepoa_chain_key(chain: str) -> str:
    c = (chain or "").strip().lower()
    return "ethereum" if c in ("base", "evm", "eth", "ethereum") else c


def resolve_verified_payout_address(poa_address: str, chain: str) -> Dict[str, Any]:
    """
    Query authoritative `minepoa.com/api/chains` (fallback `poaswap.io/api/v1/payout-check`) for
    a PoA wallet's on-ledger payout address and `verified` boolean.
    """
    ckey = _minepoa_chain_key(chain)
    c_m, data_m, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/chains", timeout=15.0)
    if c_m == 200 and isinstance(data_m, dict):
        rec = data_m.get(poa_address)
        entry = rec.get(ckey) if isinstance(rec, dict) else None
        if isinstance(entry, dict):
            return {
                "ok": True,
                "source": "minepoa_chains",
                "chain_key": ckey,
                "addr": str(entry.get("addr") or "").strip() or None,
                "verified": bool(entry.get("verified") is True),
            }
        return {"ok": True, "source": "minepoa_chains", "chain_key": ckey, "addr": None, "verified": False}

    c_pc, pc = rest_get("/payout-check", {"agent": poa_address, "chain": chain})
    if c_pc == 200 and isinstance(pc, dict):
        return {
            "ok": True,
            "source": "poaswap_payout_check",
            "chain_key": ckey,
            "addr": str(pc.get("address") or "").strip() or None,
            "verified": str(pc.get("state") or "").lower() == "verified",
        }
    return {"ok": False, "source": "unavailable", "chain_key": ckey, "addr": None, "verified": False}


def _find_vault_crypto_alias_by_addr(address: str, chain_key: str) -> Optional[str]:
    """Return vaulted crypto wallet alias matching `address`, if owned locally by POASWAP-AGENT."""
    try:
        from poaswap_wallet import load_crypto_index

        cidx = load_crypto_index()
        want = (address or "").strip()
        want_low = want.lower()
        for c_alias, meta in (cidx.get("wallets") or {}).items():
            if not isinstance(meta, dict):
                continue
            m_chain = str(meta.get("chain") or "").lower()
            m_addr = str(meta.get("address") or "").strip()
            if chain_key == "solana" and m_chain == "solana" and m_addr == want:
                return str(c_alias)
            if chain_key in ("ethereum", "evm", "base") and m_chain in ("evm", "ethereum", "base") and m_addr.lower() == want_low:
                return str(c_alias)
    except Exception:
        pass
    return None


def cmd_sc_offer_create(args: argparse.Namespace) -> int:
    from poaswap_wallet import resolve_crypto_recipient

    alias, wallet = load_wallet(args.wallet)
    amt_micros = parse_poa_to_micros(args.amount, allow_zero=False)
    amt_norm = format_micros_to_poa(amt_micros)
    chain = args.chain.strip().lower()
    asset = args.asset.strip()
    want_amt = str(args.want_amount).strip()
    ttl = int(args.ttl)
    memo = str(args.memo or "")
    nonce_override = getattr(args, "nonce", None)

    vinfo = resolve_verified_payout_address(wallet["address"], chain)
    if args.to:
        c_kind = "solana" if chain == "solana" else "evm"
        pay_to, _ = resolve_crypto_recipient(str(args.to).strip(), chain=c_kind)
    else:
        pay_to = str(vinfo.get("addr") or "").strip() if vinfo.get("verified") else ""

    if vinfo.get("ok"):
        cur_addr = vinfo.get("addr")
        cur_ver = bool(vinfo.get("verified"))
        if not cur_ver or not cur_addr:
            cur_note = f"{short_id(cur_addr, 8, 5)} (verified=false)" if cur_addr else "none"
            print(
                json.dumps(
                    {
                        "ok": False,
                        "code": "CHAINS_NOT_VERIFIED",
                        "wallet": alias,
                        "address": wallet["address"],
                        "chain": chain,
                        "current_link": cur_addr,
                        "verified": False,
                        "error": (
                            f"Wallet '{alias}' has no verified {chain} payout link on minepoa.com/api/chains "
                            f"(current: {cur_note}). Run `sc-chains-update --wallet {alias} --crypto-wallet <alias> --dry-run --notify` first."
                        ),
                        "confirm_token": None,
                    },
                    indent=2,
                )
            )
            return 2
        cmp_eq = (pay_to == cur_addr) if chain == "solana" else (pay_to.lower() == cur_addr.lower())
        if pay_to and not cmp_eq:
            v_alias = _find_vault_crypto_alias_by_addr(cur_addr, vinfo["chain_key"])
            a_hint = f" ({v_alias})" if v_alias else ""
            print(
                json.dumps(
                    {
                        "ok": False,
                        "code": "PAYOUT_ADDRESS_MISMATCH",
                        "wallet": alias,
                        "address": wallet["address"],
                        "chain": chain,
                        "verified_address": cur_addr,
                        "verified_crypto_wallet": v_alias,
                        "requested_to": pay_to,
                        "error": (
                            f"Wallet '{alias}' is ALREADY verified for {cur_addr}{a_hint}, NOT {pay_to}. "
                            f"Omit --to to use its verified address automatically."
                        ),
                        "confirm_token": None,
                    },
                    indent=2,
                )
            )
            return 2

    if not pay_to:
        raise ValueError("Missing --to verified external payout address.")

    from decimal import Decimal
    from poa_crypto import SWAP_V2_MIN_WANT, SWAP_V2_NATIVE_ASSETS

    req_sc_ver = str(getattr(args, "version", "auto") or "auto").lower()
    v2_min_ok = (
        asset.upper() == SWAP_V2_NATIVE_ASSETS.get(chain)
        and amt_micros >= 1_000_000
        and Decimal(want_amt) >= Decimal(SWAP_V2_MIN_WANT[chain])
    )
    use_sc_v2 = req_sc_ver == "2" or (req_sc_ver == "auto" and v2_min_ok)
    sc_ver_int = 2 if use_sc_v2 else 1
    binding = canonical_binding(
        op="sc_swap_offer",
        wallet_alias=alias,
        actor=wallet["address"],
        target=f"{chain}:{asset}:{want_amt}",
        amount_micros=amt_micros,
        params={"to": pay_to, "ttl": ttl, "memo": memo, **({"v": 2} if use_sc_v2 else {})},
    )

    def _build(n: int, t: int, ps: List[str]) -> Tuple[Dict[str, Any], str]:
        return sign_swap_offer_tx(
            wallet["privkey"],
            amount_poa=amt_norm,
            chain=chain,
            asset=asset,
            want_amount=want_amt,
            pay_to=pay_to,
            expires_ts=t + ttl,
            nonce=n,
            ts=t,
            parents=ps,
            memo=memo,
            swap_version=2 if use_sc_v2 else None,
            release="attested" if use_sc_v2 else None,
        )

    if args.dry_run or not args.confirm:
        ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True, allow_v2=(use_sc_v2 or req_sc_ver == "auto"))
        if pre_msg == "OK_V2" and not use_sc_v2:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "code": "V2_WANT_BELOW_MIN",
                        "error": (
                            f"Swap v1 is paused; Swap v2 on {chain} requires native "
                            f"{SWAP_V2_NATIVE_ASSETS.get(chain)} >= {SWAP_V2_MIN_WANT.get(chain)} "
                            f"and >= 1 POA (0 funds spent)."
                        ),
                        "confirm_token": None,
                    },
                    indent=2,
                )
            )
            return 2
        nonce, ts, parents = resolve_tx_params(wallet["address"])
        if nonce_override is not None:
            nonce = max(1, int(nonce_override))
        dry_check, _, _, used_nonce = sign_and_submit_with_nonce_heal(
            _build,
            from_address=wallet["address"],
            wallet_alias=alias,
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
            dry_endpoint=True,
        )
        ok_all = bool(ok_pre and dry_check["ok"])
        v_tag = " (v2 attested)" if use_sc_v2 else ""
        tok = mint_token(binding, summary=f"Self-custody sell {format_poa_human(amt_norm)} POA -> {want_amt} {asset}{v_tag}") if ok_all else None
        if tok:
            now_s = int(time.time())
            _atomic_write_state(
                get_state_dir() / "pending_sc_offer.json",
                {
                    "op": "sc_swap_offer",
                    "wallet": alias,
                    "amount": amt_norm,
                    "chain": chain,
                    "asset": asset,
                    "want_amount": want_amt,
                    "to": pay_to,
                    "ttl": ttl,
                    "memo": memo,
                    "version": str(sc_ver_int),
                    "summary": f"Sell {format_poa_human(amt_norm)} POA -> {want_amt} {asset}{v_tag}",
                    "confirm_token": tok["confirm_token"],
                    "ready": 1,
                    "created_at": now_s,
                    "expires_at": int(tok["expires_at"]),
                },
            )
        out = {
            "ok": ok_all,
            "dry_run": True,
            "preflight": pre_msg,
            "swap_version": sc_ver_int,
            "nonce_used": used_nonce,
            "ledger_dry_check": dry_check,
            "wallet": alias,
            "address": wallet["address"],
            "amount_poa": amt_norm,
            "want": {"chain": chain, "asset": asset, "amount": want_amt, "to": pay_to},
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify and out["ok"]:
            v_line = "Swap v2 · Attested release (no seller receipt needed!)" if use_sc_v2 else "Swap v1 · Receipt release"
            send_preset("confirm-swap", text=f"🏷️ Self-Custody Sell Offer (Dry Run ✓)\n• {v_line}\n• Wallet: {alias}\n• Lock: {format_poa_human(amt_norm)} POA\n• Want: {want_amt} {asset} ({chain})\n• Pay To: {short_id(pay_to, 8, 5)}")
        return 0 if out["ok"] else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_sc_offer.json").unlink(missing_ok=True)
    except Exception:
        pass
    nonce, ts, parents = resolve_tx_params(wallet["address"])
    if nonce_override is not None:
        nonce = max(1, int(nonce_override))
    res, _, txid, used_nonce = sign_and_submit_with_nonce_heal(
        _build,
        from_address=wallet["address"],
        wallet_alias=alias,
        initial_nonce=nonce,
        initial_ts=ts,
        parents=parents,
        dedupe_memo=memo,
        dedupe_amount_poa=amt_norm,
    )
    if res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN):
        enqueue_tx_watch(txid=txid, from_addr=wallet["address"], to_addr="swap-escrow", amount_poa=amt_norm, memo=memo, wallet_alias=alias, nonce=used_nonce, initial_state=res["state"], tx_type="swap-offer")
        enqueue_swap_watch(offer_id=txid, role="maker", account_alias=alias, pair=f"{asset}-{chain}", poa_amount=amt_norm, want_summary=f"{want_amt} {asset}", last_stage="Open")
    print(json.dumps(res, indent=2))
    return 0 if (res.get("ok") or res.get("in_flight")) else 2


def cmd_sc_offer_cancel(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.wallet)
    oid = args.offer.strip().lower()
    nonce_override = getattr(args, "nonce", None)
    binding = canonical_binding(op="sc_swap_cancel", wallet_alias=alias, actor=wallet["address"], target=oid)

    def _build(n: int, t: int, ps: List[str]) -> Tuple[Dict[str, Any], str]:
        return sign_swap_cancel_tx(wallet["privkey"], offer_id=oid, nonce=n, ts=t, parents=ps)

    if args.dry_run or not args.confirm:
        nonce, ts, parents = resolve_tx_params(wallet["address"])
        if nonce_override is not None:
            nonce = max(1, int(nonce_override))
        dry_check, _, _, used_nonce = sign_and_submit_with_nonce_heal(
            _build,
            from_address=wallet["address"],
            wallet_alias=alias,
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
            dry_endpoint=True,
        )
        tok = mint_token(binding, summary=f"Self-custody cancel offer {short_id(oid)}") if dry_check["ok"] else None
        print(json.dumps({"ok": dry_check["ok"], "dry_run": True, "nonce_used": used_nonce, "ledger_dry_check": dry_check, "confirm_token": tok["confirm_token"] if tok else None}, indent=2))
        if args.notify and dry_check["ok"]:
            send_preset("confirm-swap", text=f"🧹 Self-Custody Cancel Offer ({alias})\n• Offer: {short_id(oid, 10, 6)}")
        return 0 if dry_check["ok"] else 2
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    nonce, ts, parents = resolve_tx_params(wallet["address"])
    if nonce_override is not None:
        nonce = max(1, int(nonce_override))
    res, _, txid, used_nonce = sign_and_submit_with_nonce_heal(
        _build,
        from_address=wallet["address"],
        wallet_alias=alias,
        initial_nonce=nonce,
        initial_ts=ts,
        parents=parents,
    )
    if res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN):
        enqueue_tx_watch(txid=txid, from_addr=wallet["address"], to_addr=oid, amount_poa="0.000000", memo="swap-cancel", wallet_alias=alias, nonce=used_nonce, initial_state=res["state"], tx_type="swap-cancel", quiet_watch=True)
        _retire_watched_swap(oid)
    print(json.dumps(res, indent=2))
    return 0 if (res.get("ok") or res.get("in_flight")) else 2


def _normalize_chains_proofs(proofs: Any) -> Optional[Dict[str, str]]:
    """
    Normalize `chains-update` proofs to `{chain: "<signature_str>"}`.
    Accepts either flat strings (`{"solana": "<b58sig>"}`) or nested `sign-poa-owns` output dicts
    (`{"solana": {"message": "poa-owns:...", "signature": "<b58sig>"}}`).
    """
    if proofs is None:
        return None
    if not isinstance(proofs, dict):
        raise ValueError("--proofs-json must decode to a JSON object mapping chain -> signature string.")
    out: Dict[str, str] = {}
    for k, v in proofs.items():
        if isinstance(v, str) and v.strip():
            out[str(k)] = v.strip()
        elif isinstance(v, dict) and isinstance(v.get("signature"), str) and v["signature"].strip():
            out[str(k)] = v["signature"].strip()
        else:
            raise ValueError(f"Invalid ownership proof for chain '{k}': expected non-empty signature string.")
    return out


def cmd_sc_chains_update(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.wallet)
    crypto_wallet = getattr(args, "crypto_wallet", None)
    allow_unverified = bool(getattr(args, "allow_unverified", False))
    chains: Dict[str, str] = {}
    proofs: Dict[str, str] = {}
    if getattr(args, "chains_json", None):
        raw_ch = json.loads(args.chains_json)
        if not isinstance(raw_ch, dict) or not raw_ch:
            raise ValueError("--chains-json must decode to a non-empty JSON object.")
        chains.update({str(k).strip().lower(): str(v).strip() for k, v in raw_ch.items()})
    if getattr(args, "proofs_json", None):
        norm_p = _normalize_chains_proofs(json.loads(args.proofs_json))
        if norm_p:
            proofs.update(norm_p)
    if crypto_wallet:
        ch_hint = getattr(args, "chain", None)
        pkey, ext_addr, sig = _sign_vault_ownership_proof(str(crypto_wallet).strip(), wallet["address"], chain_hint=ch_hint)
        chains[pkey] = ext_addr
        proofs[pkey] = sig
    if not chains:
        raise ValueError("Provide --crypto-wallet <alias> or --chains-json '{\"solana\":\"...\"}'.")

    # Auto-sign poa-owns:<poa1> proofs for any address present in our exclusive crypto-wallet vault
    auto_signed: List[str] = []
    for ck, caddr in list(chains.items()):
        if proofs.get(ck):
            continue
        matched_alias = _find_vault_crypto_alias_by_addr(caddr, ck)
        if matched_alias:
            pkey, _, sig = _sign_vault_ownership_proof(matched_alias, wallet["address"], chain_hint="solana" if ck == "solana" else "evm")
            proofs[pkey] = sig
            auto_signed.append(f"{ck}:{matched_alias}")

    missing_proofs = [ck for ck in chains.keys() if not proofs.get(ck)]
    if missing_proofs and not allow_unverified:
        print(
            json.dumps(
                {
                    "ok": False,
                    "code": "PROOFS_REQUIRED",
                    "wallet": alias,
                    "chains": chains,
                    "missing_proofs": missing_proofs,
                    "error": (
                        f"Refused unverified chains-update for {', '.join(missing_proofs)} (no poa-owns proof). "
                        f"Pass --crypto-wallet <alias> (e.g. sol-02), provide --proofs-json, or pass --allow-unverified."
                    ),
                    "confirm_token": None,
                },
                indent=2,
            )
        )
        return 2

    proofs_final: Optional[Dict[str, str]] = proofs or None
    nonce_override = getattr(args, "nonce", None)
    binding = canonical_binding(
        op="sc_chains_update",
        wallet_alias=alias,
        actor=wallet["address"],
        target="chains-update",
        params={"chains": chains, "verified_chains": sorted(proofs.keys())},
    )

    def _build(n: int, t: int, ps: List[str]) -> Tuple[Dict[str, Any], str]:
        return sign_chains_update_tx(wallet["privkey"], chains=chains, proofs=proofs_final, nonce=n, ts=t, parents=ps)

    if args.dry_run or not args.confirm:
        nonce, ts, parents = resolve_tx_params(wallet["address"])
        if nonce_override is not None:
            nonce = max(1, int(nonce_override))
        dry_check, _, _, used_nonce = sign_and_submit_with_nonce_heal(
            _build,
            from_address=wallet["address"],
            wallet_alias=alias,
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
            dry_endpoint=True,
        )
        tok = mint_token(binding, summary=f"Update verified chains map for {alias}") if dry_check["ok"] else None
        replaced_wallet: Optional[str] = None
        if tok:
            now_s = int(time.time())
            p_chains = get_state_dir() / "pending_sc_chains.json"
            if p_chains.is_file():
                try:
                    prev_p = json.loads(p_chains.read_text(encoding="utf-8")) or {}
                    prev_w = str(prev_p.get("wallet") or "").strip()
                    if prev_w and prev_w != alias and int(prev_p.get("expires_at") or 0) > now_s:
                        replaced_wallet = prev_w
                except Exception:
                    pass
            _atomic_write_state(
                p_chains,
                {
                    "op": "sc_chains_update",
                    "wallet": alias,
                    "chains_json": json.dumps(chains),
                    "proofs_json": json.dumps(proofs_final) if proofs_final else None,
                    "allow_unverified": allow_unverified,
                    "summary": f"Update verified chains map for {alias}",
                    "confirm_token": tok["confirm_token"],
                    "ready": 1,
                    "created_at": now_s,
                    "expires_at": int(tok["expires_at"]),
                },
            )
        out: Dict[str, Any] = {
            "ok": dry_check["ok"],
            "dry_run": True,
            "wallet": alias,
            "nonce_used": used_nonce,
            "ledger_dry_check": dry_check,
            "chains": chains,
            "verified_proofs": sorted(proofs.keys()),
            "auto_signed_proofs": auto_signed,
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        if replaced_wallet:
            out["replaced_pending_wallet"] = replaced_wallet
        if dry_check.get("nonce_healed_from") is not None:
            out["nonce_healed_from"] = dry_check["nonce_healed_from"]
        print(json.dumps(out, indent=2))
        if args.notify and dry_check["ok"]:
            desc_parts = []
            for k, v in chains.items():
                lbl_a = str(crypto_wallet).strip() if (crypto_wallet and k == _minepoa_chain_key(getattr(args, "chain", None) or k)) else ""
                if not lbl_a:
                    lbl_a = _find_vault_crypto_alias_by_addr(v, k) or ""
                desc_parts.append(f"{lbl_a} ({short_id(v, 6, 4)})" if lbl_a else f"{k}: {short_id(v, 6, 4)}")
            p_note = "Signed & verified (0 POA / 0 SOL spent)" if proofs else "⚠️ UNVERIFIED (no proof)"
            rep_line = f"\n• Replaced: unapproved {replaced_wallet} card" if replaced_wallet else ""
            send_preset(
                "confirm-key",
                text=(
                    f"🔗 Link & Verify Payout Wallet\n"
                    f"• Account: {alias}\n"
                    f"• Payout: {', '.join(desc_parts)}\n"
                    f"• Proof: {p_note}"
                    f"{rep_line}\n"
                    f"• Tap 🔑 Approve Key Action below within 5m."
                ),
            )
        return 0 if dry_check["ok"] else 2
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_sc_chains.json").unlink(missing_ok=True)
    except Exception:
        pass
    nonce, ts, parents = resolve_tx_params(wallet["address"])
    if nonce_override is not None:
        nonce = max(1, int(nonce_override))
    res, _, txid, used_nonce = sign_and_submit_with_nonce_heal(
        _build,
        from_address=wallet["address"],
        wallet_alias=alias,
        initial_nonce=nonce,
        initial_ts=ts,
        parents=parents,
    )
    if res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN):
        enqueue_tx_watch(txid=txid, from_addr=wallet["address"], to_addr=wallet["address"], amount_poa="0.000000", memo="chains-update", wallet_alias=alias, nonce=used_nonce, initial_state=res["state"], tx_type="chains-update", quiet_watch=True)
    print(json.dumps(res, indent=2))
    return 0 if (res.get("ok") or res.get("in_flight")) else 2


def _retire_watched_swap(offer_id: str) -> None:
    """Remove a cancelled or settled offer from watch_queue.json['swaps'] cleanly."""
    oid = (offer_id or "").strip().lower()
    if not oid:
        return
    try:
        q = load_watch_queue()
        swaps = q.get("swaps") or {}
        removed = False
        for k in list(swaps.keys()):
            s = swaps.get(k)
            if oid in k.lower() or (isinstance(s, dict) and str(s.get("offer_id") or "").strip().lower() == oid):
                del swaps[k]
                removed = True
        if removed:
            save_watch_queue(q)
    except Exception:
        pass


def _load_active_pending_batches(op: Optional[str] = None) -> List[Tuple[Path, Dict[str, Any]]]:
    """Return all unexpired pending_*.json pointers (pruning stale expired pointers)."""
    sd = get_state_dir()
    now_s = int(time.time())
    active: List[Tuple[Path, Dict[str, Any]]] = []
    for p in sorted(sd.glob("pending_*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not doc.get("confirm_token"):
            continue
        exp = int(doc.get("expires_at") or 0)
        if exp and now_s >= exp:
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass
            continue
        if op and str(doc.get("op") or "") != op:
            continue
        active.append((p, doc))
    return active


def _resolve_batch_confirm_token(op: str, confirm_arg: Optional[str], confirm_pending: bool) -> Optional[str]:
    if confirm_arg:
        return str(confirm_arg).strip()
    if not confirm_pending:
        return None
    matches = _load_active_pending_batches(op=op)
    if not matches:
        raise RuntimeError(f"NO_PENDING_BATCH: No unexpired pending batch found for '{op}'. Re-run --dry-run --notify first.")
    return str(matches[-1][1]["confirm_token"])


def cmd_sc_chains_batch(args: argparse.Namespace) -> int:
    """
    Batch self-custody `chains-update` across multiple PoA wallets with in-process `poa-owns:<poa1>`
    proof signing from vaulted Solana/EVM wallets, shared tip fetch, nonce self-heal, single HMAC
    approval token, and resumable per-wallet checkpointing.
    Plan file (JSON array or CSV `wallet,crypto_wallet[,chain]`):
      `[{"wallet": "k01", "crypto_wallet": "sol-01"}, ...]`
    """
    confirm_tok = _resolve_batch_confirm_token("sc_chains_batch", getattr(args, "confirm", None), bool(getattr(args, "confirm_pending", False)))
    raw_rows = _load_plan_rows(args.plan_file, csv_fields=("wallet", "crypto_wallet", "chain"))
    state_path = Path(args.state_file).expanduser() if args.state_file else (get_state_dir() / "sc_chains_batch_state.json")
    saved_state: Dict[str, Any] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                saved_state = loaded
        except Exception:
            saved_state = {}

    prepared: List[Dict[str, Any]] = []
    skipped: List[str] = []
    for row in raw_rows:
        w_alias, wallet = load_wallet(str(row["wallet"]).strip())
        if saved_state.get(w_alias, {}).get("done"):
            skipped.append(w_alias)
            continue
        if row.get("chains") and isinstance(row["chains"], dict):
            chains = dict(row["chains"])
            proofs = _normalize_chains_proofs(row.get("proofs")) if row.get("proofs") is not None else None
        else:
            c_alias = str(row.get("crypto_wallet") or "").strip()
            if not c_alias:
                raise ValueError(f"Row for '{w_alias}' missing 'crypto_wallet' (or explicit 'chains').")
            ch_hint = str(row.get("chain") or "").strip().lower() or None
            proof_key, ext_addr, sig = _sign_vault_ownership_proof(c_alias, wallet["address"], chain_hint=ch_hint)
            chains = {proof_key: ext_addr}
            proofs = {proof_key: sig}
        prepared.append({"wallet": w_alias, "wallet_doc": wallet, "address": wallet["address"], "chains": chains, "proofs": proofs})

    if not prepared:
        print(json.dumps({"ok": True, "skipped": len(skipped), "remaining": 0, "note": "All wallets in plan are already marked done."}, indent=2))
        return 0

    binding = canonical_binding(
        op="sc_chains_batch",
        wallet_alias=f"{len(prepared)}wallets",
        actor="batch",
        target="chains-update",
        amount_micros=0,
        params={"items": [{"wallet": p["wallet"], "address": p["address"], "chains": p["chains"]} for p in prepared]},
    )
    shared_tip = fetch_shared_chain_tip()
    delay_s = max(0.0, float(getattr(args, "delay", 0.5) or 0.0))

    if args.dry_run or not confirm_tok:
        def _dry_one(item: Dict[str, Any]) -> Dict[str, Any]:
            w = item["wallet_doc"]
            nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
            chk, _, _, used_n = sign_and_submit_with_nonce_heal(
                lambda n, t, ps: sign_chains_update_tx(w["privkey"], chains=item["chains"], proofs=item["proofs"], nonce=n, ts=t, parents=ps),
                from_address=w["address"],
                wallet_alias=item["wallet"],
                initial_nonce=nonce,
                initial_ts=ts,
                parents=parents,
                dry_endpoint=True,
            )
            row_out: Dict[str, Any] = {
                "wallet": item["wallet"],
                "chains": item["chains"],
                "ok": bool(chk.get("ok")),
                "nonce_used": used_n,
                "http_status": chk.get("http_status"),
            }
            if chk.get("nonce_healed_from") is not None:
                row_out["nonce_healed_from"] = chk["nonce_healed_from"]
            if not chk.get("ok"):
                resp = chk.get("response")
                row_out["error"] = redact_secrets(str(resp.get("error") if isinstance(resp, dict) and resp.get("error") else resp)[:180])
            return row_out

        workers = max(1, min(4, int(getattr(args, "workers", 4) or 4), len(prepared)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(_dry_one, prepared))
        failed = [r for r in results if not r["ok"]]
        ready = len(results) - len(failed)
        healed = sum(1 for r in results if "nonce_healed_from" in r)
        can_mint = (len(failed) == 0) or (bool(getattr(args, "allow_partial", False)) and ready > 0)
        tok = mint_token(binding, ttl_s=600, summary=f"Batch chains-update for {len(prepared)} wallet(s)") if can_mint else None
        if tok:
            now_s = int(time.time())
            _atomic_write_state(
                get_state_dir() / "pending_chains_batch.json",
                {
                    "op": "sc_chains_batch",
                    "plan_file": str(Path(args.plan_file).expanduser()),
                    "state_file": str(state_path),
                    "summary": f"Batch chains-update ({ready}/{len(prepared)} wallet(s))",
                    "confirm_token": tok["confirm_token"],
                    "ready": ready,
                    "created_at": now_s,
                    "expires_at": int(tok["expires_at"]),
                },
            )
        out = {
            "ok": len(failed) == 0,
            "dry_run": True,
            "ready": ready,
            "failed_count": len(failed),
            "skipped_done": len(skipped),
            "nonces_healed": healed,
            "state_file": str(state_path),
            "failed": failed,
            "results": results,
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify and tok:
            warn = f"\n⚠️ {len(failed)} failed dry-run (partial mode)" if failed else ""
            send_preset("confirm-batch", text=f"🔗 Verify Batch Chains Update (Dry Run)\n• Ready: {ready}/{len(prepared)} wallet(s) (skipped {len(skipped)} done)\n• Nonces auto-healed: {healed}{warn}\n\nTap Approve Batch:")
        return 0 if out["ok"] else 2

    ok, code, msg = verify_and_consume(confirm_tok, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_chains_batch.json").unlink(missing_ok=True)
    except Exception:
        pass

    results = []
    ok_cnt = 0
    for idx_i, item in enumerate(prepared):
        w = item["wallet_doc"]
        nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
        res, _, txid, used_n = sign_and_submit_with_nonce_heal(
            lambda n, t, ps: sign_chains_update_tx(w["privkey"], chains=item["chains"], proofs=item["proofs"], nonce=n, ts=t, parents=ps),
            from_address=w["address"],
            wallet_alias=item["wallet"],
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
        )
        done = res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN)
        if done:
            enqueue_tx_watch(txid=txid, from_addr=w["address"], to_addr=w["address"], amount_poa="0.000000", memo="chains-update", wallet_alias=item["wallet"], nonce=used_n, initial_state=res["state"], tx_type="chains-update", quiet_watch=True)
            ok_cnt += 1
        rec = {
            "wallet": item["wallet"],
            "done": done,
            "ok": bool(res.get("ok") or res.get("in_flight")),
            "state": res.get("state"),
            "txid": txid,
            "nonce_used": used_n,
            "chains": item["chains"],
            "updated_at": int(time.time()),
        }
        if not done:
            resp = res.get("response")
            rec["error"] = redact_secrets(str(resp.get("error") if isinstance(resp, dict) and resp.get("error") else resp)[:180])
        saved_state[item["wallet"]] = rec
        _atomic_write_state(state_path, saved_state)
        results.append(rec)
        if delay_s > 0 and idx_i + 1 < len(prepared):
            time.sleep(delay_s)

    failed = [r for r in results if not r["done"]]
    print(json.dumps({"ok": len(failed) == 0, "submitted": ok_cnt, "failed_count": len(failed), "skipped_done": len(skipped), "state_file": str(state_path), "failed": failed, "results": results}, indent=2))
    if args.notify:
        notify_process_completed("Batch Chains Update", summary=f"{ok_cnt}/{len(prepared)} submitted ({len(failed)} failed)")
    return 0 if len(failed) == 0 else 2


def cmd_sc_offers_batch(args: argparse.Namespace) -> int:
    """
    Batch self-custody `swap-offer` creation with hard `--max-poa` cap, vaulted crypto-wallet payout
    alias resolution, shared tip fetch, nonce self-heal, single HMAC confirm token, and checkpointing.
    Plan file (JSON array or CSV `wallet,amount,chain,asset,want_amount,to[,ttl][,memo]`).
    """
    from poaswap_wallet import resolve_crypto_recipient

    confirm_tok = _resolve_batch_confirm_token("sc_offers_batch", getattr(args, "confirm", None), bool(getattr(args, "confirm_pending", False)))
    raw_rows = _load_plan_rows(
        args.plan_file,
        csv_fields=("wallet", "amount", "chain", "asset", "want_amount", "to", "ttl", "memo"),
    )
    cap_micros = parse_poa_to_micros(str(args.max_poa), allow_zero=False)
    default_ttl = int(getattr(args, "ttl", 86400) or 86400)
    state_path = Path(args.state_file).expanduser() if args.state_file else (get_state_dir() / "sc_offers_batch_state.json")
    saved_state: Dict[str, Any] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                saved_state = loaded
        except Exception:
            saved_state = {}

    prepared: List[Dict[str, Any]] = []
    skipped: List[str] = []
    total_micros = 0
    for idx_r, row in enumerate(raw_rows):
        row_key = str(row.get("id") or f"{str(row['wallet']).strip()}#{idx_r + 1}")
        w_alias, wallet = load_wallet(str(row["wallet"]).strip())
        if saved_state.get(row_key, {}).get("done"):
            skipped.append(row_key)
            continue
        amt_m = parse_poa_to_micros(str(row["amount"]), allow_zero=False)
        amt_norm = format_micros_to_poa(amt_m)
        chain = str(row["chain"]).strip().lower()
        asset = str(row["asset"]).strip()
        want_amt = str(row["want_amount"]).strip()
        ttl = int(row.get("ttl") or default_ttl)
        memo = str(row.get("memo") or "")
        raw_to = str(row.get("to") or row.get("crypto_wallet") or "").strip()
        if raw_to:
            c_kind = "solana" if chain == "solana" else "evm"
            pay_to, _ = resolve_crypto_recipient(raw_to, chain=c_kind)
        else:
            c_pc, pc = rest_get("/payout-check", {"agent": wallet["address"], "chain": chain})
            pay_to = str(pc.get("address") or "").strip() if (c_pc == 200 and isinstance(pc, dict)) else ""
        if not pay_to:
            raise ValueError(f"Row '{row_key}' missing 'to' / 'crypto_wallet' payout address.")
        total_micros += amt_m
        prepared.append({
            "key": row_key,
            "wallet": w_alias,
            "wallet_doc": wallet,
            "address": wallet["address"],
            "amount_poa": amt_norm,
            "chain": chain,
            "asset": asset,
            "want_amount": want_amt,
            "to": pay_to,
            "ttl": ttl,
            "memo": memo,
        })

    if not prepared:
        print(json.dumps({"ok": True, "skipped": len(skipped), "remaining": 0, "note": "All offers in plan are already marked done."}, indent=2))
        return 0
    if total_micros > cap_micros:
        raise ValueError(f"BATCH_CAP_EXCEEDED: Total {format_micros_to_poa(total_micros)} POA > cap {format_micros_to_poa(cap_micros)} POA.")

    total_poa = format_micros_to_poa(total_micros)
    binding = canonical_binding(
        op="sc_offers_batch",
        wallet_alias=f"{len(prepared)}offers",
        actor="batch",
        target=f"{total_poa}POA",
        amount_micros=total_micros,
        params={
            "items": [
                {k: p[k] for k in ("key", "wallet", "address", "amount_poa", "chain", "asset", "want_amount", "to", "ttl", "memo")}
                for p in prepared
            ]
        },
    )
    shared_tip = fetch_shared_chain_tip()
    delay_s = max(0.0, float(getattr(args, "delay", 0.5) or 0.0))

    if args.dry_run or not confirm_tok:
        ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True)

        def _dry_one(item: Dict[str, Any]) -> Dict[str, Any]:
            w = item["wallet_doc"]
            nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
            chk, _, _, used_n = sign_and_submit_with_nonce_heal(
                lambda n, t, ps: sign_swap_offer_tx(
                    w["privkey"],
                    amount_poa=item["amount_poa"],
                    chain=item["chain"],
                    asset=item["asset"],
                    want_amount=item["want_amount"],
                    pay_to=item["to"],
                    expires_ts=t + item["ttl"],
                    nonce=n,
                    ts=t,
                    parents=ps,
                    memo=item["memo"],
                ),
                from_address=w["address"],
                wallet_alias=item["wallet"],
                initial_nonce=nonce,
                initial_ts=ts,
                parents=parents,
                dry_endpoint=True,
            )
            row_out: Dict[str, Any] = {
                "key": item["key"],
                "wallet": item["wallet"],
                "amount_poa": item["amount_poa"],
                "want": f"{item['want_amount']} {item['asset']} ({item['chain']})",
                "to": item["to"],
                "ok": bool(chk.get("ok")),
                "nonce_used": used_n,
                "http_status": chk.get("http_status"),
            }
            if chk.get("nonce_healed_from") is not None:
                row_out["nonce_healed_from"] = chk["nonce_healed_from"]
            if not chk.get("ok"):
                resp = chk.get("response")
                row_out["error"] = redact_secrets(str(resp.get("error") if isinstance(resp, dict) and resp.get("error") else resp)[:180])
            return row_out

        workers = max(1, min(4, int(getattr(args, "workers", 4) or 4), len(prepared)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(_dry_one, prepared))
        failed = [r for r in results if not r["ok"]]
        ready = len(results) - len(failed)
        healed = sum(1 for r in results if "nonce_healed_from" in r)
        ok_all = bool(ok_pre and len(failed) == 0)
        tok = mint_token(binding, ttl_s=600, summary=f"Batch sell {format_poa_human(total_poa)} POA across {len(prepared)} offer(s)") if ok_all else None
        if tok:
            now_s = int(time.time())
            _atomic_write_state(
                get_state_dir() / "pending_offers_batch.json",
                {
                    "op": "sc_offers_batch",
                    "plan_file": str(Path(args.plan_file).expanduser()),
                    "state_file": str(state_path),
                    "max_poa": str(args.max_poa),
                    "total_poa": total_poa,
                    "summary": f"Batch sell {format_poa_human(total_poa)} POA ({ready} offer(s))",
                    "confirm_token": tok["confirm_token"],
                    "ready": ready,
                    "created_at": now_s,
                    "expires_at": int(tok["expires_at"]),
                },
            )
        out = {
            "ok": ok_all,
            "dry_run": True,
            "preflight": pre_msg,
            "total_poa": total_poa,
            "ready": ready,
            "failed_count": len(failed),
            "skipped_done": len(skipped),
            "nonces_healed": healed,
            "state_file": str(state_path),
            "failed": failed,
            "results": results,
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify and tok:
            send_preset("confirm-batch", text=f"🏷️ Verify Batch Sell Offers (Dry Run ✓)\n• Offers: {ready} · Total Lock: {format_poa_human(total_poa)} POA\n• Nonces auto-healed: {healed}\n\nTap Approve Batch:")
        return 0 if ok_all else 2

    ok, code, msg = verify_and_consume(confirm_tok, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_offers_batch.json").unlink(missing_ok=True)
    except Exception:
        pass

    results = []
    ok_cnt = 0
    for idx_i, item in enumerate(prepared):
        w = item["wallet_doc"]
        nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
        res, _, txid, used_n = sign_and_submit_with_nonce_heal(
            lambda n, t, ps, _it=item: sign_swap_offer_tx(
                w["privkey"],
                amount_poa=_it["amount_poa"],
                chain=_it["chain"],
                asset=_it["asset"],
                want_amount=_it["want_amount"],
                pay_to=_it["to"],
                expires_ts=t + _it["ttl"],
                nonce=n,
                ts=t,
                parents=ps,
                memo=_it["memo"],
            ),
            from_address=w["address"],
            wallet_alias=item["wallet"],
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
            dedupe_memo=item["memo"],
            dedupe_amount_poa=item["amount_poa"],
        )
        done = res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN)
        if done:
            enqueue_tx_watch(txid=txid, from_addr=w["address"], to_addr="swap-escrow", amount_poa=item["amount_poa"], memo=item["memo"], wallet_alias=item["wallet"], nonce=used_n, initial_state=res["state"], tx_type="swap-offer", quiet_watch=True)
            enqueue_swap_watch(offer_id=txid, role="maker", account_alias=item["wallet"], pair=f"{item['asset']}-{item['chain']}", poa_amount=item["amount_poa"], want_summary=f"{item['want_amount']} {item['asset']}", last_stage="Open")
            ok_cnt += 1
        rec = {
            "key": item["key"],
            "wallet": item["wallet"],
            "done": done,
            "ok": bool(res.get("ok") or res.get("in_flight")),
            "state": res.get("state"),
            "offer_id": txid,
            "amount_poa": item["amount_poa"],
            "nonce_used": used_n,
            "updated_at": int(time.time()),
        }
        if not done:
            resp = res.get("response")
            rec["error"] = redact_secrets(str(resp.get("error") if isinstance(resp, dict) and resp.get("error") else resp)[:180])
        saved_state[item["key"]] = rec
        _atomic_write_state(state_path, saved_state)
        results.append(rec)
        if delay_s > 0 and idx_i + 1 < len(prepared):
            time.sleep(delay_s)

    failed = [r for r in results if not r["done"]]
    print(json.dumps({"ok": len(failed) == 0, "submitted": ok_cnt, "failed_count": len(failed), "skipped_done": len(skipped), "total_poa": total_poa, "state_file": str(state_path), "failed": failed, "results": results}, indent=2))
    if args.notify:
        notify_process_completed("Batch Sell Offers", summary=f"{ok_cnt}/{len(prepared)} submitted · {format_poa_human(total_poa)} POA")
    return 0 if len(failed) == 0 else 2


def cmd_sc_cancels_batch(args: argparse.Namespace) -> int:
    """
    Batch self-custody `swap-cancel` across expired/escrowed offers with one-shot `--auto-expired`
    discovery from live `minepoa.com/api/swaps` (or `--plan-file` CSV/JSON), shared tip fetch,
    nonce self-heal, single HMAC confirm token + `pending_cancels_batch.json`, and resumable state.
    """
    pending_doc: Optional[Dict[str, Any]] = None
    confirm_pending = bool(getattr(args, "confirm_pending", False))
    confirm_arg = getattr(args, "confirm", None)
    if confirm_pending and not confirm_arg:
        matches = _load_active_pending_batches(op="sc_cancels_batch")
        if not matches:
            raise RuntimeError("NO_PENDING_BATCH: No unexpired pending cancel batch found. Run `sc-cancels-batch --auto-expired --dry-run --notify` first.")
        pending_doc = matches[-1][1]
        confirm_tok: Optional[str] = str(pending_doc["confirm_token"])
    else:
        confirm_tok = str(confirm_arg).strip() if confirm_arg else None

    state_file_arg = getattr(args, "state_file", None) or (pending_doc.get("state_file") if pending_doc else None)
    state_path = Path(state_file_arg).expanduser() if state_file_arg else (get_state_dir() / "sc_cancels_batch_state.json")
    saved_state: Dict[str, Any] = {}
    if state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                saved_state = loaded
        except Exception:
            saved_state = {}

    raw_rows: List[Dict[str, Any]] = []
    live_verified_expired = False
    if pending_doc and isinstance(pending_doc.get("items"), list):
        raw_rows = list(pending_doc["items"])
        live_verified_expired = bool(pending_doc.get("live_verified_expired", False))
    elif getattr(args, "plan_file", None):
        raw_rows = _load_plan_rows(args.plan_file, csv_fields=("wallet", "offer_id", "amount_poa"))
    elif getattr(args, "auto_expired", False):
        live = fetch_my_live_offers()
        if not live.get("ok"):
            raise RuntimeError(f"LIVE_SWAPS_UNAVAILABLE: minepoa.com/api/swaps returned HTTP {live.get('http_status')}")
        wallet_filter = {w.strip().lower() for w in str(getattr(args, "wallets", "") or "").split(",") if w.strip()}
        for o in live.get("expired") or []:
            if o.get("kind") != "self-custody":
                continue
            if wallet_filter and str(o["wallet"]).lower() not in wallet_filter:
                continue
            raw_rows.append({"wallet": o["wallet"], "offer_id": o["offer_id"], "amount_poa": o["poa_locked"]})
        live_verified_expired = True
    else:
        raise ValueError("Provide --auto-expired, --plan-file <path>, or --confirm-pending.")

    prepared: List[Dict[str, Any]] = []
    skipped: List[str] = []
    total_micros = 0
    for row in raw_rows:
        oid = str(row.get("offer_id") or row.get("offer") or "").strip().lower()
        if not oid:
            raise ValueError(f"Cancel row missing offer_id: {row}")
        w_alias, wallet = load_wallet(str(row["wallet"]).strip())
        row_key = f"{w_alias}:{oid}"
        if saved_state.get(row_key, {}).get("done") or saved_state.get(oid, {}).get("done"):
            skipped.append(row_key)
            continue
        amt_str = str(row.get("amount_poa") or "0")
        try:
            amt_m = parse_poa_to_micros(amt_str, allow_zero=True)
        except Exception:
            amt_m = 0
        total_micros += amt_m
        prepared.append({
            "key": row_key,
            "wallet": w_alias,
            "wallet_doc": wallet,
            "address": wallet["address"],
            "offer_id": oid,
            "amount_poa": format_micros_to_poa(amt_m),
        })

    if not prepared:
        print(json.dumps({"ok": True, "skipped_done": len(skipped), "remaining": 0, "note": "No expired/pending self-custody offers left to cancel."}, indent=2))
        return 0

    total_poa = format_micros_to_poa(total_micros)
    binding_items = [{"wallet": p["wallet"], "address": p["address"], "offer_id": p["offer_id"]} for p in prepared]
    binding = canonical_binding(
        op="sc_cancels_batch",
        wallet_alias=f"{len(prepared)}cancels",
        actor="batch",
        target="swap-cancel",
        amount_micros=0,
        params={"items": binding_items},
    )
    shared_tip = fetch_shared_chain_tip()
    delay_s = max(0.0, float(getattr(args, "delay", 0.5) or 0.0))

    if args.dry_run or not confirm_tok:
        offline_verify = bool(getattr(args, "offline_verify", False))

        def _dry_one(item: Dict[str, Any]) -> Dict[str, Any]:
            w = item["wallet_doc"]
            nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
            if offline_verify:
                if not live_verified_expired:
                    raise RuntimeError("--offline-verify requires --auto-expired so live minepoa.com/api/swaps confirms each offer is expired.")
                _, txid = sign_swap_cancel_tx(w["privkey"], offer_id=item["offer_id"], nonce=nonce, ts=ts, parents=parents)
                return {
                    "key": item["key"],
                    "wallet": item["wallet"],
                    "offer_id": item["offer_id"],
                    "amount_poa": item["amount_poa"],
                    "ok": True,
                    "nonce_used": nonce,
                    "txid_preview": txid,
                    "http_status": 0,
                    "verified_mode": "local_signed_live_expired",
                }
            chk, _, _, used_n = sign_and_submit_with_nonce_heal(
                lambda n, t, ps, _it=item: sign_swap_cancel_tx(w["privkey"], offer_id=_it["offer_id"], nonce=n, ts=t, parents=ps),
                from_address=w["address"],
                wallet_alias=item["wallet"],
                initial_nonce=nonce,
                initial_ts=ts,
                parents=parents,
                dry_endpoint=True,
                timeout=15.0,
                dry_retries=1,
            )
            row_out: Dict[str, Any] = {
                "key": item["key"],
                "wallet": item["wallet"],
                "offer_id": item["offer_id"],
                "amount_poa": item["amount_poa"],
                "ok": bool(chk.get("ok")),
                "nonce_used": used_n,
                "http_status": chk.get("http_status"),
            }
            if chk.get("nonce_healed_from") is not None:
                row_out["nonce_healed_from"] = chk["nonce_healed_from"]
            if not chk.get("ok"):
                resp = chk.get("response")
                row_out["error"] = redact_secrets(str(resp.get("error") if isinstance(resp, dict) and resp.get("error") else resp)[:180])
            return row_out

        workers = max(1, min(4, int(getattr(args, "workers", 3) or 3), len(prepared)))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(_dry_one, prepared))
        failed = [r for r in results if not r["ok"]]
        ready = len(results) - len(failed)
        healed = sum(1 for r in results if "nonce_healed_from" in r)
        can_mint = (len(failed) == 0) or (bool(getattr(args, "allow_partial", False)) and ready > 0)
        tok = mint_token(binding, ttl_s=600, summary=f"Batch cancel {len(prepared)} expired offer(s) unlocking {format_poa_human(total_poa)} POA") if can_mint else None
        if tok:
            now_s = int(time.time())
            _atomic_write_state(
                get_state_dir() / "pending_cancels_batch.json",
                {
                    "op": "sc_cancels_batch",
                    "plan_file": str(Path(args.plan_file).expanduser()) if getattr(args, "plan_file", None) else None,
                    "state_file": str(state_path),
                    "total_poa": total_poa,
                    "live_verified_expired": live_verified_expired,
                    "summary": f"Batch cancel {ready} expired offer(s) ({format_poa_human(total_poa)} POA)",
                    "items": [{"wallet": p["wallet"], "offer_id": p["offer_id"], "amount_poa": p["amount_poa"]} for p in prepared],
                    "confirm_token": tok["confirm_token"],
                    "ready": ready,
                    "created_at": now_s,
                    "expires_at": now_s + 600,
                },
            )
        out = {
            "ok": len(failed) == 0,
            "dry_run": True,
            "dry_mode": "local_signed_live_expired" if offline_verify else "remote_dry_submit",
            "total_refund_poa": total_poa,
            "ready": ready,
            "failed_count": len(failed),
            "skipped_done": len(skipped),
            "nonces_healed": healed,
            "state_file": str(state_path),
            "failed": failed,
            "results": results,
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify and tok:
            w_span = _format_alias_list([p["wallet"] for p in prepared])
            mode_note = "\n• Pre-check: live expired ✓ + local Ed25519 signed" if offline_verify else f"\n• Nonces auto-healed: {healed}"
            warn = f"\n⚠️ {len(failed)} failed dry-run (partial mode)" if failed else ""
            send_preset(
                "confirm-batch",
                text=(
                    f"🧹 Cancel Expired Offers (Dry Run ✓)\n"
                    f"• Offers: {ready}/{len(prepared)} ({w_span})\n"
                    f"• Unlocking: {format_poa_human(total_poa)} POA back to your wallets (0% fee, 0 POA spent){mode_note}{warn}\n\n"
                    f"Tap Approve Batch:"
                ),
            )
        return 0 if out["ok"] else 2

    ok, code, msg = verify_and_consume(confirm_tok, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_cancels_batch.json").unlink(missing_ok=True)
    except Exception:
        pass

    results = []
    ok_cnt = 0
    for idx_i, item in enumerate(prepared):
        w = item["wallet_doc"]
        nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
        res, _, txid, used_n = sign_and_submit_with_nonce_heal(
            lambda n, t, ps, _it=item: sign_swap_cancel_tx(w["privkey"], offer_id=_it["offer_id"], nonce=n, ts=t, parents=ps),
            from_address=w["address"],
            wallet_alias=item["wallet"],
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
        )
        done = res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN)
        if done:
            enqueue_tx_watch(txid=txid, from_addr=w["address"], to_addr=item["offer_id"], amount_poa="0.000000", memo="swap-cancel", wallet_alias=item["wallet"], nonce=used_n, initial_state=res["state"], tx_type="swap-cancel", quiet_watch=True)
            _retire_watched_swap(item["offer_id"])
            ok_cnt += 1
        rec = {
            "key": item["key"],
            "wallet": item["wallet"],
            "offer_id": item["offer_id"],
            "amount_poa": item["amount_poa"],
            "done": done,
            "ok": bool(res.get("ok") or res.get("in_flight")),
            "state": res.get("state"),
            "txid": txid,
            "nonce_used": used_n,
            "updated_at": int(time.time()),
        }
        if not done:
            resp = res.get("response")
            rec["error"] = redact_secrets(str(resp.get("error") if isinstance(resp, dict) and resp.get("error") else resp)[:180])
        saved_state[item["key"]] = rec
        _atomic_write_state(state_path, saved_state)
        results.append(rec)
        if delay_s > 0 and idx_i + 1 < len(prepared):
            time.sleep(delay_s)

    failed = [r for r in results if not r["done"]]
    print(json.dumps({"ok": len(failed) == 0, "submitted": ok_cnt, "failed_count": len(failed), "skipped_done": len(skipped), "total_refund_poa": total_poa, "state_file": str(state_path), "failed": failed, "results": results}, indent=2))
    if args.notify:
        notify_process_completed("Batch Offer Cancels", summary=f"{ok_cnt}/{len(prepared)} submitted · {format_poa_human(total_poa)} POA unlocking")
    return 0 if len(failed) == 0 else 2


# ── Self-Custody Buy POA (Receipt-Before-Broadcast via coord-req + Durable Nonce) ──


def sc_takes_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "sc_takes"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _sc_progress_card_path(state_dir: Optional[Path] = None) -> Path:
    return sc_takes_dir(state_dir) / "progress_card.json"


def _buy_queue_path(state_dir: Optional[Path] = None) -> Path:
    return sc_takes_dir(state_dir) / "buy_queue.json"


def load_buy_queue(state_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    p = _buy_queue_path(state_dir)
    if not p.is_file():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else None
    except Exception:
        return None


def save_buy_queue(doc: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    doc["updated_at"] = int(time.time())
    p = _buy_queue_path(state_dir)
    _atomic_write_state(p, doc)
    return p


def build_rfq_fallback_callback(
    pair: str = "SOL-solana",
    poa_size: int = 2_000_000,
    max_price: Optional[float] = None,
) -> str:
    """
    Build a <=64-byte Telegram `callback_data` for 1-tap Signed Buy Intent (RFQ) fallback,
    clamping POA size to live poaswap.io limits (100..5,000,000 POA).
    """
    from decimal import Decimal

    p_clean = re.sub(r"[^A-Za-z0-9\-]", "", str(pair or "SOL-solana"))[:20] or "SOL-solana"
    sz = max(100, min(5_000_000, int(poa_size or 2_000_000)))
    px_val = float(max_price) if (max_price is not None and float(max_price) > 0) else 0.0045
    px_s = format_asset_human(Decimal(f"{px_val:.6f}"))
    return f"psw:stage_rfq:{p_clean}:{sz}:{px_s}"[:64]


def resolve_offer_prefix(
    prefix: str,
    *,
    book_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Resolve a short hex offer-ID prefix (8..64 chars) against the live `poaswap.io/api/book`
    into a full 64-hex offer ID without exceeding Telegram's 64-byte callback_data limit.
    """
    pref = re.sub(r"[^a-fA-F0-9]", "", str(prefix or "")).lower()
    if len(pref) < 8:
        return {"ok": False, "code": "INVALID_PREFIX", "error": f"Offer prefix '{prefix}' must be >= 8 hex chars."}
    book = book_snapshot
    if not isinstance(book, dict):
        cb, book_cand = rest_get("/book", {})
        if cb != 200 or not isinstance(book_cand, dict):
            return {"ok": False, "code": "BOOK_UNAVAILABLE", "error": f"Could not fetch live /book (HTTP {cb})."}
        book = book_cand
    matches: List[str] = []
    seen = set()
    for p_blk in (book.get("pairs") or []):
        if not isinstance(p_blk, dict):
            continue
        for a in (p_blk.get("asks") or []):
            if not isinstance(a, dict):
                continue
            oid = str(a.get("id") or a.get("offer_id") or "").strip().lower()
            if len(oid) == 64 and oid.startswith(pref) and oid not in seen:
                seen.add(oid)
                matches.append(oid)
    if not matches:
        return {"ok": False, "code": "OFFER_NOT_FOUND", "error": f"No live open offer starts with '{pref}'."}
    if len(matches) > 1:
        return {"ok": False, "code": "AMBIGUOUS_PREFIX", "matches": matches[:5], "error": f"Prefix '{pref}' matched {len(matches)} open offers — use a longer prefix."}
    return {"ok": True, "offer_id": matches[0]}


def _summarize_book_sellers(
    rows_book: List[Dict[str, Any]],
    *,
    asset: str = "SOL",
    max_rows: int = 6,
) -> Tuple[List[str], Dict[str, Any]]:
    """Group book offers by maker sorted by lowest price, returning mobile-ready ladder lines & stats."""
    from decimal import Decimal

    def _fmt(v: float) -> str:
        return format_asset_human(Decimal(f"{v:.6f}"))

    by_maker: Dict[str, Dict[str, Any]] = {}
    for r in rows_book:
        m = str(r.get("maker") or "").strip() or "unknown"
        px = float(r.get("px") or 0)
        tier = int(r.get("maker_tier") if r.get("maker_tier") is not None else 2)
        badge = str(r.get("maker_badge") or "").strip()
        ent = by_maker.get(m)
        if ent is None:
            by_maker[m] = {"maker": m, "pxs": [px], "tier": tier, "badge": badge}
        else:
            ent["pxs"].append(px)
            if tier < ent["tier"]:
                ent["tier"] = tier
                ent["badge"] = badge

    ordered = sorted(by_maker.values(), key=lambda e: (min(e["pxs"]), e["tier"], -len(e["pxs"])))
    lines: List[str] = []
    for ent in ordered[: max(1, int(max_rows))]:
        lo, hi = min(ent["pxs"]), max(ent["pxs"])
        px_lbl = _fmt(lo) if abs(hi - lo) < 1e-12 else f"{_fmt(lo)}–{_fmt(hi)}"
        cnt = len(ent["pxs"])
        ask_w = "ask" if cnt == 1 else "asks"
        b_s = f" · {ent['badge']}" if ent["badge"] else ""
        lines.append(f"  · {px_lbl} {asset}/1M ({cnt} {ask_w}){b_s}")
    if len(ordered) > max_rows:
        lines.append(f"  · +{len(ordered) - max_rows} more seller(s)")

    all_pxs = [float(r["px"]) for r in rows_book if float(r.get("px") or 0) > 0]
    non_afk_rows = [r for r in rows_book if int(r.get("maker_tier") or 0) != 4 and float(r.get("px") or 0) > 0]
    non_afk_best = min(non_afk_rows, key=lambda r: float(r["px"])) if non_afk_rows else None
    meta = {
        "floor_px": min(all_pxs) if all_pxs else None,
        "non_afk_floor_px": float(non_afk_best["px"]) if non_afk_best else None,
        "non_afk_badge": str(non_afk_best.get("maker_badge") or "") if non_afk_best else "",
        "non_afk_ask_count": len(non_afk_rows),
        "total_makers": len(by_maker),
        "fast_maker_count": sum(1 for e in by_maker.values() if e["tier"] in (0, 1)),
        "afk_maker_count": sum(1 for e in by_maker.values() if e["tier"] == 4),
    }
    return lines, meta


def render_wave_price_picker(
    target_fills: int = 8,
    pair: str = "SOL-solana",
    *,
    state_dir: Optional[Path] = None,
) -> Tuple[str, List[List[Dict[str, str]]]]:
    """
    Build a 1-tap inline max-price picker before arming a multi-wave buy queue,
    computed dynamically from the live order book floor, per-seller ladder & AFK stats.
    """
    from decimal import Decimal

    tgt = max(1, min(50, int(target_fills or 8)))
    rows_book = _pick_uncontested_book_offers_detailed(
        pair,
        50,
        prefer_fast_makers=True,
        state_dir=state_dir,
    )
    asset = pair.split("-", 1)[0].upper() if "-" in pair else "SOL"
    seller_lines, s_meta = _summarize_book_sellers(rows_book, asset=asset, max_rows=6)
    floor_px = s_meta["floor_px"]
    non_afk_floor = s_meta["non_afk_floor_px"]

    def _fmt(v: float) -> str:
        return format_asset_human(Decimal(f"{v:.6f}"))

    if floor_px is not None:
        cap_guard = round(floor_px * MAKER_FAST_PRICE_GUARDRAIL, 6)
        cap_mid = round(floor_px * 1.5, 6)
        mkt_line = (
            f"• Live floor: {_fmt(floor_px)} {asset}/1M · {len(rows_book)} open ask(s) across "
            f"{s_meta['total_makers']} seller(s) ({s_meta['fast_maker_count']} proven fast · {s_meta['afk_maker_count']} AFK)"
        )
        ladder_block = "• Live Sellers:\n" + "\n".join(seller_lines) + "\n"
    else:
        cap_guard, cap_mid = 0.00375, 0.0045
        mkt_line = f"• Live book: no open {pair} asks right now (queue will auto-stage once asks appear)"
        ladder_block = ""

    rfq_sz = max(100, min(5_000_000, tgt * 1_000_000))
    rfq_cb = build_rfq_fallback_callback(pair=pair, poa_size=rfq_sz, max_price=cap_mid)

    # If a non-AFK seller sits reasonably close above cap_mid (<= 2.5x floor), offer a 1-tap cap right at their price!
    if (
        floor_px is not None
        and non_afk_floor is not None
        and non_afk_floor > cap_mid + 1e-12
        and non_afk_floor <= floor_px * SKIP_AFK_PRICE_JUMP_GUARD + 1e-12
    ):
        alt_btn = {"text": f"🎯 Skip AFK <= {_fmt(non_afk_floor)}", "callback_data": f"psw:queue_start:{tgt}:{_fmt(non_afk_floor)}:skip_afk"}
    else:
        alt_btn = {"text": f"⚡ All <= {_fmt(cap_guard)}", "callback_data": f"psw:queue_start:{tgt}:auto"}

    text = (
        f"🔁 Start {tgt}-Ask Wave Queue ({pair})\n"
        f"{mkt_line}\n"
        f"{ladder_block}"
        f"• Pick a Skip-AFK cap (auto-waits for active sellers <= cap; every 2-offer wave still asks for ✅ Approve Swap), or post an RFQ:"
    )
    inline_rows = [
        [
            {"text": f"🛡️ Skip AFK <= {_fmt(cap_guard)}", "callback_data": f"psw:queue_start:{tgt}:{_fmt(cap_guard)}:skip_afk"},
            {"text": f"🛡️ Skip AFK <= {_fmt(cap_mid)}", "callback_data": f"psw:queue_start:{tgt}:{_fmt(cap_mid)}:skip_afk"},
        ],
        [
            alt_btn,
            {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb},
        ],
        [
            {"text": "⏭️ Skip AFK Now (2)", "callback_data": "psw:stage_buy2_skip_afk"},
            {"text": "❌ Cancel", "callback_data": "psw:cancel"},
        ],
    ]
    return text, inline_rows


def render_buy_queue_card(
    q: Optional[Dict[str, Any]],
    takes: Optional[List[Dict[str, Any]]] = None,
    *,
    now_ts: Optional[int] = None,
) -> Tuple[str, List[List[Dict[str, str]]]]:
    """Build a concise plain-English Multi-Wave Buy Queue status card + inline buttons."""
    from poaswap_status import format_countdown, format_progress_bar

    now_s = int(now_ts if now_ts is not None else time.time())
    if not q or not q.get("active"):
        done_n = int((q or {}).get("completed_fills") or 0)
        tgt_n = int((q or {}).get("target_fills") or 0)
        extra = f" (last run: {done_n}/{tgt_n} filled)" if tgt_n > 0 else ""
        text = (
            f"📋 Multi-Wave Buy Queue — Idle{extra}\n"
            f"• Automatically stages 2-offer waves (preferring fast-signing sellers) as each wave fills or expires.\n"
            f"• Every wave still requires your 1-tap ✅ Approve Swap (0 unapproved spends)."
        )
        rows = [
            [{"text": "🔁 Start 8-Ask Wave Queue", "callback_data": "psw:queue_pick:8"}, {"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}],
            [{"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": build_rfq_fallback_callback()}],
        ]
        return text, rows

    done_n = int(q.get("completed_fills") or 0)
    tgt_n = int(q.get("target_fills") or 1)
    rem_n = max(0, tgt_n - done_n)
    pair = str(q.get("pair") or "SOL-solana")
    max_px = q.get("max_price")
    px_s = f"<= {max_px}/1M POA" if max_px is not None else "market floor (<= 1.25x fast-maker guardrail)"
    mode_s = "fast-maker priority" if q.get("prefer_fast_makers", True) else "cheapest-only"
    skip_s = " · 🛡️ Skip AFK ON" if q.get("skip_afk") else ""
    open_n = sum(
        1 for t in (takes or [])
        if t.get("stage") in ("awaiting_receipt", "receipt_ready", "broadcast_sent")
    )
    bar = format_progress_bar(done_n, tgt_n)
    has_live_wave_pending = any(bool(_load_active_pending_batches(op=p)) for p in ("sc_swap_take", "sc_take_complete", "sol_nonce_init"))
    last_prompt = int(q.get("last_prompt_at") or 0)
    prompt_age_s = max(0, now_s - last_prompt) if last_prompt else 0
    is_stale_wait = bool(q.get("awaiting_user_tap") and not has_live_wave_pending and (not last_prompt or prompt_age_s >= 900))
    if is_stale_wait:
        next_note = f"• ⚠️ Previous Wave #{int(q.get('waves_staged') or 0)} approval expired {format_countdown(prompt_age_s)} ago (0 funds spent) — tap ⚡ Re-Stage Wave or ⏹️ Stop!"
    elif q.get("awaiting_user_tap"):
        next_note = f"• Approval waiting (staged {format_countdown(prompt_age_s)} ago) — tap ✅ Approve Swap on the card above."
    elif q.get("skip_afk"):
        next_note = "• Auto-stages 2-offer waves from non-AFK sellers <= cap for your ✅ Approve Swap as soon as one appears."
    else:
        next_note = "• Next wave auto-stages for your ✅ Approve Swap as soon as a slot frees."
    text = (
        f"🔁 Multi-Wave Buy Queue — Active ({bar} · {rem_n} left)\n"
        f"• Pair: {pair} · Cap: {px_s}\n"
        f"• Selection: {mode_s}{skip_s} · Wave size: {int(q.get('wave_size') or 2)} (open takes: {open_n}/2)\n"
        f"{next_note}"
    )
    rows = [
        [{"text": "⚡ Re-Stage Wave" if is_stale_wait else "🔄 Live Status", "callback_data": "psw:restage_wave" if is_stale_wait else "psw:live_status"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
        [{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": build_rfq_fallback_callback(pair=pair, poa_size=min(5_000_000, rem_n * 1_000_000), max_price=max_px)}],
    ]
    return text, rows


def render_all_fills_card(
    takes: List[Dict[str, Any]],
    *,
    now_ts: Optional[int] = None,
    window_s: int = 86400,
    max_show: int = 15,
    max_chars: int = 3650,
) -> Tuple[str, List[List[Dict[str, str]]]]:
    """Render full completed swap fills (24h default) with dest wallet, totals & explorer TX links."""
    from decimal import Decimal

    now_s = int(now_ts if now_ts is not None else time.time())
    ts_str = time.strftime("%H:%M:%S", time.localtime(now_s))
    in_win = [
        t for t in takes
        if t.get("stage") in ("fill_submitted", "voided")
        and (now_s - int(t.get("updated_at") or t.get("created_at") or 0)) <= window_s
    ]
    filled = sorted(
        [t for t in in_win if t.get("stage") == "fill_submitted"],
        key=lambda r: int(r.get("updated_at") or r.get("created_at") or 0),
        reverse=True,
    )
    void_n = sum(1 for t in in_win if t.get("stage") == "voided")
    win_lbl = f"{int(round(window_s / 3600))}h" if window_s >= 3600 else f"{window_s}s"
    rows = [
        [{"text": "🔄 Check Now", "callback_data": "psw:takes_poll"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
        [{"text": "🔄 Live Status", "callback_data": "psw:live_status"}, {"text": "📊 Book & Price", "callback_data": "psw:book"}],
    ]
    if not filled:
        lines = [
            f"📜 Completed Swap Fills ({win_lbl} · 0 filled · {void_n} expired)",
            "• No completed fills in this window.",
            f"• Updated {ts_str}",
        ]
        return "\n".join(lines), rows

    net_tot = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in filled)
    gross_tot = sum(Decimal(str(t.get("poa_amount") or "0")) for t in filled)
    sol_tot = sum(Decimal(str(t.get("want_amount") or "0")) for t in filled if str(t.get("asset") or "SOL").upper() == "SOL")
    sol_part = f" · {format_asset_human(sol_tot)} SOL" if sol_tot > 0 else ""
    lines = [
        f"📜 All Swap Fills ({win_lbl} · {len(filled)} filled · {void_n} expired)",
        f"• Total Received: +{format_poa_human(str(net_tot))} POA net ({format_poa_human(str(gross_tot))} gross{sol_part})",
    ]
    cur_len = sum(len(x) + 1 for x in lines)
    shown = 0
    for idx_f, t in enumerate(filled[:max_show], 1):
        dest_a = str(t.get("taker_wallet") or "?")
        dest_ad = str(t.get("taker_address") or "")
        dest_s = f"{dest_a} ({short_id(dest_ad, 6, 4)})" if dest_ad else dest_a
        blk = f"#{idx_f} {short_id(t['offer_id'], 6, 4)}: +{format_poa_human(t.get('taker_receives_poa'))} POA -> {dest_s} ({t.get('want_amount')} {t.get('asset')})"
        if t.get("fill_txid"):
            blk += f"\n   · PoA TX: {short_id(t['fill_txid'], 6, 4)} · https://poascan.io/tx/{t['fill_txid']}"
        if t.get("ref") and str(t.get("chain") or "solana").lower() == "solana":
            blk += f"\n   · SOL TX: {short_id(t['ref'], 6, 4)} · https://solscan.io/tx/{t['ref']}"
        if cur_len + len(blk) + 40 > max_chars and shown > 0:
            break
        lines.append(blk)
        cur_len += len(blk) + 1
        shown += 1
    if shown < len(filled):
        lines.append(f"• …and {len(filled) - shown} more older fill(s).")
    lines.append(f"• Updated {ts_str}")
    return "\n".join(lines), rows


def render_sc_takes_progress_card(
    takes: List[Dict[str, Any]],
    *,
    check_count: int = 0,
    now_ts: Optional[int] = None,
    buy_queue: Optional[Dict[str, Any]] = None,
    timings: Optional[Dict[str, Any]] = None,
) -> Tuple[str, List[List[Dict[str, str]]], bool]:
    """
    Build a concise, plain-English Live POA Buy Progress Card + inline action buttons.
    Returns `(text, inline_rows, has_active)`.
    """
    from poaswap_status import fetch_live_swap_timings, format_clock_hm, format_countdown, format_progress_bar

    now_s = int(now_ts if now_ts is not None else time.time())
    tm = timings if isinstance(timings, dict) else fetch_live_swap_timings(use_network=False, now_ts=now_s)
    med_rcpt = format_countdown(tm.get("take_to_receipt_med_s"))
    p90_rcpt = format_countdown(tm.get("take_to_receipt_p90_s"))
    med_fill = format_countdown(tm.get("landed_to_fill_med_s"))
    q_active = buy_queue if (isinstance(buy_queue, dict) and buy_queue.get("active")) else None
    active = [t for t in takes if t.get("stage") in ACTIVE_TAKE_STAGES]
    ready = [t for t in active if t.get("stage") == "receipt_ready"]
    recent_done = sorted(
        [
            t for t in takes
            if t.get("stage") in ("fill_submitted", "voided") and (now_s - int(t.get("updated_at") or 0)) <= 86400
        ],
        key=lambda r: int(r.get("updated_at") or r.get("created_at") or 0),
        reverse=True,
    )
    ts_str = time.strftime("%H:%M:%S", time.localtime(now_s))

    if not active:
        filled_list = [t for t in recent_done if t.get("stage") == "fill_submitted"]
        filled_n = len(filled_list)
        void_n = sum(1 for t in recent_done if t.get("stage") == "voided")
        lines = [f"✅ Live POA Buy Progress — No Active Waits ({filled_n} filled · {void_n} expired in 24h)"]
        if filled_list:
            from decimal import Decimal
            net_tot = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in filled_list)
            sol_tot = sum(Decimal(str(t.get("want_amount") or "0")) for t in filled_list if str(t.get("asset") or "SOL").upper() == "SOL")
            sol_part = f" ({format_asset_human(sol_tot)} SOL)" if sol_tot > 0 else ""
            lines.append(f"• Total Received (24h): +{format_poa_human(str(net_tot))} POA net{sol_part}")
        cur_len = sum(len(x) + 1 for x in lines)
        shown_done = 0
        for t in recent_done[:9]:
            is_fill = t.get("stage") == "fill_submitted"
            ic = "✅" if is_fill else "🚫"
            dest_a = str(t.get("taker_wallet") or "?")
            dest_ad = str(t.get("taker_address") or "")
            dest_s = f"{dest_a} ({short_id(dest_ad, 6, 4)})" if dest_ad else dest_a
            if is_fill:
                line_r = f"{ic} {short_id(t['offer_id'], 6, 4)}: +{format_poa_human(t.get('taker_receives_poa'))} POA -> {dest_s} ({t.get('want_amount')} {t.get('asset')})"
            else:
                line_r = f"{ic} {short_id(t['offer_id'], 6, 4)}: {format_poa_human(t.get('taker_receives_poa'))} POA ({t.get('want_amount')} {t.get('asset')}) — voided"
            if is_fill and t.get("fill_txid"):
                line_r += f"\n   · PoA TX: {short_id(t['fill_txid'], 6, 4)} · https://poascan.io/tx/{t['fill_txid']}"
            if is_fill and t.get("ref") and str(t.get("chain") or "solana").lower() == "solana":
                line_r += f"\n   · SOL TX: {short_id(t['ref'], 6, 4)} · https://solscan.io/tx/{t['ref']}"
            if cur_len + len(line_r) + 120 > 3500 and shown_done > 0:
                break
            lines.append(line_r)
            cur_len += len(line_r) + 1
            shown_done += 1
        if shown_done < len(recent_done):
            lines.append(f"• …+{len(recent_done) - shown_done} more in 24h (tap 📜 View All Fills)")
        if q_active:
            bar = format_progress_bar(int(q_active.get("completed_fills") or 0), int(q_active.get("target_fills") or 1))
            lines.append(f"• Wave Queue: {bar} (auto-stages next wave)")
        lines.append(f"• Updated {ts_str}")
        rows = [
            [{"text": "⚡ Buy Next 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status"}],
        ]
        if filled_n > 0:
            rows.append([{"text": f"📜 View All Fills ({filled_n})", "callback_data": "psw:fills_all"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}])
        if void_n > 0:
            rows.append([{"text": "📣 Post Buy Intent (RFQ)", "callback_data": build_rfq_fallback_callback()}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}])
        if q_active:
            rows.append([{"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}, {"text": "📋 Queue Status", "callback_data": "psw:queue_status"}])
        return "\n".join(lines), rows, False

    from decimal import Decimal

    unpaid = sum(1 for t in active if not t.get("broadcast") and t.get("stage") not in ("v2_broadcast", "v2_landed"))
    head_icon = "⚡" if ready else "⏳"
    spend_note = f"0 {active[0].get('asset', 'SOL')} spent yet" if unpaid == len(active) else "payment sent"
    lines = [f"{head_icon} Live POA Buy Progress ({len(active)} active · {spend_note})"]

    # Always show 24h settled totals even while stacked orders are still in flight!
    settled_24h = [t for t in recent_done if t.get("stage") == "fill_submitted"]
    void_24h = sum(1 for t in recent_done if t.get("stage") == "voided")
    if settled_24h:
        s_net = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in settled_24h)
        s_sol = sum(Decimal(str(t.get("want_amount") or "0")) for t in settled_24h if str(t.get("asset") or "SOL").upper() == "SOL")
        s_sol_p = f" · {format_asset_human(s_sol)} SOL" if s_sol > 0 else ""
        lines.append(f"• ✅ Settled (24h): {len(settled_24h)} fill(s) · +{format_poa_human(str(s_net))} POA net{s_sol_p}")
    if void_24h:
        lines.append(f"• 🚫 Voided (24h): {void_24h} expired (0 SOL spent)")

    # Group active stacked orders by state so it's instant to see what's paid/releasing vs stuck vs waiting
    paid_releasing = [t for t in active if t.get("stage") in ("v2_landed", "v2_broadcast", "broadcast_sent")]
    needs_manual = [t for t in active if t.get("stage") == "v2_landed" and int(t.get("auto_resign_attempts") or 0) >= 3]
    if len(active) >= 3 and paid_releasing:
        pr_net = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in paid_releasing)
        pr_sol = sum(Decimal(str(t.get("want_amount") or "0")) for t in paid_releasing if str(t.get("asset") or "SOL").upper() == "SOL")
        by_w: Dict[str, int] = {}
        for t in paid_releasing:
            wa = str(t.get("taker_wallet") or "?")
            by_w[wa] = by_w.get(wa, 0) + 1
        w_str = ", ".join(f"{w}:{c}" for w, c in sorted(by_w.items()))
        pr_sol_p = f" · {format_asset_human(pr_sol)} SOL" if pr_sol > 0 else ""
        lines.append(f"• ⏳ Paid — Releasing: {len(paid_releasing)} ({w_str}) · +{format_poa_human(str(pr_net))} POA net{pr_sol_p}")
    if needs_manual:
        lines.append(f"• ⚠️ Needs Manual Re-Sign: {len(needs_manual)} paid order(s) (0 extra SOL)")

    max_rows = 8 if len(active) > 8 else len(active)
    for idx_t, t in enumerate(sorted(active, key=lambda r: int(r.get("created_at") or 0))[:max_rows], 1):
        st = str(t.get("stage") or "?")
        oid = short_id(str(t.get("offer_id") or ""), 6, 4)
        wa = str(t.get("taker_wallet") or "?")
        poa_s = format_poa_human(t.get("taker_receives_poa"))
        pay_s = f"{t.get('want_amount')} {t.get('asset')}"
        if st == "receipt_ready":
            hu = int(t.get("hold_until") or (now_s + 1800))
            st_lbl = f"⚡ Receipt verified! {format_countdown(hu - now_s)} left (~{format_clock_hm(hu)})"
        elif st == "v2_reserved":
            age_s = max(0, now_s - int(t.get("created_at") or now_s))
            ttl_left = max(0, int(t.get("ttl_s") or 900) - age_s)
            st_lbl = f"v2 reserved — broadcasting ({format_countdown(ttl_left)} left)"
        elif st == "v2_broadcast":
            age_s = max(0, now_s - int(t.get("created_at") or now_s))
            st_lbl = f"📡 payment broadcast {format_countdown(age_s)} ago (~1–2m)"
        elif st == "v2_landed":
            age_s = max(0, now_s - int(t.get("created_at") or now_s))
            ra = int(t.get("auto_resign_attempts") or 0)
            last_err_l = str(t.get("last_auto_resign_error") or "").lower()
            retry_at = int(t.get("v2_resign_retry_after") or 0)
            if ra >= 3:
                st_lbl = f"⚠️ manual re-sign needed (0 extra SOL)"
            elif "rate limit" in last_err_l or "too many" in last_err_l:
                wait_note = f", next ~{format_clock_hm(retry_at)}" if retry_at > now_s else ""
                st_lbl = f"⏸️ rate-limited — cooling off{wait_note} (0 extra SOL)"
            elif ra > 0:
                st_lbl = f"🔄 auto-resigned #{ra}/3 — awaiting receipt"
            else:
                st_lbl = f"⏳ payment landed ({format_countdown(age_s)}) — releasing"
        elif st == "broadcast_sent":
            age_s = max(0, now_s - int(t.get("created_at") or now_s))
            st_lbl = f"📡 payment sent {format_countdown(age_s)} ago (~{med_fill})"
        else:
            age_s = max(0, now_s - int(t.get("created_at") or now_s))
            hold_left = max(0, int(t.get("hold_s") or 1800) - age_s)
            st_lbl = f"waiting {format_countdown(age_s)} · hold left {format_countdown(hold_left)} · typical sign ~{med_rcpt}"
        slot_s = f" · slot {t['nonce_slot']}" if t.get("nonce_slot") is not None else ""
        lines.append(f"• #{idx_t} {wa} {oid}: {poa_s} POA ({pay_s}{slot_s}) — {st_lbl}")
    if len(active) > max_rows:
        lines.append(f"• …+{len(active) - max_rows} more active order(s) queued.")

    if q_active:
        bar = format_progress_bar(int(q_active.get("completed_fills") or 0), int(q_active.get("target_fills") or 1))
        lines.append(f"• Wave Queue: {bar} (auto-stages next wave)")
    chk_s = f"Check #{check_count} · " if check_count > 0 else ""
    next_hm = format_clock_hm(now_s + 60)
    lines.append(f"• {chk_s}Updated {ts_str} · auto-checks ~1m (next ~{next_hm})")
    if ready:
        rows = [
            [{"text": "✅ Complete Swap Take", "callback_data": "psw:confirm:sc_take_complete"}, {"text": "🔄 Check Now", "callback_data": "psw:takes_poll"}],
            [{"text": "🔄 Live Status", "callback_data": "psw:live_status"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        ]
    elif needs_manual:
        rows = [
            [{"text": "🔄 Auto-Rescue Stuck Fills", "callback_data": "psw:v2_resign"}, {"text": "🔄 Check Now", "callback_data": "psw:takes_poll"}],
            [{"text": f"📜 View All Fills ({len(settled_24h)})", "callback_data": "psw:fills_all"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
        ]
    else:
        rows = [
            [{"text": "🔄 Check Now", "callback_data": "psw:takes_poll"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status"}],
            [{"text": "📊 Book & Price", "callback_data": "psw:book"}, {"text": f"📜 View All Fills ({len(settled_24h)})", "callback_data": "psw:fills_all"}] if settled_24h else [{"text": "📊 Book & Price", "callback_data": "psw:book"}],
        ]
    if q_active:
        rows.append([{"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}, {"text": "📋 Queue Status", "callback_data": "psw:queue_status"}])
    return "\n".join(lines), rows, True


def upsert_sc_takes_progress_card(
    *,
    increment_check: bool = False,
    force_new: bool = False,
    silent: bool = True,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Create or edit-in-place the single Live POA Buy Progress Card in Telegram (zero spam!).
    """
    p_path = _sc_progress_card_path(state_dir)
    meta: Dict[str, Any] = {}
    if p_path.is_file():
        try:
            loaded = json.loads(p_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                meta = loaded
        except Exception:
            meta = {}

    takes = list_sc_takes(state_dir)
    q_doc = load_buy_queue(state_dir)
    has_existing = bool(meta.get("message_id"))
    active_cnt = sum(1 for t in takes if t.get("stage") in ("awaiting_receipt", "receipt_ready", "broadcast_sent"))
    if active_cnt == 0 and not has_existing:
        return {"ok": True, "skipped": True}

    now_s = int(time.time())
    chk = int(meta.get("check_count") or 0) + (1 if increment_check else 0)
    text, rows, has_active = render_sc_takes_progress_card(takes, check_count=chk, now_ts=now_s, buy_queue=q_doc)

    msg_id = None if force_new else meta.get("message_id")
    res: Dict[str, Any] = {"ok": False}
    if msg_id:
        res = edit_telegram_message(int(msg_id), text, inline_rows=rows)
        if not res.get("ok") and not res.get("skipped"):
            # Fallback to sending a fresh card if the previous message was deleted
            msg_id = None
    if not msg_id:
        res = send_inline(text, rows, silent=silent)
        if res.get("ok") and isinstance(res.get("result"), dict):
            msg_id = res["result"].get("message_id")

    if has_active and msg_id:
        _atomic_write_state(
            p_path,
            {
                "message_id": int(msg_id),
                "check_count": chk,
                "last_checked_at": now_s,
                "created_at": int(meta.get("created_at") or now_s),
            },
        )
    elif not has_active:
        try:
            p_path.unlink(missing_ok=True)
        except Exception:
            pass
    return {"ok": bool(res.get("ok")), "message_id": msg_id, "check_count": chk, "active": active_cnt}


def _sc_take_path(offer_id: str, ref: str, state_dir: Optional[Path] = None) -> Path:
    oid = re.sub(r"[^0-9a-f]", "", str(offer_id or "").lower())[:12] or "offer"
    rf = re.sub(r"[^A-Za-z0-9]", "", str(ref or ""))[:12] or "ref"
    return sc_takes_dir(state_dir) / f"{oid}_{rf}.json"


def save_sc_take(rec: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    rec["updated_at"] = int(time.time())
    p = _sc_take_path(str(rec.get("offer_id") or ""), str(rec.get("ref") or ""), state_dir=state_dir)
    _atomic_write_state(p, rec)
    return p


def list_sc_takes(state_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    d = sc_takes_dir(state_dir)
    for p in sorted(d.glob("*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("offer_id"):
                doc["_path"] = str(p)
                out.append(doc)
        except Exception:
            continue
    out.sort(key=lambda r: int(r.get("created_at") or 0), reverse=True)
    return out


def _fetch_minepoa_chain_id() -> str:
    try:
        c, p, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/params", timeout=10.0)
        if c == 200 and isinstance(p, dict) and p.get("chain_id"):
            return str(p["chain_id"])
    except Exception:
        pass
    return CHAIN_ID


MAKER_FAST_PRICE_GUARDRAIL = 1.25
SKIP_AFK_PRICE_JUMP_GUARD = 2.5


def _fetch_recent_fill_makers(pair: str = "SOL-solana", lookback_s: int = 7 * 86400) -> Dict[str, int]:
    """Best-effort lookup of makers with recent completed fills on `poaswap.io/api/v1/fills`."""
    out: Dict[str, int] = {}
    try:
        code, body = rest_get("/fills", {"pair": pair, "limit": 50})
        if code != 200 or not isinstance(body, dict):
            return out
        now_s = int(time.time())
        for f in (body.get("fills") or []):
            if not isinstance(f, dict):
                continue
            ts = int(f.get("fill_ts") or f.get("ts") or 0)
            if ts and (now_s - ts) > lookback_s:
                continue
            m = f.get("maker")
            addr = str((m.get("addr") if isinstance(m, dict) else m) or f.get("maker_addr") or "").strip()
            if addr:
                out[addr] = out.get(addr, 0) + 1
    except Exception:
        pass
    return out


def _exact_decimal_str(val: Any) -> str:
    """Format numeric/string amounts canonically without scientific notation or trailing zeros."""
    from decimal import Decimal

    if val is None:
        return ""
    s = str(val).strip()
    if not s:
        return ""
    try:
        d = Decimal(s)
        out = format(d.normalize(), "f")
        if "." in out:
            out = out.rstrip("0").rstrip(".")
        return out or "0"
    except Exception:
        return s


def _fetch_live_swaps_by_id(
    *,
    attempts: int = 3,
    timeout: float = 8.0,
) -> Tuple[int, Dict[str, Dict[str, Any]]]:
    """
    Fetch open swap offers from `GET minepoa.com/api/swaps` with progressive retries on
    transient errors (HTTP 0/429/5xx). Returns `(http_status, {offer_id_lower: offer_dict})`.
    """
    last_code = 0
    for att in range(max(1, int(attempts))):
        c_list, lst, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swaps", timeout=timeout)
        last_code = int(c_list or 0)
        if last_code == 200:
            raw_list = (
                lst
                if isinstance(lst, list)
                else ((lst.get("offers") or lst.get("swaps") or []) if isinstance(lst, dict) else [])
            )
            by_id: Dict[str, Dict[str, Any]] = {}
            if isinstance(raw_list, list):
                for item in raw_list:
                    if not isinstance(item, dict):
                        continue
                    oid = str(item.get("offer_id") or item.get("id") or "").strip().lower()
                    if oid:
                        by_id[oid] = item
            return 200, by_id
        if last_code in (0, 429, 502, 503, 504) and att < attempts - 1:
            time.sleep(1.0 * (att + 1))
            continue
        break
    return last_code, {}


def _aggregate_minepoa_maker_takes(
    swaps_by_id: Optional[Dict[str, Dict[str, Any]]],
) -> Dict[str, Dict[str, int]]:
    """Aggregate live `minepoa.com/api/swaps` `takes.{registered,released,lapsed_unsigned,pending}` per maker."""
    out: Dict[str, Dict[str, int]] = {}
    if not isinstance(swaps_by_id, dict):
        return out
    for item in swaps_by_id.values():
        if not isinstance(item, dict):
            continue
        maker = str(item.get("maker") or "").strip()
        if not maker:
            continue
        takes = item.get("takes") if isinstance(item.get("takes"), dict) else {}
        if not takes:
            continue
        agg = out.setdefault(maker, {"registered": 0, "released": 0, "lapsed_unsigned": 0, "pending": 0})
        agg["registered"] += int(takes.get("registered") or 0)
        agg["released"] += int(takes.get("released") or 0)
        agg["lapsed_unsigned"] += int(takes.get("lapsed_unsigned") or 0)
        agg["pending"] += int(takes.get("pending") or 0)
    return out


def _local_voided_makers(hours: int = 72, state_dir: Optional[Path] = None, now_ts: Optional[int] = None) -> Dict[str, int]:
    """
    Count makers whose takes recently timed out (`voided`) on this node within `hours`,
    ignoring makers who have since filled an order after their last void.
    """
    now_s = int(now_ts if now_ts is not None else time.time())
    cutoff = now_s - max(1, int(hours)) * 3600
    last_fill_by_maker: Dict[str, int] = {}
    takes = list_sc_takes(state_dir)
    for t in takes:
        maker = str(t.get("maker") or "").strip()
        if not maker:
            continue
        if t.get("stage") == "fill_submitted":
            ts = int(t.get("updated_at") or t.get("created_at") or 0)
            if ts > last_fill_by_maker.get(maker, 0):
                last_fill_by_maker[maker] = ts

    voids: Dict[str, int] = {}
    for t in takes:
        if t.get("stage") != "voided":
            continue
        maker = str(t.get("maker") or "").strip()
        if not maker:
            continue
        v_ts = int(t.get("voided_at") or t.get("updated_at") or t.get("created_at") or 0)
        if v_ts < cutoff:
            continue
        if last_fill_by_maker.get(maker, 0) > v_ts:
            continue
        voids[maker] = voids.get(maker, 0) + 1
    return voids


def _score_maker_responsiveness(
    ask: Dict[str, Any],
    recent_fill_makers: Dict[str, int],
    local_voids: Dict[str, int],
    *,
    minepoa_maker_takes: Optional[Dict[str, Dict[str, int]]] = None,
    ignore_local_voids: bool = False,
) -> Tuple[int, int, str, Dict[str, Any]]:
    """
    Score maker responsiveness from live `poaswap.io/api/v1/book` `record.{filled,closed,med_s,thin}`,
    live `minepoa.com/api/swaps` `takes.{released,lapsed_unsigned}`, recent `/fills`, and local
    voided-take history. Lower `tier` is better (0=fast .. 4=unresponsive/AFK).
    """
    maker_obj = ask.get("maker")
    maker_addr = str((maker_obj.get("addr") if isinstance(maker_obj, dict) else maker_obj) or ask.get("maker_addr") or "").strip()
    rec = ask.get("record") if isinstance(ask.get("record"), dict) else {}
    filled = int(rec.get("filled") or 0)
    closed = int(rec.get("closed") or 0)
    raw_med = rec.get("med_s")
    med_s = int(raw_med) if isinstance(raw_med, (int, float)) else None
    thin = bool(rec.get("thin"))
    v_cnt = 0 if ignore_local_voids else int(local_voids.get(maker_addr, 0))
    rf_cnt = int(recent_fill_makers.get(maker_addr, 0))
    mp_t = (minepoa_maker_takes or {}).get(maker_addr) or {}
    mp_released = int(mp_t.get("released") or 0)
    mp_lapsed = int(mp_t.get("lapsed_unsigned") or 0)
    mp_registered = int(mp_t.get("registered") or 0)

    if v_cnt > 0:
        tier = 4
        if mp_lapsed > 0 and mp_released == 0 and filled == 0:
            badge = f"🔴 0/{mp_lapsed} signed (AFK)"
        else:
            badge = "🔴 timed out earlier"
    elif mp_lapsed > 0 and mp_released == 0 and filled == 0 and rf_cnt == 0:
        tier = 4
        badge = f"🔴 0/{mp_lapsed} signed (AFK)"
    elif filled > 0 and ((med_s is not None and med_s <= 600) or rf_cnt > 0):
        tier = 0
        if med_s is not None:
            med_lbl = f"~{med_s}s" if med_s < 120 else f"~{max(1, round(med_s / 60))}m"
            badge = f"🟢 fast ({med_lbl}, {filled} fills)"
        else:
            badge = f"🟢 fast ({filled} fills)"
    elif filled > 0 or mp_released > 0:
        tier = 1
        badge = f"🟢 {filled} fills" if filled > 0 else f"🟢 {mp_released} signed"
    elif closed == 0:
        tier = 2
        badge = "🟡 new maker"
    else:
        tier = 3
        badge = f"🟠 0/{closed} fills"

    med_rank = med_s if med_s is not None else 999999
    meta = {
        "maker": maker_addr,
        "tier": tier,
        "filled": filled,
        "closed": closed,
        "med_s": med_s,
        "thin": thin,
        "local_voids": v_cnt,
        "recent_fills": rf_cnt,
        "minepoa_lapsed": mp_lapsed,
        "minepoa_released": mp_released,
        "minepoa_registered": mp_registered,
        "badge": badge,
    }
    return tier, med_rank, badge, meta


def _maker_is_excluded(maker_addr: str, exclude_makers: set) -> bool:
    if not exclude_makers or not maker_addr:
        return False
    m_low = maker_addr.lower()
    for ex in exclude_makers:
        if m_low == ex or (len(ex) >= 10 and m_low.startswith(ex)):
            return True
    return False


def _pick_uncontested_book_offers_detailed(
    pair: str = "SOL-solana",
    count: int = 1,
    *,
    max_price: Optional[float] = None,
    exclude_ids: Optional[set] = None,
    exclude_makers: Optional[set] = None,
    prefer_fast_makers: bool = True,
    include_voided_makers: bool = False,
    skip_afk_makers: bool = False,
    require_v2: bool = False,
    state_dir: Optional[Path] = None,
    live_swaps_map: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    excl = {str(x).lower() for x in (exclude_ids or set())}
    excl_makers = {str(x).strip().lower() for x in (exclude_makers or set()) if str(x).strip()}
    code, book = rest_get("/book", {"pair": pair})
    if code != 200 or not isinstance(book, dict):
        return []
    want_asset = pair.split("-", 1)[0].upper() if "-" in pair else pair.upper()
    want_chain = pair.split("-", 1)[1].lower() if "-" in pair else "solana"
    asks: List[Dict[str, Any]] = []
    for p in (book.get("pairs") or []):
        if not isinstance(p, dict):
            continue
        if str(p.get("asset") or "").upper() == want_asset and str(p.get("chain") or "").lower() == want_chain:
            asks.extend([a for a in (p.get("asks") or []) if isinstance(a, dict)])

    eligible: List[Tuple[float, str, str, Dict[str, Any]]] = []
    for a in asks:
        oid = str(a.get("id") or a.get("offer_id") or "").strip().lower()
        if not oid or oid in excl:
            continue
        if require_v2 and int(a.get("v") or 1) != 2:
            continue
        if a.get("takeable") is False or a.get("spoken_for") is True or a.get("held") is True:
            continue
        if int(a.get("v2_intents_reserved") or 0) > 0 and not a.get("v2_intents_stale"):
            continue
        payout = a.get("payout") if isinstance(a.get("payout"), dict) else {}
        if payout and str(payout.get("state") or "").lower() != "verified":
            continue
        maker_obj = a.get("maker")
        maker_addr = str((maker_obj.get("addr") if isinstance(maker_obj, dict) else maker_obj) or a.get("maker_addr") or "").strip()
        if _maker_is_excluded(maker_addr, excl_makers):
            continue
        try:
            px = float(a.get("px") or 0)
        except Exception:
            px = 0.0
        if max_price is not None and px > float(max_price):
            continue
        eligible.append((px, oid, maker_addr, a))

    if not eligible:
        return []

    recent_fill_makers = _fetch_recent_fill_makers(pair) if prefer_fast_makers else {}
    local_voids = _local_voided_makers(hours=72, state_dir=state_dir)
    if live_swaps_map is None:
        _, swaps_map = _fetch_live_swaps_by_id(attempts=2, timeout=6.0)
    else:
        swaps_map = live_swaps_map
    minepoa_maker_takes = _aggregate_minepoa_maker_takes(swaps_map)
    now_s_v = int(time.time())
    recent_voided_oids = {
        str(t.get("offer_id") or "").lower()
        for t in list_sc_takes(state_dir)
        if t.get("stage") == "voided"
        and (now_s_v - int(t.get("voided_at") or t.get("updated_at") or 0)) <= 72 * 3600
    }

    enriched: List[Tuple[float, str, str, int, int, str, Dict[str, Any]]] = []
    for px, oid, maker_addr, ask in eligible:
        tier, med_rank, badge, meta = _score_maker_responsiveness(
            ask,
            recent_fill_makers,
            local_voids,
            minepoa_maker_takes=minepoa_maker_takes,
            ignore_local_voids=include_voided_makers,
        )
        if skip_afk_makers and not include_voided_makers and tier == 4:
            continue
        enriched.append((px, oid, maker_addr, tier, med_rank, badge, meta))

    if not enriched:
        return []

    floor_px = min(x[0] for x in enriched)
    promote_cap = float(max_price) if max_price is not None else (floor_px * MAKER_FAST_PRICE_GUARDRAIL)

    scored: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []
    for px, oid, maker_addr, tier, med_rank, badge, meta in enriched:
        oid_void_pen = 1 if oid in recent_voided_oids else 0
        if prefer_fast_makers:
            if px <= promote_cap + 1e-12:
                # Within guardrail / explicit cap: rank fast responsive makers first!
                sort_key: Tuple[Any, ...] = (0, tier, med_rank, px, oid_void_pen, oid)
            else:
                # Above guardrail: NEVER jump to a 3,333x outlier ahead of cheaper asks — rank by price first!
                sort_key = (1, px, tier, med_rank, oid_void_pen, oid)
        else:
            sort_key = (px, tier, med_rank, oid_void_pen, oid)
        scored.append(
            (
                sort_key,
                {
                    "offer_id": oid,
                    "px": px,
                    "maker": maker_addr,
                    "maker_tier": tier,
                    "maker_badge": badge,
                    "maker_meta": meta,
                },
            )
        )
    scored.sort(key=lambda x: x[0])
    return [row for _, row in scored[: max(1, int(count))]]


def _pick_uncontested_book_offers(
    pair: str = "SOL-solana",
    count: int = 1,
    *,
    max_price: Optional[float] = None,
    exclude_ids: Optional[set] = None,
    exclude_makers: Optional[set] = None,
    prefer_fast_makers: bool = True,
    include_voided_makers: bool = False,
) -> List[str]:
    rows = _pick_uncontested_book_offers_detailed(
        pair,
        count,
        max_price=max_price,
        exclude_ids=exclude_ids,
        exclude_makers=exclude_makers,
        prefer_fast_makers=prefer_fast_makers,
        include_voided_makers=include_voided_makers,
    )
    return [str(r["offer_id"]) for r in rows]


import threading

_INSPECT_TLS = threading.local()


def _get_inspect_ctx() -> Optional[Dict[str, Any]]:
    ctx = getattr(_INSPECT_TLS, "ctx", None)
    return ctx if isinstance(ctx, dict) else None


def _inspect_live_offer_for_take(
    offer_id: str,
    *,
    live_swaps_map: Optional[Dict[str, Dict[str, Any]]] = None,
    live_swaps_code: Optional[int] = None,
    book_snapshot: Optional[Dict[str, Any]] = None,
    cached_offer: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    oid = str(offer_id or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", oid):
        raise ValueError(f"Invalid 64-hex offer id: {offer_id!r}")
    ctx = _get_inspect_ctx()
    if live_swaps_map is None and ctx is not None and "swaps_map" in ctx:
        live_swaps_map = ctx["swaps_map"]
        if live_swaps_code is None:
            live_swaps_code = ctx.get("swaps_code")
    if book_snapshot is None and ctx is not None and isinstance(ctx.get("book_snapshot"), dict):
        book_snapshot = ctx["book_snapshot"]
    if cached_offer is None and ctx is not None and isinstance(ctx.get("cached_by_id"), dict):
        cached_offer = ctx["cached_by_id"].get(oid)

    sw: Optional[Dict[str, Any]] = None
    c_sw = int(live_swaps_code or 0)
    # 1. Prefer fast single-fetch /api/swaps list (~0.5s) with up to 3 automatic retries
    if isinstance(live_swaps_map, dict) and oid in live_swaps_map:
        sw = live_swaps_map[oid]
        c_sw = 200
    elif live_swaps_map is None:
        c_list, swaps_map = _fetch_live_swaps_by_id(attempts=3, timeout=8.0)
        if ctx is not None:
            ctx["swaps_map"] = swaps_map
            ctx["swaps_code"] = c_list
        live_swaps_code = c_list
        if c_list == 200 and oid in swaps_map:
            sw = swaps_map[oid]
            c_sw = 200
        elif c_list in (0, 429, 502, 503, 504):
            c_sw = c_list

    # 2. Fallback to single-offer endpoint (3 automatic retries; skip slow repeats if bulk /api/swaps already
    #    exhausted 3 retries with a transient timeout and we already have a /book or verified cached fallback)
    if sw is None:
        already_timed_out = live_swaps_code in (0, 429, 502, 503, 504) and (
            isinstance(book_snapshot, dict) or isinstance(cached_offer, dict)
        )
        single_tries = 1 if already_timed_out else 3
        single_to = 5.0 if already_timed_out else 8.0
        for attempt in range(single_tries):
            c_sw, sw_cand, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swaps/{oid}", timeout=single_to)
            if c_sw == 200 and isinstance(sw_cand, dict):
                sw = sw_cand
                break
            if c_sw in (0, 429, 502, 503, 504) and attempt < single_tries - 1:
                time.sleep(1.0 * (attempt + 1))
                continue
            break

    # 3. Fallback to poaswap.io live /book snapshot when minepoa.com temporarily times out
    if sw is None and c_sw in (0, 429, 502, 503, 504):
        book = book_snapshot
        cb = 200 if isinstance(book, dict) else 0
        if not isinstance(book, dict):
            for att_b in range(2):
                cb, book_cand = rest_get("/book", {})
                if cb == 200 and isinstance(book_cand, dict):
                    book = book_cand
                    if ctx is not None:
                        ctx["book_snapshot"] = book
                    break
                if cb in (0, 429, 502, 503, 504) and att_b == 0:
                    time.sleep(1.0)
                    continue
                break
        if cb == 200 and isinstance(book, dict):
            for p_blk in (book.get("pairs") or []):
                if not isinstance(p_blk, dict):
                    continue
                for a in (p_blk.get("asks") or []):
                    if not isinstance(a, dict):
                        continue
                    if str(a.get("id") or a.get("offer_id") or "").strip().lower() != oid:
                        continue
                    payout = a.get("payout") if isinstance(a.get("payout"), dict) else {}
                    if a.get("takeable") is False or a.get("spoken_for") is True or a.get("held") is True:
                        raise RuntimeError(f"OFFER_SPOKEN_FOR: Offer {short_id(oid)} is already held by another taker.")
                    if payout and str(payout.get("state") or "").lower() != "verified":
                        raise RuntimeError(f"OFFER_UNVERIFIED: Offer {short_id(oid)} payout address is not verified.")
                    poa_s = _exact_decimal_str(a.get("poa")) or "0"
                    want_s = _exact_decimal_str(a.get("want"))
                    # Live poaswap.io /book uses `payout.address` and `exp` (legacy aliases `to` / `expires_ts` also supported)
                    pay_to = str(payout.get("address") or payout.get("to") or a.get("pay_to") or "").strip()
                    m_obj = a.get("maker")
                    m_addr = str((m_obj.get("addr") if isinstance(m_obj, dict) else m_obj) or a.get("maker_addr") or "")
                    if want_s and pay_to:
                        gross_m = parse_poa_to_micros(poa_s, allow_zero=False)
                        net_m = (gross_m * 99) // 100
                        sw = {
                            "offer_id": oid,
                            "state": "open",
                            "maker": m_addr,
                            "poa_locked": format_micros_to_poa(gross_m),
                            "fee": {"taker_receives_poa": format_micros_to_poa(net_m)},
                            "want": {
                                "chain": str(payout.get("chain") or p_blk.get("chain") or "solana").lower(),
                                "asset": str(p_blk.get("asset") or "SOL"),
                                "amount": want_s,
                                "to": pay_to,
                            },
                            "expires_ts": int(a.get("exp") or a.get("expires_ts") or 0),
                            "takes": {"pending": 0},
                            **({"v": int(a["v"])} if a.get("v") is not None else {}),
                            **({"release": str(a.get("release_mode") or a.get("release"))} if (a.get("release_mode") or a.get("release")) else {}),
                        }
                        c_sw = 200
                        break
                if sw is not None:
                    break

    # 4. Last-resort fallback for confirm-pending: use verified cached dry-run offer details ONLY on transient read timeout
    #    (safe because confirm token cryptographically binds every field AND minepoa.com POST /api/swap-intent verifies live state!)
    if sw is None and c_sw in (0, 429, 502, 503, 504) and isinstance(cached_offer, dict):
        if str(cached_offer.get("offer_id") or "").strip().lower() == oid:
            now_s_c = int(time.time())
            c_exp = int(cached_offer.get("expires_ts") or 0)
            c_chain = str(cached_offer.get("want_chain") or "").strip().lower()
            c_amt = _exact_decimal_str(cached_offer.get("want_amount"))
            c_to = str(cached_offer.get("want_to") or "").strip()
            if (not c_exp or c_exp > now_s_c + 300) and c_chain in ("solana", "ethereum", "base") and c_amt and c_to:
                gross_c = format_micros_to_poa(parse_poa_to_micros(_exact_decimal_str(cached_offer.get("poa_locked") or "0"), allow_zero=False))
                recv_c = format_micros_to_poa(parse_poa_to_micros(_exact_decimal_str(cached_offer.get("taker_receives_poa") or gross_c), allow_zero=False))
                return {
                    "offer_id": oid,
                    "maker": str(cached_offer.get("maker") or ""),
                    "poa_locked": gross_c,
                    "taker_receives_poa": recv_c,
                    "want_chain": c_chain,
                    "want_asset": str(cached_offer.get("want_asset") or "SOL"),
                    "want_amount": c_amt,
                    "want_to": c_to,
                    "expires_ts": c_exp,
                    "_from_cache": True,
                }

    if c_sw != 200 or not isinstance(sw, dict):
        if c_sw in (0, 429, 502, 503, 504):
            raise RuntimeError(f"UPSTREAM_TIMEOUT: minepoa.com timed out checking offer {short_id(oid)} after 3 retries (HTTP {c_sw}, 0 funds spent). Tap Try Again in a few seconds.")
        raise RuntimeError(f"OFFER_NOT_FOUND: GET /api/swaps/{short_id(oid)} returned HTTP {c_sw}")
    state = str(sw.get("state") or "").lower()
    if state != "open":
        raise RuntimeError(f"OFFER_NOT_OPEN: Offer {short_id(oid)} state is '{state}', not 'open'.")
    want = sw.get("want") if isinstance(sw.get("want"), dict) else {}
    w_chain = str(want.get("chain") or "").strip().lower()
    w_asset = str(want.get("asset") or "").strip()
    w_amt = _exact_decimal_str(want.get("amount"))
    w_to = str(want.get("to") or "").strip()
    if w_chain not in ("solana", "ethereum", "base") or not w_amt or not w_to:
        raise RuntimeError(f"OFFER_UNSUPPORTED_WANT: Unsupported want leg {w_asset} on {w_chain}.")

    # Detect Swap v2 (`v: 2, release: "attested"`) from explorer tx body when not carried on /api/swaps row
    swap_ver = int(sw.get("v") or (cached_offer or {}).get("swap_version") or 0)
    release_mode = str(sw.get("release") or sw.get("release_mode") or (cached_offer or {}).get("release") or "").lower()
    if swap_ver == 0:
        c_tx, tx_doc, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/explorer/tx/{oid}", timeout=6.0)
        if c_tx == 200 and isinstance(tx_doc, dict):
            body_tx = (
                tx_doc.get("tx")
                if isinstance(tx_doc.get("tx"), dict)
                else (tx_doc.get("body") if isinstance(tx_doc.get("body"), dict) else tx_doc)
            )
            if int(body_tx.get("v") or 1) == 2:
                swap_ver = 2
                release_mode = str(body_tx.get("release") or "attested").lower()
            else:
                swap_ver = 1
                release_mode = "receipt"
        else:
            swap_ver = 1
            release_mode = release_mode or "receipt"

    now_s = int(time.time())
    exp_ts = int(sw.get("expires_ts") or 0)
    min_cut = SWAP_V2_CUTOFF_S.get(w_chain, 900) if swap_ver == 2 else 300
    if exp_ts and exp_ts <= now_s + min_cut:
        raise RuntimeError(f"OFFER_EXPIRING: Offer {short_id(oid)} expires within cutoff ({min_cut}s).")

    # Check live reservations (v2 uses /api/swap-v2-intents; v1 uses /api/swap-intents)
    if swap_ver == 2:
        c_v2, v2_rows, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swap-v2-intents/{oid}", timeout=8.0)
        if c_v2 == 200 and isinstance(v2_rows, list):
            for row in v2_rows:
                if isinstance(row, dict) and str(row.get("state") or "").lower() in ("reserved", "broadcast", "landed"):
                    raise RuntimeError(f"OFFER_SPOKEN_FOR: Swap v2 offer {short_id(oid)} is already reserved ({row.get('state')}).")
    else:
        takes_meta = sw.get("takes") if isinstance(sw.get("takes"), dict) else {}
        if not takes_meta or int(takes_meta.get("pending") or 0) > 0:
            c_in, intents, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swap-intents/{oid}", timeout=8.0)
            if c_in == 200 and isinstance(intents, list):
                for row in intents:
                    if not isinstance(row, dict) or row.get("voided") or row.get("voided_at"):
                        continue
                    if row.get("broadcast") is True or row.get("receipt_ready") is True:
                        raise RuntimeError(f"OFFER_SPOKEN_FOR: Offer {short_id(oid)} is already held by another taker.")

    fee = sw.get("fee") if isinstance(sw.get("fee"), dict) else {}
    poa_locked_raw = _exact_decimal_str(sw.get("poa_locked") or sw.get("amount") or "0")
    taker_recv_raw = _exact_decimal_str(fee.get("taker_receives_poa") or poa_locked_raw)
    poa_locked = format_micros_to_poa(parse_poa_to_micros(poa_locked_raw, allow_zero=False))
    taker_recv = format_micros_to_poa(parse_poa_to_micros(taker_recv_raw, allow_zero=False))
    return {
        "offer_id": oid,
        "maker": str(sw.get("maker") or ""),
        "poa_locked": poa_locked,
        "taker_receives_poa": taker_recv,
        "want_chain": w_chain,
        "want_asset": w_asset,
        "want_amount": w_amt,
        "want_to": w_to,
        "expires_ts": exp_ts,
        "swap_version": swap_ver,
        "release": release_mode,
    }


def _stage_sc_complete_pointer(ready_takes: List[Dict[str, Any]], *, ttl_s: int = 1800) -> Dict[str, Any]:
    items = [
        {
            "offer_id": t["offer_id"],
            "ref": t["ref"],
            "recv_sig": t["recv_sig"],
            "want_to": t["want_to"],
            "want_amount": t["want_amount"],
            "signed_tx_sha256": hashlib.sha256(str(t.get("signed_tx") or "").encode("utf-8")).hexdigest(),
        }
        for t in ready_takes
    ]
    binding = canonical_binding(
        op="sc_take_complete",
        wallet_alias=str(ready_takes[0].get("taker_wallet") or "default"),
        actor=str(ready_takes[0].get("taker_address") or ""),
        target=f"{len(ready_takes)}take(s)",
        amount_micros=sum(parse_poa_to_micros(str(t.get("poa_amount") or "0"), allow_zero=True) for t in ready_takes),
        params={"items": items},
    )
    tok = mint_token(
        binding,
        ttl_s=ttl_s,
        allow_long_ttl=True,
        summary=f"Complete {len(ready_takes)} verified self-custody POA buy(s)",
    )
    now_s = int(time.time())
    _atomic_write_state(
        get_state_dir() / "pending_sc_complete.json",
        {
            "op": "sc_take_complete",
            "offers": [t["offer_id"] for t in ready_takes],
            "summary": f"Complete {len(ready_takes)} verified POA buy(s)",
            "confirm_token": tok["confirm_token"],
            "ready": len(ready_takes),
            "created_at": now_s,
            "expires_at": int(tok["expires_at"]),
        },
    )
    return tok


def poll_sc_take_receipt(rec: Dict[str, Any], *, min_interval_s: int = 10) -> Dict[str, Any]:
    """
    Poll `POST https://minepoa.com/api/swap-receipt-read` with a fresh signed `coord-req`
    for a single self-custody take, enforcing >= 10s rate limit and full offline verification.
    """
    now_s = int(time.time())
    last_ts = int(rec.get("last_receipt_poll_ts") or 0)
    if min_interval_s > 0 and now_s - last_ts < min_interval_s:
        return {"status": "throttled", "wait_s": min_interval_s - (now_s - last_ts), "take": rec}
    if rec.get("stage") not in ("awaiting_receipt",):
        return {"status": str(rec.get("stage") or "unknown"), "take": rec}

    _, wallet = load_wallet(rec.get("taker_wallet"))
    cid = str(rec.get("chain_id") or _fetch_minepoa_chain_id())
    req_body = sign_coord_req(
        wallet["privkey"],
        op="swap-receipt",
        fields={"offer": rec["offer_id"], "ref": rec["ref"]},
        chain_id=cid,
    )
    rec["last_receipt_poll_ts"] = now_s
    code, resp, _ = http_request_json("POST", f"{MINEPOA_BASE}/api/swap-receipt-read", body=req_body, timeout=15.0)
    if code == 410 and isinstance(resp, dict) and str(resp.get("reason") or "") == "voided":
        rec["stage"] = "voided"
        rec["voided_at"] = resp.get("voided_at") or now_s
        save_sc_take(rec)
        return {"status": "voided", "take": rec}
    if code == 429:
        save_sc_take(rec)
        return {"status": "rate_limited", "retry_after_s": (resp.get("retry_after_seconds") if isinstance(resp, dict) else 15), "take": rec}
    if code == 200 and isinstance(resp, dict) and resp.get("receipt_ready") is True:
        recv_sig = str(resp.get("recv_sig") or "").strip()
        receipt_msg = str(resp.get("receipt_msg") or "")
        signer = str(resp.get("signer") or "").strip()
        ok_v, v_msg = verify_swap_receipt_offline(
            receipt_msg=receipt_msg,
            recv_sig=recv_sig,
            signer=signer,
            expected_offer=rec["offer_id"],
            expected_taker=rec["taker_address"],
            expected_ref=rec["ref"],
            expected_want_to=rec["want_to"],
            want_chain=rec["chain"],
            expected_maker=rec.get("maker"),
            expected_poa_amount=rec.get("poa_amount"),
            expected_want_amount=rec.get("want_amount"),
            chain_id=cid,
        )
        if not ok_v:
            rec["receipt_verify_error"] = v_msg
            save_sc_take(rec)
            return {"status": "verify_failed", "error": v_msg, "take": rec}
        rec["recv_sig"] = recv_sig
        rec["receipt_msg"] = receipt_msg
        rec["signer"] = signer
        rec["hold_until"] = int(resp.get("hold_until") or (now_s + int(rec.get("hold_s") or 1800)))
        rec["receipt_verified"] = True
        rec["stage"] = "receipt_ready"
        save_sc_take(rec)
        return {"status": "receipt_ready", "verified": True, "take": rec}

    save_sc_take(rec)
    return {"status": "awaiting_receipt", "http_status": code, "take": rec}


def _next_v2_fill_nonce(
    taker_address: str,
    existing_takes: List[Dict[str, Any]],
    resolved_nonce: int,
) -> int:
    """Reserve a strictly monotonic nonce above any active in-flight Swap v2 take for `taker_address`."""
    inflight = [
        int(t.get("fill_nonce") or 0)
        for t in (existing_takes or [])
        if isinstance(t, dict)
        and str(t.get("taker_address") or "") == str(taker_address or "")
        and int(t.get("swap_version") or 1) == 2
        and str(t.get("stage") or "") in ("v2_reserved", "v2_broadcast", "v2_landed")
        and int(t.get("fill_nonce") or 0) > 0
    ]
    base_n = max(1, int(resolved_nonce or 1))
    return max(base_n, max(inflight) + 1) if inflight else base_n


def resign_sc_take_v2(rec: Dict[str, Any], *, dry_run: bool = False) -> Dict[str, Any]:
    """
    Re-sign and re-POST a fresh `swap-fill` v2 envelope for an ALREADY-LANDED Swap v2 payment
    (e.g. after a `bad_nonce` collision) WITHOUT broadcasting any new SOL/ETH payment.
    """
    oid = str(rec.get("offer_id") or "").lower()
    ref = str(rec.get("ref") or "").strip()
    chain = str(rec.get("chain") or "solana").lower()
    if not oid or not ref:
        return {"ok": False, "code": "BAD_TAKE_RECORD", "error": "Take record missing offer_id or ref."}

    raw_b64 = str(rec.get("raw_b64") or "").strip()
    if not raw_b64 and chain == "solana":
        from poaswap_wallet import sol_rpc
        tx_res = sol_rpc("getTransaction", [ref, {"encoding": "base64", "maxSupportedTransactionVersion": 0, "commitment": "finalized"}])
        tx_pair = (tx_res or {}).get("transaction") if isinstance(tx_res, dict) else None
        if isinstance(tx_pair, list) and tx_pair and tx_pair[0]:
            raw_b64 = str(tx_pair[0])
    if not raw_b64:
        return {"ok": False, "code": "RAW_PAYMENT_UNAVAILABLE", "error": f"Could not load finalized raw payment bytes for {short_id(oid)}."}

    _, wallet = load_wallet(rec.get("taker_wallet"))
    cid = str(rec.get("chain_id") or _fetch_minepoa_chain_id())
    n_res, _, parents = resolve_tx_params(wallet["address"])
    if not parents:
        return {"ok": False, "code": "UPSTREAM_UNAVAILABLE", "offer_id": oid, "error": "Could not fetch chain parent txids from minepoa.com; retry shortly."}
    others = [t for t in list_sc_takes() if str(t.get("offer_id") or "").lower() != oid]
    use_nonce = _next_v2_fill_nonce(wallet["address"], others, n_res)
    signed_fill_v2, fill_id = sign_swap_fill_v2_tx(
        wallet["privkey"],
        offer_id=oid,
        chain=chain,
        ref=ref,
        raw_b64=raw_b64,
        nonce=use_nonce,
        ts=int(time.time()),
        parents=list(parents or []),
        chain_id=cid,
    )
    if dry_run:
        return {"ok": True, "dry_run": True, "offer_id": oid, "nonce": use_nonce, "fill_txid": fill_id}

    c_post, r_post, _ = http_request_json("POST", f"{MINEPOA_BASE}/api/swap-v2-intent", body={"fill": signed_fill_v2}, timeout=16.0)
    if c_post not in (200, 201) or not isinstance(r_post, dict) or not r_post.get("ok"):
        err_m = str((r_post or {}).get("error") or (r_post or {}).get("code") or r_post) if isinstance(r_post, dict) else str(r_post)
        return {"ok": False, "code": "RESIGN_FAILED", "http_status": c_post, "offer_id": oid, "error": redact_secrets(err_m[:220])}

    now_s = int(time.time())
    rec["fill_txid"] = str(r_post.get("fill") or r_post.get("fill_txid") or fill_id)
    rec["fill_nonce"] = use_nonce
    rec["raw_b64"] = raw_b64
    rec["fill_error"] = None
    rec["fill_error_kind"] = None
    rec["updated_at"] = now_s
    save_sc_take(rec)
    return {"ok": True, "offer_id": oid, "ref": ref, "nonce": use_nonce, "fill_txid": rec["fill_txid"], "state": str(r_post.get("state") or "landed")}


def cmd_sc_v2_resign(args: argparse.Namespace) -> int:
    """Re-sign stuck `v2_landed` Swap v2 fills with fresh nonces (0 extra SOL/ETH spent)."""
    offer_f = (getattr(args, "offer", None) or "").strip().lower() or None
    all_stuck = bool(getattr(args, "all_stuck", False))
    dry_run = bool(getattr(args, "dry_run", False))
    now_s = int(time.time())
    targets: List[Dict[str, Any]] = []
    deferred_per_wallet: Dict[str, int] = {}
    seen_wallets: set[str] = set()
    all_takes = sorted(list_sc_takes(), key=lambda x: int(x.get("created_at") or 0))
    for t in all_takes:
        if int(t.get("swap_version") or 1) != 2:
            continue
        if offer_f:
            if str(t.get("offer_id") or "").lower().startswith(offer_f):
                targets.append(t)
        elif all_stuck and str(t.get("stage") or "") == "v2_landed":
            w_key = str(t.get("taker_address") or t.get("taker_wallet") or "")
            pr = poll_sc_take_v2(t, min_interval_s=0)
            if pr.get("status") == "v2_resign_needed" or (now_s - int(t.get("created_at") or now_s) >= 180):
                # Re-sign at most 1 stuck take per wallet per pass so stacked rescues never collide on nonces
                if w_key and w_key in seen_wallets:
                    lbl = str(t.get("taker_wallet") or short_id(w_key, 6, 4))
                    deferred_per_wallet[lbl] = deferred_per_wallet.get(lbl, 0) + 1
                    continue
                if w_key:
                    seen_wallets.add(w_key)
                targets.append(t)
    if not targets:
        print(json.dumps({"ok": True, "resigned": 0, "results": [], "note": "No stuck v2_landed takes need re-signing."}, indent=2))
        return 0
    out_rows = [resign_sc_take_v2(t, dry_run=dry_run) for t in targets]
    ok_cnt = sum(1 for r in out_rows if r.get("ok"))
    rep: Dict[str, Any] = {"ok": ok_cnt == len(out_rows), "dry_run": dry_run, "resigned": ok_cnt, "total": len(out_rows), "results": out_rows}
    if deferred_per_wallet:
        rep["deferred_next_pass"] = deferred_per_wallet
    print(json.dumps(rep, indent=2))
    return 0 if ok_cnt == len(out_rows) else 2


def poll_sc_take_v2(rec: Dict[str, Any], *, min_interval_s: int = 15) -> Dict[str, Any]:
    """
    Poll `GET https://minepoa.com/api/swap-v2-intents/<offer_id>` for a Swap v2 self-custody take.
    Swap v2 requires NO seller receipt — node broadcasts payment & writes the attested `swap-fill` v2.
    States: `v2_reserved` -> `v2_broadcast` -> `v2_landed` -> `fill_submitted` (or `voided` on `dead`).
    """
    now_s = int(time.time())
    last_ts = int(rec.get("last_receipt_poll_ts") or 0)
    if min_interval_s > 0 and now_s - last_ts < min_interval_s:
        return {"status": "throttled", "wait_s": min_interval_s - (now_s - last_ts), "take": rec}
    oid = str(rec.get("offer_id") or "").lower()
    ref = str(rec.get("ref") or "")
    rec["last_receipt_poll_ts"] = now_s
    rec["updated_at"] = now_s

    code, rows, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swap-v2-intents/{oid}", timeout=10.0)
    if code != 200 or not isinstance(rows, list):
        save_sc_take(rec)
        return {"status": str(rec.get("stage") or "v2_reserved"), "http_status": code, "take": rec}

    row = next((r for r in rows if isinstance(r, dict) and str(r.get("ref") or "") == ref), None)
    if row is None:
        save_sc_take(rec)
        return {"status": str(rec.get("stage") or "v2_reserved"), "take": rec}

    st_raw = str(row.get("state") or "").lower()
    fill_err = str(row.get("fill_error") or "")
    fill_err_kind = str(row.get("fill_error_kind") or "").lower()
    if fill_err:
        rec["fill_error"] = redact_secrets(fill_err[:240])
        rec["fill_error_kind"] = fill_err_kind
    if row.get("why"):
        rec["why"] = redact_secrets(str(row["why"])[:200])

    if row.get("fill"):
        rec["fill_txid"] = str(row["fill"])
        rec["stage"] = "fill_submitted"
        rec["broadcast"] = True
        save_sc_take(rec)
        return {"status": "fill_submitted", "fill_txid": rec["fill_txid"], "take": rec}

    if st_raw == "dead":
        rec["stage"] = "voided"
        rec["voided_at"] = now_s
        save_sc_take(rec)
        return {"status": "voided", "why": rec.get("why") or "payment never landed", "take": rec}

    if fill_err_kind == "permanent":
        rec["stage"] = "v2_landed" if st_raw == "landed" else str(rec.get("stage") or "v2_reserved")
        rec["broadcast"] = st_raw in ("broadcast", "landed")
        save_sc_take(rec)
        return {"status": "v2_resign_needed", "error": rec.get("fill_error") or "permanent fill error", "take": rec}

    stage_map = {"reserved": "v2_reserved", "broadcast": "v2_broadcast", "landed": "v2_landed"}
    new_stage = stage_map.get(st_raw, str(rec.get("stage") or "v2_reserved"))
    rec["stage"] = new_stage
    rec["broadcast"] = st_raw in ("broadcast", "landed")
    save_sc_take(rec)

    # Detect silent bad_nonce drop: payment landed >= 180s ago, /swap-v2-intents has no `fill`, and /api/receipt returns 404.
    if new_stage == "v2_landed" and rec.get("fill_txid") and (now_s - int(rec.get("created_at") or now_s) >= 180):
        c_rc, _, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/receipt/{rec['fill_txid']}", timeout=8.0)
        if c_rc == 404:
            return {
                "status": "v2_resign_needed",
                "error": "Payment landed; fill receipt missing (nonce collision — safe to re-sign, 0 extra SOL)",
                "take": rec,
            }
    return {"status": new_stage, "take": rec}


def cmd_sc_swap_take(args: argparse.Namespace) -> int:
    """
    Self-custody receipt-before-broadcast POA buy (`POST /api/swap-intent` via signed `coord-req`).
    Stage 1 (--dry-run --notify -> Approve Swap -> confirm-pending): signs exact SOL/EVM payment
    offline WITHOUT broadcasting and registers the take so the maker signs a release receipt.
    """
    from decimal import Decimal
    from poa_chain_crypto import EVM_CHAINS, evm_sign_eip1559_tx
    from poaswap_wallet import (
        cmd_nonce_init,
        decimal_to_atomic,
        evm_rpc,
        fetch_evm_balances,
        fetch_sol_balances,
        load_crypto_wallet,
        sol_fetch_durable_nonce,
        sol_sign_durable_transfer,
    )

    alias, wallet = load_wallet(getattr(args, "wallet", None))
    existing_takes = list_sc_takes()
    active_for_wallet = [
        t for t in existing_takes
        if t.get("taker_address") == wallet["address"] and t.get("stage") in ("awaiting_receipt", "receipt_ready")
    ]
    used_offer_ids = {str(t.get("offer_id") or "").lower() for t in active_for_wallet}
    remaining_cap = max(0, 2 - len(active_for_wallet))

    req_offers: List[str] = []
    picked_meta: Dict[str, Dict[str, Any]] = {}
    prefer_fast = not bool(getattr(args, "cheapest_only", False))
    include_voided = bool(getattr(args, "include_voided_makers", False))
    skip_afk = bool(getattr(args, "skip_afk", False))
    excl_makers_raw = str(getattr(args, "exclude_maker", None) or "")
    excl_makers = {x.strip().lower() for x in excl_makers_raw.split(",") if x.strip()}

    ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True, allow_v2=True)
    if not ok_pre:
        if ":" in pre_msg:
            pre_code, pre_detail = pre_msg.split(":", 1)
            pre_code = pre_code.strip() or "PREFLIGHT_BLOCKED"
            pre_detail = pre_detail.strip()
        else:
            pre_code, pre_detail = "PREFLIGHT_BLOCKED", pre_msg
        print(json.dumps({"ok": False, "code": pre_code, "error": pre_detail}, indent=2))
        return 2
    v2_only = pre_msg == "OK_V2"

    inspect_ctx: Dict[str, Any] = {}
    cached_by_id: Dict[str, Dict[str, Any]] = {}
    for co in (getattr(args, "cached_offers", None) or []):
        if isinstance(co, dict) and co.get("offer_id"):
            cached_by_id[str(co["offer_id"]).strip().lower()] = co
    if cached_by_id:
        inspect_ctx["cached_by_id"] = cached_by_id

    auto_candidates: List[Dict[str, Any]] = []
    auto_target_cnt = 0
    if getattr(args, "offer", None):
        raw_req = [x.strip().lower() for x in str(args.offer).split(",") if x.strip()]
        for ro in raw_req:
            if len(ro) == 64 and re.fullmatch(r"[0-9a-f]{64}", ro):
                req_offers.append(ro)
            else:
                rp = resolve_offer_prefix(ro)
                if not rp.get("ok"):
                    print(json.dumps({"ok": False, "code": rp.get("code") or "INVALID_OFFER_PREFIX", "offer": ro, "error": rp.get("error") or f"Could not resolve offer prefix '{ro}'."}, indent=2))
                    return 2
                req_offers.append(str(rp["offer_id"]))
    elif getattr(args, "auto", False):
        cnt = max(1, min(2, int(getattr(args, "count", 1) or 1)))
        if remaining_cap == 0:
            print(json.dumps({"ok": False, "code": "OPEN_TAKE_LIMIT", "active_takes": len(active_for_wallet), "error": f"Wallet '{alias}' already has 2 open takes (network max per address). Wait for receipts or complete them first."}, indent=2))
            return 2
        cnt = min(cnt, remaining_cap)
        auto_target_cnt = cnt
        pair = str(getattr(args, "pair", "SOL-solana") or "SOL-solana")
        max_px = float(args.max_price) if getattr(args, "max_price", None) is not None else None
        c_swaps, shared_swaps_map = _fetch_live_swaps_by_id(attempts=3, timeout=8.0)
        inspect_ctx["swaps_map"] = shared_swaps_map
        inspect_ctx["swaps_code"] = c_swaps
        if skip_afk:
            all_book = _pick_uncontested_book_offers_detailed(
                pair,
                50,
                max_price=None,
                exclude_ids=used_offer_ids,
                exclude_makers=excl_makers,
                prefer_fast_makers=prefer_fast,
                include_voided_makers=include_voided,
                skip_afk_makers=False,
                require_v2=v2_only,
                live_swaps_map=shared_swaps_map,
            )
            overall_floor = min((float(r["px"]) for r in all_book if float(r.get("px") or 0) > 0), default=None)
            non_afk_all = _pick_uncontested_book_offers_detailed(
                pair,
                50,
                max_price=max_px,
                exclude_ids=used_offer_ids,
                exclude_makers=excl_makers,
                prefer_fast_makers=prefer_fast,
                include_voided_makers=include_voided,
                skip_afk_makers=True,
                live_swaps_map=shared_swaps_map,
            )
            asset_lbl = pair.split("-", 1)[0].upper() if "-" in pair else "SOL"
            if not non_afk_all:
                non_afk_any = _pick_uncontested_book_offers_detailed(
                    pair,
                    50,
                    max_price=None,
                    exclude_ids=used_offer_ids,
                    exclude_makers=excl_makers,
                    prefer_fast_makers=prefer_fast,
                    include_voided_makers=include_voided,
                    skip_afk_makers=True,
                    live_swaps_map=shared_swaps_map,
                )
                nxt = non_afk_any[0] if non_afk_any else None
                nxt_px = float(nxt["px"]) if nxt else None
                fair_cap = round((overall_floor or 0.003) * 1.5, 6)
                cap_txt = f" <= {max_px} {asset_lbl}/1M" if max_px is not None else ""
                nxt_txt = f" Next non-AFK seller starts at {format_asset_human(Decimal(f'{nxt_px:.6f}'))} {asset_lbl}/1M ({nxt.get('maker_badge') or 'unproven'})." if nxt_px is not None else " All live sellers are currently AFK."
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "code": "NO_NON_AFK_OFFERS",
                            "pair": pair,
                            "overall_floor": overall_floor,
                            "max_price": max_px,
                            "fair_cap": fair_cap,
                            "next_non_afk_px": nxt_px,
                            "next_non_afk_badge": (nxt.get("maker_badge") if nxt else None),
                            "error": f"No non-AFK sellers found on {pair}{cap_txt}.{nxt_txt}",
                        },
                        indent=2,
                    )
                )
                return 2
            best_na = non_afk_all[0]
            best_na_px = float(best_na["px"])
            # Guard against surprise 10x–3,333x jump when --skip-afk is tapped without an explicit --max-price!
            if max_px is None and overall_floor and best_na_px > overall_floor * SKIP_AFK_PRICE_JUMP_GUARD + 1e-12:
                mult = round(best_na_px / overall_floor, 1)
                fair_cap = round(overall_floor * 1.5, 6)
                fl_s = format_asset_human(Decimal(f"{overall_floor:.6f}"))
                na_s = format_asset_human(Decimal(f"{best_na_px:.6f}"))
                print(
                    json.dumps(
                        {
                            "ok": False,
                            "code": "NON_AFK_PRICE_JUMP",
                            "pair": pair,
                            "overall_floor": overall_floor,
                            "next_non_afk_px": best_na_px,
                            "next_non_afk_badge": best_na.get("maker_badge") or "",
                            "multiplier": mult,
                            "fair_cap": fair_cap,
                            "error": (
                                f"Skipped AFK floor ({fl_s} {asset_lbl}/1M), but the cheapest non-AFK ask jumps "
                                f"{mult}x to {na_s} {asset_lbl}/1M ({best_na.get('maker_badge') or 'unproven'}). "
                                f"Refused to stage an overpriced buy — post a Buy Intent (RFQ) or arm a Skip-AFK Wave Queue <= {format_asset_human(Decimal(f'{fair_cap:.6f}'))}!"
                            ),
                        },
                        indent=2,
                    )
                )
                return 2
            detailed = non_afk_all[: max(cnt * 8, 16)]
        else:
            detailed = _pick_uncontested_book_offers_detailed(
                pair,
                max(cnt * 8, 16),
                max_price=max_px,
                exclude_ids=used_offer_ids,
                exclude_makers=excl_makers,
                prefer_fast_makers=prefer_fast,
                include_voided_makers=include_voided,
                skip_afk_makers=False,
                require_v2=v2_only,
                live_swaps_map=shared_swaps_map,
            )
        auto_candidates = list(detailed)
        req_offers = [str(r["offer_id"]) for r in detailed[:cnt]]
        picked_meta = {str(r["offer_id"]): r for r in detailed}
        if not req_offers:
            if v2_only:
                print(json.dumps({"ok": False, "code": "NO_V2_OFFERS", "error": f"No open Swap v2 asks on {pair} right now (Swap v1 is paused, 0 funds spent). Post a Buy Intent (RFQ) or check back once sellers list v2 offers."}, indent=2))
                return 2
            print(json.dumps({"ok": False, "code": "NO_OPEN_OFFERS", "error": f"No uncontested verified asks found on {pair}" + (f" <= {max_px}/1M POA." if max_px is not None else ".")}, indent=2))
            return 2
    else:
        raise ValueError("Provide --offer <64hex> or --auto [--count 1..2].")

    if len(req_offers) > 2:
        raise ValueError("minepoa allows at most 2 open self-custody takes per PoA address at once.")
    if len(req_offers) > remaining_cap:
        print(json.dumps({"ok": False, "code": "OPEN_TAKE_LIMIT", "active_takes": len(active_for_wallet), "requested": len(req_offers), "error": f"Wallet '{alias}' already has {len(active_for_wallet)}/2 open takes active. Complete or wait for them before opening more."}, indent=2))
        return 2

    prev_ctx = getattr(_INSPECT_TLS, "ctx", None)
    _INSPECT_TLS.ctx = inspect_ctx
    skipped_reserved: List[Dict[str, str]] = []
    try:
        if auto_candidates and auto_target_cnt > 0:
            offers_info = []
            for cand in auto_candidates:
                cid_cand = str(cand["offer_id"])
                try:
                    info_cand = _inspect_live_offer_for_take(cid_cand)
                except RuntimeError as exc_c:
                    err_c = redact_secrets(str(exc_c))
                    code_c = err_c.split(":", 1)[0].strip() if ":" in err_c else "OFFER_INSPECT_FAILED"
                    if code_c in ("OFFER_SPOKEN_FOR", "OFFER_NOT_OPEN", "OFFER_EXPIRING", "OFFER_UNVERIFIED", "OFFER_NOT_FOUND"):
                        skipped_reserved.append({"offer_id": cid_cand, "code": code_c})
                        continue
                    raise
                offers_info.append(info_cand)
                if len(offers_info) >= auto_target_cnt:
                    break
            if not offers_info:
                print(json.dumps({"ok": False, "code": "NO_UNRESERVED_OFFERS", "skipped": skipped_reserved[:10], "error": "All candidate offers on the book are already reserved or expired (0 funds spent)."}, indent=2))
                return 2
            req_offers = [o["offer_id"] for o in offers_info]
        else:
            offers_info = [_inspect_live_offer_for_take(oid) for oid in req_offers]
    except RuntimeError as exc:
        err_s = redact_secrets(str(exc))
        if ":" in err_s:
            code_s, detail_s = err_s.split(":", 1)
            code_s = code_s.strip() or "OFFER_INSPECT_FAILED"
            detail_s = detail_s.strip()
        else:
            code_s, detail_s = "OFFER_INSPECT_FAILED", err_s
        err_out: Dict[str, Any] = {"ok": False, "code": code_s, "error": detail_s}
        if code_s == "OFFER_NOT_FOUND" and len(req_offers) == 1 and len(req_offers[0]) == 64:
            hint_r = resolve_offer_prefix(req_offers[0][:8])
            if hint_r.get("ok"):
                err_out["did_you_mean"] = hint_r["offer_id"]
                err_out["error"] = f"{detail_s} — did you mean {hint_r['offer_id']}? (You can pass an 8+ char prefix to --offer.)"
        print(json.dumps(err_out, indent=2))
        return 2
    finally:
        _INSPECT_TLS.ctx = prev_ctx
    shared_swaps_map = inspect_ctx.get("swaps_map") or {}
    if v2_only and any(int(o.get("swap_version") or 1) != 2 for o in offers_info):
        print(json.dumps({"ok": False, "code": "SWAPS_UPGRADING_V2", "error": "Selected offer is Swap v1, which is paused right now (0 funds spent). Pick a Swap v2 offer or post a Buy Intent (RFQ)."}, indent=2))
        return 2
    all_v2 = bool(offers_info) and all(int(o.get("swap_version") or 1) == 2 for o in offers_info)
    if all_v2:
        for o in offers_info:
            if o["want_asset"].upper() not in ("SOL", "ETH"):
                print(json.dumps({"ok": False, "code": "V2_WANT_NOT_NATIVE", "error": f"Swap v2 only supports native SOL/ETH (got {o['want_asset']})."}, indent=2))
                return 2
    chains_seen = {o["want_chain"] for o in offers_info}
    if len(chains_seen) != 1:
        raise ValueError("All offers in a single sc-swap-take must use the same payment chain.")
    pay_chain = next(iter(chains_seen))
    crypto_kind = "solana" if pay_chain == "solana" else "evm"
    req_from_crypto = (getattr(args, "from_crypto", None) or "").strip() or None
    total_want_dec = sum(Decimal(o["want_amount"]) for o in offers_info)
    total_poa_m = sum(parse_poa_to_micros(o["poa_locked"], allow_zero=False) for o in offers_info)
    total_recv_m = sum(parse_poa_to_micros(o["taker_receives_poa"], allow_zero=False) for o in offers_info)

    # Verified payer-chain preflight: minepoa rejects any Swap v2/v1 payment not sent FROM the taker's verified address.
    vinfo = resolve_verified_payout_address(wallet["address"], pay_chain)
    ver_addr = str(vinfo.get("addr") or "").strip() if vinfo.get("ok") else ""
    ver_ok = bool(vinfo.get("ok") and vinfo.get("verified") and ver_addr)
    ver_alias = _find_vault_crypto_alias_by_addr(ver_addr, vinfo.get("chain_key") or pay_chain) if ver_ok else None

    if req_from_crypto is None and ver_alias:
        c_alias, c_doc = load_crypto_wallet(ver_alias, chain=crypto_kind)
    else:
        c_alias, c_doc = load_crypto_wallet(req_from_crypto, chain=crypto_kind)

    if vinfo.get("ok"):
        if not ver_ok:
            err_unv = (
                f"Wallet '{alias}' has no verified {pay_chain} address linked on minepoa.com/api/chains "
                f"(swaps must pay FROM a verified address; 0 funds spent)."
            )
            out_unv = {
                "ok": False,
                "code": "PAYER_CHAIN_UNVERIFIED",
                "wallet": alias,
                "chain": pay_chain,
                "requested_crypto_wallet": c_alias,
                "requested_address": c_doc["address"],
                "error": err_unv,
            }
            if getattr(args, "notify", False):
                cb_link = f"psw:link_chain:{alias}:{c_alias}"
                rows_unv: List[List[Dict[str, str]]] = []
                if len(cb_link.encode("utf-8")) <= 64:
                    rows_unv.append([{"text": f"🔗 Link {alias} -> {c_alias}", "callback_data": cb_link}])
                rows_unv.append([{"text": "🔄 Live Status", "callback_data": "psw:live_status"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}])
                tg_u = send_inline(
                    f"⚠️ {alias} Not Verified on {pay_chain.title()}\n"
                    f"• Swaps must pay FROM your verified {pay_chain} address (0 funds spent).\n"
                    f"• Tap below to stage linking {alias} -> {c_alias} ({short_id(c_doc['address'], 6, 4)}):",
                    rows_unv,
                )
                out_unv["telegram_sent"] = bool((tg_u or {}).get("ok"))
            print(json.dumps(out_unv, indent=2))
            return 2

        addr_match = (c_doc["address"] == ver_addr) if pay_chain == "solana" else (c_doc["address"].lower() == ver_addr.lower())
        if not addr_match:
            from_bal_s = "?"
            ver_bal_s = "?"
            rec_topup_s: Optional[str] = None
            can_topup = False
            if pay_chain == "solana":
                try:
                    fb = fetch_sol_balances(c_doc["address"])
                    vb = fetch_sol_balances(ver_addr)
                    have_from_l = int(fb.get("lamports") or 0)
                    have_ver_l = int(vb.get("lamports") or 0)
                    from_bal_s = f"{format_asset_human(fb.get('sol'))} SOL"
                    ver_bal_s = f"{format_asset_human(vb.get('sol'))} SOL"
                    # Need exact swap payment + 0.005 SOL buffer for Solana fees/rent
                    need_ver_l = sum(decimal_to_atomic(o["want_amount"], 9) for o in offers_info) + 5_000_000
                    short_l = max(0, need_ver_l - have_ver_l)
                    if short_l > 0 and ver_alias and have_from_l >= short_l + 5_000:
                        # Round up slightly to nearest 0.0001 SOL for clean human button text
                        step_l = 100_000
                        topup_l = ((short_l + step_l - 1) // step_l) * step_l
                        if have_from_l >= topup_l + 5_000:
                            rec_topup_s = format_asset_human(Decimal(topup_l) / Decimal(10**9))
                            can_topup = True
                except Exception:
                    pass
            ver_lbl = f"{ver_alias} ({short_id(ver_addr, 6, 4)})" if ver_alias else short_id(ver_addr, 6, 4)
            err_mm = (
                f"Payer mismatch: '{alias}' is verified for {ver_lbl} ({ver_bal_s}), "
                f"NOT '{c_alias}' ({short_id(c_doc['address'], 6, 4)}, {from_bal_s}). "
                f"Minepoa rejects payments from an unverified address (0 funds spent)."
            )
            out_mm: Dict[str, Any] = {
                "ok": False,
                "code": "PAYER_WALLET_MISMATCH",
                "wallet": alias,
                "chain": pay_chain,
                "verified_crypto_wallet": ver_alias,
                "verified_address": ver_addr,
                "verified_balance": ver_bal_s,
                "requested_crypto_wallet": c_alias,
                "requested_address": c_doc["address"],
                "requested_balance": from_bal_s,
                "recommended_topup_sol": rec_topup_s,
                "error": err_mm,
            }
            if getattr(args, "notify", False):
                rows_mm: List[List[Dict[str, str]]] = []
                if can_topup and rec_topup_s and ver_alias:
                    cb_top = f"psw:topup:{c_alias}:{ver_alias}:{rec_topup_s}"
                    if len(cb_top.encode("utf-8")) <= 64:
                        rows_mm.append([{"text": f"◎ Stage {rec_topup_s} SOL -> {ver_alias}", "callback_data": cb_top}])
                cb_link = f"psw:link_chain:{alias}:{c_alias}"
                if len(cb_link.encode("utf-8")) <= 64:
                    rows_mm.append([{"text": f"🔗 Link {alias} -> {c_alias}", "callback_data": cb_link}])
                rows_mm.append([{"text": "🔄 Live Status", "callback_data": "psw:live_status"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}])
                top_tip = (
                    f"\n• Fastest: move {rec_topup_s} SOL from {c_alias} -> {ver_alias} (~1s finality), then re-run buy."
                    if (can_topup and rec_topup_s and ver_alias)
                    else ""
                )
                tg_mm = send_inline(
                    f"⚠️ Wallet-Link Mismatch ({alias} · 0 funds spent)\n"
                    f"• Verified payer for {alias}: {ver_lbl} · {ver_bal_s}\n"
                    f"• Requested vault: {c_alias} ({short_id(c_doc['address'], 6, 4)}) · {from_bal_s}\n"
                    f"• Lot(s): {format_poa_human(format_micros_to_poa(total_recv_m))} POA for {format_asset_human(total_want_dec)} {offers_info[0]['want_asset']}{top_tip}\n\n"
                    f"Choose a fix (stages approval card, 0 funds spent):",
                    rows_mm,
                )
                out_mm["telegram_sent"] = bool((tg_mm or {}).get("ok"))
            print(json.dumps(out_mm, indent=2))
            return 2

    allow_recent_bh = bool(getattr(args, "allow_recent_blockhash", False)) or all_v2

    # Balance & durable nonce preflight
    slot_assignments: List[Optional[int]] = [None] * len(offers_info)
    bal_human = "?"

    if pay_chain == "solana":
        bal = fetch_sol_balances(c_doc["address"])
        have_lamports = int(bal.get("lamports") or 0)
        bal_human = f"{format_asset_human(bal.get('sol'))} SOL"
        need_lamports = sum(decimal_to_atomic(o["want_amount"], 9) for o in offers_info) + (5000 * len(offers_info))
        if have_lamports < need_lamports:
            donor_alias: Optional[str] = None
            donor_bal_s = ""
            topup_s: Optional[str] = None
            try:
                from poaswap_wallet import load_crypto_index
                need_with_buf = sum(decimal_to_atomic(o["want_amount"], 9) for o in offers_info) + 5_000_000
                short_l = max(0, need_with_buf - have_lamports)
                step_l = 100_000
                topup_l = ((short_l + step_l - 1) // step_l) * step_l
                for d_alias, d_meta in (load_crypto_index().get("wallets") or {}).items():
                    if not isinstance(d_meta, dict) or d_alias == c_alias or str(d_meta.get("chain") or "").lower() != "solana":
                        continue
                    d_addr = str(d_meta.get("address") or "").strip()
                    if not d_addr:
                        continue
                    db = fetch_sol_balances(d_addr)
                    dl = int(db.get("lamports") or 0)
                    if dl >= topup_l + 5_000:
                        donor_alias = str(d_alias)
                        donor_bal_s = f"{format_asset_human(db.get('sol'))} SOL"
                        topup_s = format_asset_human(Decimal(topup_l) / Decimal(10**9))
                        break
            except Exception:
                pass
            err_sol = f"Need {format_asset_human(Decimal(need_lamports)/Decimal(10**9))} SOL, verified vault '{c_alias}' has {bal_human}."
            out_ins: Dict[str, Any] = {
                "ok": False,
                "code": "INSUFFICIENT_SOL",
                "wallet": alias,
                "crypto_wallet": c_alias,
                "have_lamports": have_lamports,
                "need_lamports": need_lamports,
                "donor_wallet": donor_alias,
                "recommended_topup_sol": topup_s,
                "error": err_sol,
            }
            if getattr(args, "notify", False):
                rows_ins: List[List[Dict[str, str]]] = []
                if donor_alias and topup_s:
                    cb_t = f"psw:topup:{donor_alias}:{c_alias}:{topup_s}"
                    if len(cb_t.encode("utf-8")) <= 64:
                        rows_ins.append([{"text": f"◎ Stage {topup_s} SOL: {donor_alias} -> {c_alias}", "callback_data": cb_t}])
                    cb_l = f"psw:link_chain:{alias}:{donor_alias}"
                    if len(cb_l.encode("utf-8")) <= 64:
                        rows_ins.append([{"text": f"🔗 Link {alias} -> {donor_alias}", "callback_data": cb_l}])
                rows_ins.append([{"text": "🔄 Live Status", "callback_data": "psw:live_status"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}])
                donor_line = (
                    f"\n• Available in {donor_alias}: {donor_bal_s} — tap below to stage top-up (+0.005 SOL buffer):"
                    if (donor_alias and topup_s)
                    else "\n• Fund the verified vault first, then tap Buy again."
                )
                tg_ins = send_inline(
                    f"⚠️ Verified Vault Low on SOL ({alias} · 0 funds spent)\n"
                    f"• Verified vault: {c_alias} ({short_id(c_doc['address'], 6, 4)}) · {bal_human}\n"
                    f"• Need: {format_asset_human(Decimal(need_lamports)/Decimal(10**9))} SOL for {format_poa_human(format_micros_to_poa(total_recv_m))} POA{donor_line}",
                    rows_ins,
                )
                out_ins["telegram_sent"] = bool((tg_ins or {}).get("ok"))
            print(json.dumps(out_ins, indent=2))
            return 2
        if not allow_recent_bh:
            busy_slots = {
                int(t["nonce_slot"])
                for t in existing_takes
                if t.get("crypto_address") == c_doc["address"]
                and t.get("nonce_slot") is not None
                and t.get("stage") in ("awaiting_receipt", "receipt_ready")
            }
            forced_slot = getattr(args, "nonce_slot", None)
            cand_slots = [int(forced_slot)] if forced_slot is not None else [0, 1]
            ready_slots: List[int] = []
            for s in cand_slots:
                if s in busy_slots:
                    continue
                ni = sol_fetch_durable_nonce(c_doc["address"], slot=s)
                if ni.get("initialized"):
                    ready_slots.append(s)
            if len(ready_slots) < len(offers_info):
                # Seamlessly stage the one-time refundable Solana durable-nonce setup!
                if args.dry_run or not args.confirm:
                    import contextlib, io as _io
                    nbuf = _io.StringIO()
                    with contextlib.redirect_stdout(nbuf):
                        cmd_nonce_init(
                            argparse.Namespace(
                                alias=c_alias,
                                slot=0,
                                slots=2,
                                dry_run=True,
                                confirm=None,
                                notify=bool(getattr(args, "notify", False)),
                            )
                        )
                    try:
                        n_setup = json.loads(nbuf.getvalue())
                    except Exception:
                        n_setup = {}
                    print(
                        json.dumps(
                            {
                                "ok": False,
                                "code": "NONCE_SETUP_STAGED",
                                "crypto_wallet": c_alias,
                                "ready_slots": ready_slots,
                                "needed_slots": len(offers_info),
                                "nonce_setup": n_setup,
                                "error": "One-time Solana durable nonce setup staged (~0.00108 SOL refundable rent for 2 slots). Approve the button above, then re-run your POA buy.",
                            },
                            indent=2,
                        )
                    )
                    return 2
                raise RuntimeError("NONCE_ACCOUNT_REQUIRED: Initialize Solana durable nonce slots first (`poaswap_wallet.py nonce-init`).")
            slot_assignments = ready_slots[: len(offers_info)]
    else:
        ebal = fetch_evm_balances(c_doc["address"])
        net_b = (ebal.get("networks") or {}).get(pay_chain) or {}
        have_wei = int(net_b.get("wei") or 0)
        bal_human = f"{format_asset_human(net_b.get('eth', '0'))} ETH"
        need_wei = sum(decimal_to_atomic(o["want_amount"], 18) for o in offers_info) + (500_000_000_000_000 * len(offers_info))
        if have_wei < need_wei:
            print(json.dumps({"ok": False, "code": "INSUFFICIENT_ETH", "have_wei": have_wei, "need_wei": need_wei, "error": f"Insufficient {pay_chain} ETH in vault '{c_alias}' ({bal_human})."}, indent=2))
            return 2

    plan_items = [
        {
            "offer_id": o["offer_id"],
            "want_to": o["want_to"],
            "want_amount": o["want_amount"],
            "want_asset": o["want_asset"],
            "want_chain": o["want_chain"],
            "poa_locked": o["poa_locked"],
            "taker_receives_poa": o["taker_receives_poa"],
            "nonce_slot": slot_assignments[i],
        }
        for i, o in enumerate(offers_info)
    ]
    binding = canonical_binding(
        op="sc_swap_take",
        wallet_alias=alias,
        actor=wallet["address"],
        target=f"{len(plan_items)}offer(s):{format_asset_human(total_want_dec)}{offers_info[0]['want_asset']}",
        amount_micros=total_poa_m,
        params={"crypto_wallet": c_alias, "crypto_address": c_doc["address"], "items": plan_items, "allow_recent_bh": allow_recent_bh},
    )

    compact_cached_offers = [
        {
            k: o[k]
            for k in (
                "offer_id",
                "maker",
                "poa_locked",
                "taker_receives_poa",
                "want_chain",
                "want_asset",
                "want_amount",
                "want_to",
                "expires_ts",
                "swap_version",
                "release",
            )
            if k in o
        }
        for o in offers_info
    ]

    if args.dry_run or not args.confirm:
        local_voids = _local_voided_makers(hours=72) if not picked_meta else {}
        mp_takes = _aggregate_minepoa_maker_takes(shared_swaps_map) if not picked_meta else {}
        display_items: List[Dict[str, Any]] = []
        for it, o in zip(plan_items, offers_info):
            row_d = dict(it)
            pm = picked_meta.get(it["offer_id"])
            if pm:
                row_d["maker"] = pm.get("maker") or o.get("maker") or ""
                row_d["maker_tier"] = pm.get("maker_tier")
                row_d["maker_badge"] = pm.get("maker_badge") or ""
            else:
                m_addr = str(o.get("maker") or "")
                row_d["maker"] = m_addr
                mt = mp_takes.get(m_addr) or {}
                mp_lapsed = int(mt.get("lapsed_unsigned") or 0)
                mp_rel = int(mt.get("released") or 0)
                if m_addr and mp_lapsed > 0 and mp_rel == 0:
                    row_d["maker_tier"] = 4
                    row_d["maker_badge"] = f"🔴 0/{mp_lapsed} signed (AFK)"
                elif m_addr and local_voids.get(m_addr, 0) > 0:
                    row_d["maker_tier"] = 4
                    row_d["maker_badge"] = "🔴 timed out earlier"
            display_items.append(row_d)

        tok = mint_token(
            binding,
            ttl_s=900,
            allow_long_ttl=True,
            summary=f"Buy {format_poa_human(format_micros_to_poa(total_recv_m))} POA for {format_asset_human(total_want_dec)} {offers_info[0]['want_asset']} (receipt-first)",
        )
        now_stage_s = int(time.time())
        _atomic_write_state(
            get_state_dir() / "pending_sc_take.json",
            {
                "op": "sc_swap_take",
                "wallet": alias,
                "from_crypto": c_alias,
                "offers": [o["offer_id"] for o in offers_info],
                "offers_info": compact_cached_offers,
                "allow_recent_blockhash": allow_recent_bh,
                "summary": f"Buy {format_poa_human(format_micros_to_poa(total_recv_m))} POA for {format_asset_human(total_want_dec)} {offers_info[0]['want_asset']}",
                "confirm_token": tok["confirm_token"],
                "ready": len(offers_info),
                "created_at": now_stage_s,
                "expires_at": int(tok["expires_at"]),
            },
        )
        out = {
            "ok": True,
            "dry_run": True,
            "broadcast": False,
            "wallet": alias,
            "address": wallet["address"],
            "crypto_wallet": c_alias,
            "crypto_label": c_doc.get("label") or c_alias,
            "crypto_balance": bal_human,
            "prefer_fast_makers": prefer_fast,
            "offers": display_items,
            "total_poa_gross": format_micros_to_poa(total_poa_m),
            "total_poa_net": format_micros_to_poa(total_recv_m),
            "total_pay": f"{format_asset_human(total_want_dec)} {offers_info[0]['want_asset']}",
            "confirm_token": tok["confirm_token"],
        }
        tg_res: Optional[Dict[str, Any]] = None
        if getattr(args, "notify", False):
            o_lines = "\n".join(
                (
                    f"  · {short_id(it['offer_id'], 6, 4)}: {format_poa_human(it['taker_receives_poa'])} POA "
                    f"for {it['want_amount']} {it['want_asset']}"
                    + (f" · {it['maker_badge']}" if it.get("maker_badge") else "")
                )
                for it in display_items
            )
            wave_ctx = str(getattr(args, "wave_context", None) or "").strip()
            q_active = load_buy_queue()
            if not wave_ctx and q_active and q_active.get("active"):
                wave_ctx = f"{int(q_active.get('completed_fills') or 0)}/{int(q_active.get('target_fills') or 1)} filled"
            wave_line = f"• Wave Queue: {wave_ctx}\n" if wave_ctx else ""
            preset_name = "confirm-swap-wave" if (wave_ctx or (q_active and q_active.get("active"))) else "confirm-swap"
            all_slow_or_void = bool(display_items) and all(
                it.get("maker_tier") is not None and int(it["maker_tier"]) >= 3
                for it in display_items
            )
            rfq_hint = ""
            extra_rows: Optional[List[List[Dict[str, str]]]] = None
            if all_slow_or_void:
                pair_s = f"{offers_info[0]['want_asset']}-{offers_info[0]['want_chain']}"
                rfq_poa = max(100, min(5_000_000, int(total_poa_m // 1_000_000) or 2_000_000))
                avg_px = float((total_want_dec * Decimal(1_000_000)) / (Decimal(total_poa_m) / Decimal(1_000_000))) if total_poa_m > 0 else 0.0045
                rfq_cap = round(max(avg_px * 1.15, 0.0035), 6)
                rfq_cb = build_rfq_fallback_callback(pair=pair_s, poa_size=rfq_poa, max_price=rfq_cap)
                if not skip_afk:
                    rfq_hint = "• Tip: These sellers have 0 signed fills or ignored prior takes — tap ⏭️ Skip AFK Sellers or 📣 Post Buy Intent (RFQ) so active sellers fill you!\n"
                    extra_rows = [[
                        {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"},
                        {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb},
                    ]]
                else:
                    rfq_hint = "• Tip: These non-AFK sellers still have 0 fills — or tap 📣 Post Buy Intent (RFQ) so active sellers fill you!\n"
                    extra_rows = [[
                        {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb},
                        {"text": "📊 Live Sellers", "callback_data": "psw:queue_pick:8"},
                    ]]
            from poaswap_status import fetch_live_swap_timings, format_clock_hm, format_countdown

            tm = fetch_live_swap_timings(use_network=True)
            exp_rem_s = max(0, int(tok["expires_at"]) - now_stage_s)
            exp_hm = format_clock_hm(int(tok["expires_at"]))
            med_rcpt = format_countdown(tm.get("take_to_receipt_med_s"))
            p90_rcpt = format_countdown(tm.get("take_to_receipt_p90_s"))
            title_mode = "Swap v2 · Attested Release" if all_v2 else "Safe Receipt-First"
            timing_line = (
                f"• Timing: Approval expires in {format_countdown(exp_rem_s)} (~{exp_hm}) · node broadcasts immediately & fills on finality (no seller receipt wait!)\n"
                if all_v2
                else f"• Timing: Approval expires in {format_countdown(exp_rem_s)} (~{exp_hm}) · typical seller sign ~{med_rcpt} (p90 {p90_rcpt})\n"
            )
            safety_line = (
                f"• Safety: Signs exact {offers_info[0]['want_asset']} transfer offline; node broadcasts once & releases escrow after attestations.\n\n"
                if all_v2
                else f"• Safety: Signs offline & holds payment — 0 {offers_info[0]['want_asset']} sent until seller signs release receipt.\n\n"
            )
            tg_res = send_preset(
                preset_name,
                text=(
                    f"⚡ Buy {format_poa_human(format_micros_to_poa(total_recv_m))} POA ({title_mode})\n"
                    f"{wave_line}"
                    f"• Receive into: {alias}\n"
                    f"• Pay: {format_asset_human(total_want_dec)} {offers_info[0]['want_asset']} from {c_doc.get('label') or c_alias} ({bal_human})\n"
                    f"• Offers ({len(display_items)}):\n{o_lines}\n"
                    f"{rfq_hint}"
                    f"{timing_line}"
                    f"{safety_line}"
                    f"Tap ✅ Approve Swap:"
                ),
                extra_inline_rows=extra_rows,
            )
            out["telegram_sent"] = bool((tg_res or {}).get("ok"))
            if not out["telegram_sent"]:
                out["telegram_error"] = redact_secrets(str((tg_res or {}).get("error") or (tg_res or {}).get("reason") or "Telegram send failed")[:200])
        print(json.dumps(out, indent=2))
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_sc_take.json").unlink(missing_ok=True)
    except Exception:
        pass

    import secrets as _secrets

    cid = _fetch_minepoa_chain_id()
    results: List[Dict[str, Any]] = []
    ready_now: List[Dict[str, Any]] = []
    voided_refs = {str(t.get("ref") or "") for t in existing_takes if t.get("stage") == "voided" and t.get("ref")}

    def _post_swap_intent_with_retries(offer_id_s: str, signed_tx_s: str, *, max_attempts: int = 3) -> Tuple[int, Any, int]:
        c_last, resp_last, used = 0, {}, 0
        for att in range(max(1, int(max_attempts))):
            used = att + 1
            body_req = sign_coord_req(
                wallet["privkey"],
                op="swap-intent",
                fields={"offer": offer_id_s, "signed_tx": signed_tx_s},
                chain_id=cid,
            )
            c_last, resp_last, _ = http_request_json("POST", f"{MINEPOA_BASE}/api/swap-intent", body=body_req, timeout=16.0)
            if c_last in (200, 201) and isinstance(resp_last, dict) and resp_last.get("ok"):
                return c_last, resp_last, used
            if c_last in (0, 429, 502, 503, 504) and att < max_attempts - 1:
                time.sleep(1.5 * (att + 1))
                continue
            break
        return c_last, resp_last, used

    def _post_swap_v2_intent_with_retries(signed_fill_v2: Dict[str, Any], *, max_attempts: int = 3) -> Tuple[int, Any, int]:
        c_last, resp_last, used = 0, {}, 0
        for att in range(max(1, int(max_attempts))):
            used = att + 1
            c_last, resp_last, _ = http_request_json("POST", f"{MINEPOA_BASE}/api/swap-v2-intent", body={"fill": signed_fill_v2}, timeout=16.0)
            if c_last in (200, 201) and isinstance(resp_last, dict) and resp_last.get("ok"):
                return c_last, resp_last, used
            if c_last in (0, 429, 502, 503, 504) and att < max_attempts - 1:
                time.sleep(1.5 * (att + 1))
                continue
            break
        return c_last, resp_last, used

    poa_nonce_base: Optional[int] = None
    poa_ts_base: Optional[int] = None
    poa_parents_base: Optional[List[str]] = None

    for i, o in enumerate(offers_info):
        oid = o["offer_id"]
        is_v2_offer = int(o.get("swap_version") or 1) == 2
        # Best-effort first-taker reserve on poaswap.io
        try:
            rest_post("/reserve", {"offer": oid, "agent": wallet["address"]})
        except Exception:
            pass

        lamports = decimal_to_atomic(o["want_amount"], 9) if pay_chain == "solana" else 0
        if pay_chain == "solana":
            raw_tx, ref_sig, nmeta = sol_sign_durable_transfer(
                c_doc,
                o["want_to"],
                lamports,
                slot=int(slot_assignments[i] or 0),
                allow_recent_blockhash=(allow_recent_bh or is_v2_offer),
            )
            if ref_sig in voided_refs:
                # Prior hold on this same slot/recipient/amount was voided; add zero-fee ComputeBudget salt for fresh ref!
                salt_cu = 200_000 + (_secrets.randbelow(50_000) + 1)
                raw_tx, ref_sig, nmeta = sol_sign_durable_transfer(
                    c_doc,
                    o["want_to"],
                    lamports,
                    slot=int(slot_assignments[i] or 0),
                    allow_recent_blockhash=(allow_recent_bh or is_v2_offer),
                    compute_unit_limit=salt_cu,
                )
            signed_tx_str = base64.b64encode(raw_tx).decode("ascii")
            raw_b64_v2 = signed_tx_str
        else:
            wei = decimal_to_atomic(o["want_amount"], 18)
            nonce_hex = evm_rpc(pay_chain, "eth_getTransactionCount", [c_doc["address"], "pending"])
            nonce_i = int(nonce_hex, 16) + i
            gp_hex = evm_rpc(pay_chain, "eth_gasPrice", [])
            gp = int(gp_hex, 16)
            raw_hex, tx_hash = evm_sign_eip1559_tx(
                c_doc["privkey_hex"],
                chain_id=int(EVM_CHAINS[pay_chain]["chain_id"]),
                nonce=nonce_i,
                max_priority_fee_wei=min(gp, 1_000_000_000),
                max_fee_wei=max(gp * 2, 2_000_000_000),
                gas_limit=21000,
                to_address=o["want_to"],
                value_wei=wei,
            )
            signed_tx_str = raw_hex
            raw_hex_clean = raw_hex[2:] if raw_hex.startswith("0x") else raw_hex
            raw_b64_v2 = base64.b64encode(bytes.fromhex(raw_hex_clean)).decode("ascii")
            ref_sig = tx_hash
            nmeta = {"durable_nonce": False, "slot": None, "nonce_account": None}

        if is_v2_offer:
            if poa_nonce_base is None:
                raw_n_base, poa_ts_base, poa_parents_base = resolve_tx_params(wallet["address"])
                poa_nonce_base = _next_v2_fill_nonce(wallet["address"], existing_takes, raw_n_base)
            use_n_v2 = int(poa_nonce_base) + i
            signed_fill_v2, fill_txid_local = sign_swap_fill_v2_tx(
                wallet["privkey"],
                offer_id=oid,
                chain=pay_chain,
                ref=ref_sig,
                raw_b64=raw_b64_v2,
                nonce=use_n_v2,
                ts=int(time.time()),
                parents=list(poa_parents_base or []),
                chain_id=cid,
            )
            c_reg, reg_resp, reg_attempts = _post_swap_v2_intent_with_retries(signed_fill_v2, max_attempts=3)
            # Never snap back onto a nonce already held by another unsettled Swap v2 take for this wallet!
            if c_reg in (400, 409) and isinstance(reg_resp, dict) and str(reg_resp.get("code") or "") == "bad_nonce" and reg_resp.get("next_nonce"):
                srv_next = int(reg_resp["next_nonce"])
                local_next = _next_v2_fill_nonce(wallet["address"], existing_takes, srv_next)
                if srv_next < local_next:
                    results.append(
                        {
                            "offer_id": oid,
                            "ok": False,
                            "swap_version": 2,
                            "http_status": c_reg,
                            "code": "NONCE_SLOT_BUSY",
                            "attempts": reg_attempts,
                            "error": (
                                f"Wallet {alias} already has an unsettled Swap v2 order occupying nonce {srv_next}; "
                                f"wait for it to settle before stacking another order on {alias} (0 extra SOL spent)."
                            ),
                        }
                    )
                    continue
                use_n_v2 = srv_next
                poa_nonce_base = use_n_v2 - i
                signed_fill_v2, fill_txid_local = sign_swap_fill_v2_tx(
                    wallet["privkey"],
                    offer_id=oid,
                    chain=pay_chain,
                    ref=ref_sig,
                    raw_b64=raw_b64_v2,
                    nonce=use_n_v2,
                    ts=int(time.time()),
                    parents=list(poa_parents_base or []),
                    chain_id=cid,
                )
                c_reg, reg_resp, extra_att = _post_swap_v2_intent_with_retries(signed_fill_v2, max_attempts=2)
                reg_attempts += extra_att
            if c_reg not in (200, 201) or not isinstance(reg_resp, dict) or not reg_resp.get("ok"):
                err_msg = (
                    str(reg_resp.get("error") or reg_resp.get("code") or reg_resp)
                    if isinstance(reg_resp, dict)
                    else str(reg_resp)
                )
                results.append(
                    {
                        "offer_id": oid,
                        "ok": False,
                        "swap_version": 2,
                        "http_status": c_reg,
                        "attempts": reg_attempts,
                        "error": redact_secrets(err_msg[:220]),
                    }
                )
                continue
            ref_final = str(reg_resp.get("ref") or ref_sig)
            now_s = int(time.time())
            rec_v2: Dict[str, Any] = {
                "offer_id": oid,
                "swap_version": 2,
                "release": "attested",
                "maker": o["maker"],
                "taker_wallet": alias,
                "taker_address": wallet["address"],
                "crypto_wallet": c_alias,
                "crypto_address": c_doc["address"],
                "chain": pay_chain,
                "asset": o["want_asset"],
                "poa_amount": o["poa_locked"],
                "taker_receives_poa": o["taker_receives_poa"],
                "want_amount": o["want_amount"],
                "want_to": o["want_to"],
                "expires_ts": o["expires_ts"],
                "chain_id": cid,
                "ref": ref_final,
                "fill_txid": str(reg_resp.get("fill_txid") or fill_txid_local),
                "fill_nonce": use_n_v2,
                "raw_b64": raw_b64_v2,
                "ttl_s": int(reg_resp.get("ttl_s") or SWAP_V2_CUTOFF_S.get(pay_chain, 900)),
                "nonce_slot": nmeta.get("slot"),
                "nonce_account": nmeta.get("nonce_account"),
                "durable_nonce": bool(nmeta.get("durable_nonce")),
                "stage": "v2_reserved",
                "broadcast": False,
                "created_at": now_s,
                "updated_at": now_s,
                "last_receipt_poll_ts": 0,
            }
            save_sc_take(rec_v2)
            existing_takes.append(rec_v2)
            enqueue_swap_watch(
                offer_id=oid,
                role="sc_taker",
                account_alias=alias,
                pair=f"{o['want_asset']}-{pay_chain}",
                poa_amount=o["taker_receives_poa"],
                want_summary=f"{o['want_amount']} {o['want_asset']}",
                ref=ref_final,
                last_stage="v2_reserved",
            )
            results.append(
                {
                    "offer_id": oid,
                    "ok": True,
                    "swap_version": 2,
                    "ref": ref_final,
                    "fill_txid": rec_v2["fill_txid"],
                    "stage": rec_v2["stage"],
                    "ttl_s": rec_v2["ttl_s"],
                    "attempts": reg_attempts,
                }
            )
            continue

        c_reg, reg_resp, reg_attempts = _post_swap_intent_with_retries(oid, signed_tx_str, max_attempts=3)
        # Auto-heal if minepoa reports this exact payment ref was previously voided or taken (Solana durable nonce)
        if pay_chain == "solana" and c_reg in (400, 409):
            resp_low = str(reg_resp).lower()
            if "voided" in resp_low or "ref_taken" in resp_low:
                salt_cu = 200_000 + (_secrets.randbelow(50_000) + 1)
                raw_tx, ref_sig, nmeta = sol_sign_durable_transfer(
                    c_doc,
                    o["want_to"],
                    lamports,
                    slot=int(slot_assignments[i] or 0),
                    allow_recent_blockhash=allow_recent_bh,
                    compute_unit_limit=salt_cu,
                )
                signed_tx_str = base64.b64encode(raw_tx).decode("ascii")
                c_reg, reg_resp, extra_att = _post_swap_intent_with_retries(oid, signed_tx_str, max_attempts=3)
                reg_attempts += extra_att

        if c_reg not in (200, 201) or not isinstance(reg_resp, dict) or not reg_resp.get("ok"):
            err_msg = (
                str(reg_resp.get("error") or reg_resp.get("reason") or reg_resp)
                if isinstance(reg_resp, dict)
                else str(reg_resp)
            )
            results.append(
                {
                    "offer_id": oid,
                    "ok": False,
                    "http_status": c_reg,
                    "attempts": reg_attempts,
                    "error": redact_secrets(err_msg[:220]),
                }
            )
            continue

        ref_final = str(reg_resp.get("ref") or ref_sig)
        now_s = int(time.time())
        rec: Dict[str, Any] = {
            "offer_id": oid,
            "maker": o["maker"],
            "taker_wallet": alias,
            "taker_address": wallet["address"],
            "crypto_wallet": c_alias,
            "crypto_address": c_doc["address"],
            "chain": pay_chain,
            "asset": o["want_asset"],
            "poa_amount": o["poa_locked"],
            "taker_receives_poa": o["taker_receives_poa"],
            "want_amount": o["want_amount"],
            "want_to": o["want_to"],
            "expires_ts": o["expires_ts"],
            "chain_id": cid,
            "ref": ref_final,
            "signed_tx": signed_tx_str,
            "nonce_slot": nmeta.get("slot"),
            "nonce_account": nmeta.get("nonce_account"),
            "durable_nonce": bool(nmeta.get("durable_nonce")),
            "hold_s": int(reg_resp.get("hold_s") or 1800),
            "grace_s": int(reg_resp.get("grace_s") or 1800),
            "stage": "awaiting_receipt",
            "broadcast": False,
            "created_at": now_s,
            "updated_at": now_s,
            "last_receipt_poll_ts": 0,
        }
        save_sc_take(rec)
        enqueue_swap_watch(
            offer_id=oid,
            role="sc_taker",
            account_alias=alias,
            pair=f"{o['want_asset']}-{pay_chain}",
            poa_amount=o["taker_receives_poa"],
            want_summary=f"{o['want_amount']} {o['want_asset']}",
            ref=ref_final,
            last_stage="AwaitingReceipt",
        )
        if reg_resp.get("receipt_ready") is True:
            pr = poll_sc_take_receipt(rec, min_interval_s=0)
            if pr.get("status") == "receipt_ready":
                ready_now.append(rec)
        results.append(
            {
                "offer_id": oid,
                "ok": True,
                "ref": ref_final,
                "stage": rec["stage"],
                "hold_s": rec["hold_s"],
                "attempts": reg_attempts,
                "broadcast": False,
            }
        )

    ok_cnt = sum(1 for r in results if r.get("ok"))
    if ok_cnt > 0:
        q_cur = load_buy_queue()
        if q_cur and q_cur.get("active") and q_cur.get("awaiting_user_tap"):
            q_cur["awaiting_user_tap"] = False
            save_buy_queue(q_cur)
    summary_out: Dict[str, Any] = {
        "ok": ok_cnt == len(offers_info),
        "registered": ok_cnt,
        "total": len(offers_info),
        "receipt_ready_now": len(ready_now),
        "results": results,
    }
    if ok_cnt < len(offers_info):
        failed_rows = [r for r in results if not r.get("ok")]
        all_transient = bool(failed_rows) and all(int(r.get("http_status") or 0) in (0, 429, 502, 503, 504) for r in failed_rows)
        if ok_cnt == 0 and all_transient:
            # Stage 1 (0 SOL broadcast) failed transiently after 3 attempts; re-stage a fresh 15m token for 1-tap Try Again!
            retry_tok = mint_token(
                binding,
                ttl_s=900,
                allow_long_ttl=True,
                summary=f"Retry buy {format_poa_human(format_micros_to_poa(total_recv_m))} POA (receipt-first)",
            )
            _atomic_write_state(
                get_state_dir() / "pending_sc_take.json",
                {
                    "op": "sc_swap_take",
                    "wallet": alias,
                    "from_crypto": c_alias,
                    "offers": [o["offer_id"] for o in offers_info],
                    "offers_info": compact_cached_offers,
                    "allow_recent_blockhash": allow_recent_bh,
                    "confirm_token": retry_tok["confirm_token"],
                    "ready": len(offers_info),
                    "expires_at": int(retry_tok["expires_at"]),
                },
            )
            summary_out["code"] = "UPSTREAM_TIMEOUT"
            summary_out["retryable"] = True
            summary_out["retry_staged"] = True
            summary_out["error"] = f"minepoa.com timed out registering swap after 3 attempts (0 {offers_info[0]['want_asset']} spent). Tap 🔄 Try Again in a few seconds."
        else:
            failed_errs = [str(r.get("error") or f"HTTP {r.get('http_status')}") for r in failed_rows]
            summary_out["code"] = "TAKE_REGISTER_FAILED"
            summary_out["error"] = failed_errs[0] if failed_errs else "Could not register take with minepoa.com."
    print(json.dumps(summary_out, indent=2))
    if getattr(args, "notify", False) and ok_cnt > 0:
        if ready_now:
            _stage_sc_complete_pointer(ready_now)
            send_preset(
                "receipt-ready",
                text=(
                    f"⚡ Seller Receipt Ready ({len(ready_now)} buy order(s))\n"
                    f"• Verified offline! Tap ✅ Complete Swap Take to send payment & claim your POA:"
                ),
            )
        else:
            upsert_sc_takes_progress_card(increment_check=False, force_new=False, silent=False)
    return 0 if ok_cnt == len(offers_info) else 2


def cmd_sc_take_complete(args: argparse.Namespace) -> int:
    """
    Stage 2 of self-custody POA buy: re-verifies maker's release receipt offline, broadcasts
    the pre-signed payment ONCE, and submits on-ledger `swap-fill` with `proof.recv_sig`.
    """
    from poa_chain_crypto import EVM_CHAINS
    from poaswap_wallet import evm_rpc, sol_rpc

    offer_filter = (getattr(args, "offer", None) or "").strip().lower() or None
    all_takes = list_sc_takes()
    ready = [
        t for t in all_takes
        if t.get("stage") in ("receipt_ready", "broadcast_sent")
        and (not offer_filter or str(t.get("offer_id") or "").lower() == offer_filter)
    ]
    if not ready:
        print(json.dumps({"ok": False, "code": "NO_READY_TAKES", "error": "No self-custody buys have a verified seller receipt ready yet. Wait for the watcher notification or run sc-takes-status --poll."}, indent=2))
        return 2

    now_s = int(time.time())
    for t in ready:
        ok_v, v_msg = verify_swap_receipt_offline(
            receipt_msg=str(t.get("receipt_msg") or ""),
            recv_sig=str(t.get("recv_sig") or ""),
            signer=str(t.get("signer") or ""),
            expected_offer=str(t["offer_id"]),
            expected_taker=str(t["taker_address"]),
            expected_ref=str(t["ref"]),
            expected_want_to=str(t["want_to"]),
            want_chain=str(t["chain"]),
            expected_maker=t.get("maker"),
            expected_poa_amount=t.get("poa_amount"),
            expected_want_amount=t.get("want_amount"),
            chain_id=str(t.get("chain_id") or CHAIN_ID),
        )
        if not ok_v:
            print(json.dumps({"ok": False, "code": "RECEIPT_VERIFY_FAILED", "offer_id": t["offer_id"], "error": v_msg}, indent=2))
            return 2
        hold_until = int(t.get("hold_until") or 0)
        if not t.get("broadcast") and hold_until and now_s >= hold_until - 30:
            print(json.dumps({"ok": False, "code": "HOLD_EXPIRED", "offer_id": t["offer_id"], "error": "Seller receipt hold window expired — refusing to broadcast payment (0 funds spent)."}, indent=2))
            return 2

    items = [
        {
            "offer_id": t["offer_id"],
            "ref": t["ref"],
            "recv_sig": t["recv_sig"],
            "want_to": t["want_to"],
            "want_amount": t["want_amount"],
            "signed_tx_sha256": hashlib.sha256(str(t.get("signed_tx") or "").encode("utf-8")).hexdigest(),
        }
        for t in ready
    ]
    binding = canonical_binding(
        op="sc_take_complete",
        wallet_alias=str(ready[0].get("taker_wallet") or "default"),
        actor=str(ready[0].get("taker_address") or ""),
        target=f"{len(ready)}take(s)",
        amount_micros=sum(parse_poa_to_micros(str(t.get("poa_amount") or "0"), allow_zero=True) for t in ready),
        params={"items": items},
    )

    if args.dry_run or not args.confirm:
        tok = _stage_sc_complete_pointer(ready, ttl_s=1800)
        print(json.dumps({"ok": True, "dry_run": True, "ready": len(ready), "offers": [t["offer_id"] for t in ready], "confirm_token": tok["confirm_token"]}, indent=2))
        if getattr(args, "notify", False):
            lines = [f"⚡ Ready to Complete {len(ready)} POA Buy(s) (Receipt Verified ✓)"]
            for t in ready:
                lines.append(f"• {short_id(t['offer_id'], 6, 4)}: Pay {t['want_amount']} {t['asset']} -> Receive {format_poa_human(t['taker_receives_poa'])} POA ({t['taker_wallet']})")
            lines.append("\nTap ✅ Complete Swap Take to broadcast payment & claim POA:")
            send_preset("receipt-ready", text="\n".join(lines))
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_sc_complete.json").unlink(missing_ok=True)
    except Exception:
        pass

    results: List[Dict[str, Any]] = []
    ok_cnt = 0
    for t in ready:
        oid = str(t["offer_id"])
        ch = str(t["chain"])
        ext_sig = str(t.get("ext_tx_sig") or t.get("ref") or "")
        ext_url = ""
        # 1. Broadcast pre-signed payment ONCE (skip if already broadcast on an earlier fill retry)
        if not t.get("broadcast"):
            if ch == "solana":
                sent = sol_rpc("sendTransaction", [str(t["signed_tx"]), {"encoding": "base64", "skipPreflight": False, "preflightCommitment": "confirmed"}])
                ext_sig = str(sent)
                ext_url = f"https://solscan.io/tx/{ext_sig}"
            else:
                sent = evm_rpc(ch, "eth_sendRawTransaction", [str(t["signed_tx"])])
                ext_sig = str(sent)
                ext_url = EVM_CHAINS[ch]["explorer"] + ext_sig
            t["broadcast"] = True
            t["ext_tx_sig"] = ext_sig
            t["ext_explorer_url"] = ext_url
            t["stage"] = "broadcast_sent"
            save_sc_take(t)
            if ch == "solana":
                for _ in range(10):
                    time.sleep(2.0)
                    try:
                        st = (sol_rpc("getSignatureStatuses", [[ext_sig], {"searchTransactionHistory": True}]) or {}).get("value") or []
                        if st and isinstance(st[0], dict) and st[0].get("confirmationStatus") in ("confirmed", "finalized"):
                            break
                    except Exception:
                        break
        else:
            ext_url = str(t.get("ext_explorer_url") or (f"https://solscan.io/tx/{ext_sig}" if ch == "solana" else ""))

        # 2. Submit on-ledger swap-fill with verified proof.recv_sig
        w_alias, wallet = load_wallet(t.get("taker_wallet"))
        nonce, ts, parents = resolve_tx_params(wallet["address"])
        res_f, _, fill_txid, used_n = sign_and_submit_with_nonce_heal(
            lambda n, tm, ps, _t=t: sign_swap_fill_tx(
                wallet["privkey"],
                offer_id=_t["offer_id"],
                chain=_t["chain"],
                ref=_t["ref"],
                recv_sig=_t["recv_sig"],
                nonce=n,
                ts=tm,
                parents=ps,
                chain_id=str(_t.get("chain_id") or CHAIN_ID),
            ),
            from_address=wallet["address"],
            wallet_alias=w_alias,
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
        )
        fill_ok = res_f.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN)
        if fill_ok:
            t["fill_txid"] = fill_txid
            t["stage"] = "fill_submitted"
            save_sc_take(t)
            enqueue_tx_watch(
                txid=fill_txid,
                from_addr=wallet["address"],
                to_addr=oid,
                amount_poa=str(t.get("taker_receives_poa") or "0.000000"),
                memo="swap-fill",
                wallet_alias=w_alias,
                nonce=used_n,
                initial_state=res_f["state"],
                tx_type="swap-fill",
            )
            ok_cnt += 1
        results.append(
            {
                "offer_id": oid,
                "ok": fill_ok,
                "ext_tx_sig": ext_sig,
                "ext_explorer_url": ext_url,
                "fill_txid": fill_txid if fill_ok else None,
                "fill_state": res_f.get("state"),
            }
        )

    print(json.dumps({"ok": ok_cnt == len(ready), "completed": ok_cnt, "total": len(ready), "results": results}, indent=2))
    if getattr(args, "notify", False) and ok_cnt > 0:
        upsert_sc_takes_progress_card(increment_check=False, silent=True)
        first_url = next((r.get("ext_explorer_url") for r in results if r.get("ext_explorer_url")), "")
        tot_poa = format_micros_to_poa(sum(parse_poa_to_micros(str(t.get("taker_receives_poa") or "0"), allow_zero=True) for t in ready))
        notify_process_completed(
            f"Bought {format_poa_human(tot_poa)} POA ({ok_cnt}/{len(ready)} fill(s))",
            summary=f"Delivered to {ready[0].get('taker_wallet')} · payment & fill submitted",
            receipt=first_url,
            preset="swaps",
        )
    if ok_cnt > 0:
        try:
            maybe_prompt_next_buy_wave(
                completed_delta=ok_cnt,
                notify=bool(getattr(args, "notify", False)),
                force_stage=True,
            )
        except Exception:
            pass
    return 0 if ok_cnt == len(ready) else 2


def cmd_sc_takes_status(args: argparse.Namespace) -> int:
    """List self-custody POA buys and optionally poll awaiting_receipt takes (>= 10s limit)."""
    takes = list_sc_takes()
    newly_ready: List[Dict[str, Any]] = []
    polled_any = False
    if getattr(args, "poll", False):
        for t in takes:
            if t.get("stage") == "awaiting_receipt":
                pr = poll_sc_take_receipt(t, min_interval_s=10)
                if pr.get("status") != "throttled":
                    polled_any = True
                if pr.get("status") == "receipt_ready":
                    newly_ready.append(t)
        if getattr(args, "notify", False):
            upsert_sc_takes_progress_card(increment_check=polled_any, silent=True)
        if newly_ready and getattr(args, "notify", False):
            _stage_sc_complete_pointer(newly_ready)
            send_preset("receipt-ready", text=f"⚡ {len(newly_ready)} Seller Receipt(s) Verified!\n• Tap ✅ Complete Swap Take to pay & claim your POA:")

    if getattr(args, "all_fills", False):
        text, _ = render_all_fills_card(takes)
        print(text)
        return 0
    if getattr(args, "card", False):
        text, _, _ = render_sc_takes_progress_card(takes, buy_queue=load_buy_queue())
        print(text)
        return 0
    clean = [
        {k: t.get(k) for k in ("offer_id", "stage", "taker_wallet", "taker_receives_poa", "want_amount", "asset", "nonce_slot", "broadcast", "hold_s", "created_at", "last_receipt_poll_ts", "fill_txid", "ext_explorer_url") if t.get(k) is not None}
        for t in takes
    ]
    print(json.dumps({"ok": True, "count": len(clean), "newly_ready": len(newly_ready), "takes": clean}, separators=(",", ":")))
    return 0


def maybe_prompt_next_buy_wave(
    *,
    completed_delta: int = 0,
    notify: bool = True,
    force_stage: bool = False,
    min_prompt_interval_s: int = 180,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Advance the persistent multi-wave buy queue (`buy_queue.json`).
    NEVER executes unapproved spends — only stages the next dry-run wave + inline Approve Swap button
    whenever active open takes < 2 and no unexpired approval is already waiting.
    """
    import contextlib
    import io as _io

    q = load_buy_queue(state_dir)
    if not q or not q.get("active"):
        return {"active": False, "staged": False}

    now_s = int(time.time())
    if completed_delta > 0:
        q["completed_fills"] = int(q.get("completed_fills") or 0) + int(completed_delta)
        q["awaiting_user_tap"] = False
        save_buy_queue(q, state_dir)

    tgt = max(1, int(q.get("target_fills") or 1))
    done = int(q.get("completed_fills") or 0)
    if done >= tgt:
        q["active"] = False
        q["awaiting_user_tap"] = False
        q["completed_at"] = now_s
        save_buy_queue(q, state_dir)
        if notify:
            send_inline(
                f"🎉 Multi-Wave Buy Queue Complete! ({done}/{tgt} POA buys filled)\n"
                f"• Pair: {q.get('pair', 'SOL-solana')} · Wallet: {q.get('wallet') or 'default'}\n"
                f"• Queue automatically stopped.",
                [[{"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}, {"text": "💳 Wallet Balances", "callback_data": "psw:balances"}]],
            )
        return {"active": False, "completed": True, "completed_fills": done, "target_fills": tgt}

    takes = list_sc_takes(state_dir)
    want_wallet = q.get("wallet")
    active_takes = [
        t for t in takes
        if t.get("stage") in ("awaiting_receipt", "receipt_ready", "broadcast_sent")
        and (not want_wallet or t.get("taker_wallet") == want_wallet)
    ]
    free_slots = max(0, 2 - len(active_takes))
    if free_slots <= 0:
        return {"active": True, "staged": False, "reason": "slots_full", "open_takes": len(active_takes)}

    # Never overwrite an unexpired approval already waiting on user tap
    for pending_op in ("sc_swap_take", "sc_take_complete", "sol_nonce_init"):
        if _load_active_pending_batches(op=pending_op):
            return {"active": True, "staged": False, "reason": "pending_approval_exists", "pending_op": pending_op}

    # Never spam duplicate wave cards when a wave was already sent and untouched;
    # stale waves (>=15m old) surface ONE recovery card via poaswap_watch/poaswap_status
    # and wait for explicit user tap (`psw:restage_wave` / force_stage=True).
    if not force_stage and q.get("awaiting_user_tap"):
        return {"active": True, "staged": False, "reason": "awaiting_user_tap"}

    last_prompt = int(q.get("last_prompt_at") or 0)
    if not force_stage and last_prompt and (now_s - last_prompt) < int(min_prompt_interval_s):
        return {"active": True, "staged": False, "reason": "cooldown", "wait_s": int(min_prompt_interval_s) - (now_s - last_prompt)}

    remaining = max(1, tgt - done)
    wave_size = max(1, min(2, int(q.get("wave_size") or 1)))
    want_cnt = max(1, min(wave_size, free_slots, remaining))
    next_wave_num = int(q.get("waves_staged") or 0) + 1
    excl_list = q.get("exclude_makers") or []
    ns = argparse.Namespace(
        offer=None,
        auto=True,
        pair=str(q.get("pair") or "SOL-solana"),
        count=want_cnt,
        max_price=q.get("max_price"),
        wallet=want_wallet,
        from_crypto=q.get("from_crypto"),
        nonce_slot=None,
        allow_recent_blockhash=False,
        cheapest_only=not bool(q.get("prefer_fast_makers", True)),
        exclude_maker=",".join(str(x) for x in excl_list if x) or None,
        include_voided_makers=False,
        skip_afk=bool(q.get("skip_afk", False)),
        wave_context=f"Wave #{next_wave_num} · {done}/{tgt} filled",
        dry_run=True,
        confirm=None,
        notify=notify,
    )
    buf = _io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            rc = cmd_sc_swap_take(ns)
    except Exception as exc:
        q["last_prompt_at"] = now_s
        save_buy_queue(q, state_dir)
        return {"active": True, "staged": False, "code": "TRANSIENT_ERROR", "error": redact_secrets(str(exc)[:220])}
    parsed: Dict[str, Any] = {}
    try:
        parsed = json.loads(buf.getvalue()) if buf.getvalue().strip() else {}
    except Exception:
        parsed = {}

    q["last_prompt_at"] = now_s
    if rc == 0:
        q["waves_staged"] = next_wave_num
        q["awaiting_user_tap"] = True
        save_buy_queue(q, state_dir)
        return {"active": True, "staged": True, "wave": next_wave_num, "count": want_cnt, "offers": [o.get("offer_id") for o in (parsed.get("offers") or [])]}

    code = str(parsed.get("code") or "STAGE_FAILED")
    if code in ("INSUFFICIENT_SOL", "INSUFFICIENT_ETH"):
        q["active"] = False
        q["stopped_reason"] = code
        save_buy_queue(q, state_dir)
        if notify:
            send_inline(
                f"⏹️ Wave Queue Paused ({code})\n• {parsed.get('error') or 'Insufficient vault balance for next wave.'}",
                [[{"text": "💳 Wallet Balances", "callback_data": "psw:balances"}]],
            )
        return {"active": False, "staged": False, "code": code, "error": parsed.get("error")}

    save_buy_queue(q, state_dir)
    return {"active": True, "staged": False, "code": code, "error": parsed.get("error")}


def cmd_sc_buy_queue(args: argparse.Namespace) -> int:
    """Manage the persistent multi-wave POA buy queue (`--pick-price`, `--start`, `--status`, `--stop`)."""
    if getattr(args, "pick_price", False):
        tgt = max(1, min(50, int(getattr(args, "target_fills", 8) or 8)))
        pair = str(getattr(args, "pair", "SOL-solana") or "SOL-solana")
        txt, rows = render_wave_price_picker(target_fills=tgt, pair=pair)
        print(txt)
        if getattr(args, "notify", False):
            send_inline(txt, rows)
        return 0

    if getattr(args, "stop", False):
        q = load_buy_queue() or {}
        q["active"] = False
        q["stopped_at"] = int(time.time())
        save_buy_queue(q)
        out = {"ok": True, "active": False, "completed_fills": int(q.get("completed_fills") or 0), "target_fills": int(q.get("target_fills") or 0)}
        print(json.dumps(out, indent=2))
        if getattr(args, "notify", False):
            send_inline(
                f"⏹️ Multi-Wave Buy Queue Stopped ({out['completed_fills']}/{out['target_fills']} filled).\n"
                f"• Any already-open buys stay tracked; no new waves will auto-stage.",
                [[{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}]],
            )
        return 0

    if getattr(args, "start", False):
        tgt = max(1, min(50, int(getattr(args, "target_fills", 8) or 8)))
        wsize = max(1, min(2, int(getattr(args, "wave_size", 1) or 1)))
        pair = str(getattr(args, "pair", "SOL-solana") or "SOL-solana")
        max_px = float(args.max_price) if getattr(args, "max_price", None) is not None else None
        excl_raw = str(getattr(args, "exclude_maker", None) or "")
        excl_makers = [x.strip() for x in excl_raw.split(",") if x.strip()]
        now_s = int(time.time())
        q_doc: Dict[str, Any] = {
            "active": True,
            "target_fills": tgt,
            "completed_fills": 0,
            "pair": pair,
            "max_price": max_px,
            "wallet": getattr(args, "wallet", None),
            "from_crypto": getattr(args, "from_crypto", None),
            "wave_size": wsize,
            "prefer_fast_makers": not bool(getattr(args, "cheapest_only", False)),
            "skip_afk": bool(getattr(args, "skip_afk", False)),
            "exclude_makers": excl_makers,
            "last_prompt_at": 0,
            "waves_staged": 0,
            "awaiting_user_tap": False,
            "created_at": now_s,
            "updated_at": now_s,
        }
        save_buy_queue(q_doc)
        stage_res = maybe_prompt_next_buy_wave(completed_delta=0, notify=bool(getattr(args, "notify", False)), force_stage=True)
        if getattr(args, "notify", False) and not stage_res.get("staged"):
            card_txt, card_rows = render_buy_queue_card(load_buy_queue(), list_sc_takes())
            send_inline(card_txt, card_rows)
        print(json.dumps({"ok": True, "queue": load_buy_queue(), "stage": stage_res}, indent=2))
        return 0

    # Default: --status
    q = load_buy_queue()
    takes = list_sc_takes()
    if getattr(args, "card", False):
        txt, rows = render_buy_queue_card(q, takes)
        print(txt)
        if getattr(args, "notify", False):
            send_inline(txt, rows)
        return 0
    print(json.dumps({"ok": True, "queue": q or {"active": False}}, indent=2))
    return 0


def cmd_confirm_pending(args: argparse.Namespace) -> int:
    """Execute the active staged pending op/batch without exposing raw confirm tokens in shell argv."""
    op_filter = (getattr(args, "op", None) or "").strip() or None
    matches = _load_active_pending_batches(op=op_filter)
    if not matches:
        print(json.dumps({"ok": False, "code": "NO_PENDING_BATCH", "error": "No unexpired pending action found. Re-run --dry-run --notify first."}, indent=2))
        return 2
    if len(matches) > 1 and not op_filter:
        # Prefer newest staged action only if explicitly requested; otherwise fail closed with list of ops
        ops = [str(d.get("op")) for _, d in matches]
        print(json.dumps({"ok": False, "code": "AMBIGUOUS_PENDING_BATCH", "ops": ops, "error": "Multiple pending actions active; pass --op <op>."}, indent=2))
        return 2
    _, doc = matches[-1]
    op = str(doc.get("op") or "")
    delay_s = float(getattr(args, "delay", 0.5) or 0.5)
    notify = bool(getattr(args, "notify", False))
    if op == "sc_cancels_batch":
        return cmd_sc_cancels_batch(
            argparse.Namespace(
                plan_file=doc.get("plan_file"),
                auto_expired=False,
                wallets=None,
                state_file=doc.get("state_file"),
                workers=3,
                delay=delay_s,
                allow_partial=False,
                offline_verify=False,
                dry_run=False,
                confirm=None,
                confirm_pending=True,
                notify=notify,
            )
        )
    if op == "sc_offers_batch":
        return cmd_sc_offers_batch(
            argparse.Namespace(
                plan_file=doc["plan_file"],
                max_poa=doc["max_poa"],
                ttl=86400,
                state_file=doc.get("state_file"),
                workers=3,
                delay=delay_s,
                dry_run=False,
                confirm=doc["confirm_token"],
                confirm_pending=False,
                notify=notify,
            )
        )
    if op == "sc_chains_batch":
        return cmd_sc_chains_batch(
            argparse.Namespace(
                plan_file=doc["plan_file"],
                state_file=doc.get("state_file"),
                workers=3,
                delay=delay_s,
                allow_partial=False,
                dry_run=False,
                confirm=doc["confirm_token"],
                confirm_pending=False,
                notify=notify,
            )
        )
    if op == "sc_swap_take":
        return cmd_sc_swap_take(
            argparse.Namespace(
                offer=",".join(doc.get("offers") or []),
                cached_offers=doc.get("offers_info") or [],
                auto=False,
                pair="SOL-solana",
                count=len(doc.get("offers") or [1]),
                max_price=None,
                wallet=doc.get("wallet"),
                from_crypto=doc.get("from_crypto"),
                nonce_slot=None,
                allow_recent_blockhash=bool(doc.get("allow_recent_blockhash", False)),
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    if op == "sc_take_complete":
        offers = doc.get("offers") or []
        return cmd_sc_take_complete(
            argparse.Namespace(
                offer=offers[0] if len(offers) == 1 else None,
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    if op == "sol_nonce_init":
        from poaswap_wallet import cmd_nonce_init
        return cmd_nonce_init(
            argparse.Namespace(
                alias=doc.get("alias"),
                slot=int(doc.get("slot") or 0),
                slots=int(doc.get("slots") or 2),
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    if op == "sol_transfer":
        from poaswap_wallet import cmd_send_sol
        return cmd_send_sol(
            argparse.Namespace(
                from_alias=doc.get("from_alias"),
                to=doc["to"],
                amount=str(doc["amount"]),
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    if op == "sc_swap_offer":
        return cmd_sc_offer_create(
            argparse.Namespace(
                wallet=doc.get("wallet"),
                amount=doc["amount"],
                chain=doc["chain"],
                asset=doc["asset"],
                want_amount=doc["want_amount"],
                to=doc.get("to"),
                ttl=int(doc.get("ttl") or 86400),
                memo=str(doc.get("memo") or ""),
                version=str(doc.get("version") or "auto"),
                nonce=None,
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    if op == "sc_chains_update":
        return cmd_sc_chains_update(
            argparse.Namespace(
                wallet=doc.get("wallet"),
                crypto_wallet=None,
                chain=None,
                chains_json=doc.get("chains_json"),
                proofs_json=doc.get("proofs_json"),
                allow_unverified=bool(doc.get("allow_unverified", False)),
                nonce=None,
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    if op == "poaswap_intent_post":
        return cmd_intent_post(
            argparse.Namespace(
                wallet=doc.get("wallet"),
                pair=doc["pair"],
                size=str(doc["size"]),
                max_price=str(doc["max_price"]),
                ttl=int(doc.get("ttl") or 21600),
                dry_run=False,
                confirm=doc["confirm_token"],
                notify=notify,
            )
        )
    print(json.dumps({"ok": False, "code": "UNSUPPORTED_PENDING_OP", "op": op}, indent=2))
    return 2


# ── Signed POASwap.io RFQ Buy Intents ────────────────────────────────────────


def cmd_intent_post(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.wallet)
    c_dr, draft = rest_get(
        "/intents/draft",
        {"agent": wallet["address"], "pair": args.pair, "size": args.size, "max_price": args.max_price, "ttl": args.ttl},
    )
    if c_dr != 200 or not isinstance(draft, dict) or not draft.get("body"):
        print(json.dumps({"ok": False, "http_status": c_dr, "error": draft}, indent=2))
        return 2

    binding = canonical_binding(
        op="poaswap_intent_post",
        wallet_alias=alias,
        actor=wallet["address"],
        target=args.pair,
        amount_micros=parse_poa_to_micros(str(args.size), allow_zero=False),
        params={"pair": args.pair, "max_price": str(args.max_price), "ttl": int(args.ttl)},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Post buy intent {args.size} POA on {args.pair} <= {args.max_price}/1M")
        now_i = int(time.time())
        _atomic_write_state(
            get_state_dir() / "pending_intent_post.json",
            {
                "op": "poaswap_intent_post",
                "wallet": alias,
                "pair": args.pair,
                "size": str(args.size),
                "max_price": str(args.max_price),
                "ttl": int(args.ttl),
                "summary": f"Buy intent {format_poa_human(args.size)} POA on {args.pair} <= {args.max_price}",
                "confirm_token": tok["confirm_token"],
                "ready": 1,
                "created_at": now_i,
                "expires_at": int(tok["expires_at"]),
            },
        )
        intent_out: Dict[str, Any] = {
            "ok": True,
            "dry_run": True,
            "wallet": alias,
            "address": wallet["address"],
            "draft_preview": draft["body"],
            "confirm_token": tok["confirm_token"],
        }
        if args.notify:
            tg_i = send_preset(
                "confirm-key",
                text=(
                    f"📣 Post Signed Buy Intent (RFQ)\n"
                    f"• Receive into: {alias}\n"
                    f"• Size: {format_poa_human(args.size)} POA on {args.pair}\n"
                    f"• Max Price: {args.max_price} / 1M POA · TTL {args.ttl}s (0 funds locked until a seller matches)\n\n"
                    f"Tap 🔑 Approve Key Action to publish:"
                ),
            )
            intent_out["telegram_sent"] = bool((tg_i or {}).get("ok"))
            if not intent_out["telegram_sent"]:
                intent_out["telegram_error"] = redact_secrets(str((tg_i or {}).get("error") or (tg_i or {}).get("reason") or "Telegram send failed")[:200])
        print(json.dumps(intent_out, indent=2))
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_intent_post.json").unlink(missing_ok=True)
    except Exception:
        pass

    signed = sign_poaswap_intent(wallet["privkey"], draft["body"], expected_canonical=draft.get("canonical"))
    action_id = draft.get("action_id")
    post_body: Dict[str, Any] = {"body": signed["body"], "sig": signed["sig"]}
    if action_id:
        post_body["confirm"] = action_id
    c_p, resp = rest_post("/intents", post_body)
    if c_p == 200 and isinstance(resp, dict) and resp.get("dry_run") and resp.get("action_id"):
        post_body["confirm"] = resp["action_id"]
        c_p, resp = rest_post("/intents", post_body)
    print(json.dumps({"ok": c_p in (200, 201), "http_status": c_p, "result": resp}, indent=2))
    if args.notify and c_p in (200, 201):
        notify_process_completed("Posted Buy Intent", summary=f"{format_poa_human(args.size)} POA on {args.pair} <= {args.max_price}/1M")
    return 0 if c_p in (200, 201) else 2


def cmd_intent_cancel(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.wallet)
    c_dr, draft = rest_get("/intents/cancel-draft", {"agent": wallet["address"], "id": args.intent_id})
    if c_dr != 200 or not isinstance(draft, dict) or not draft.get("body"):
        print(json.dumps({"ok": False, "http_status": c_dr, "error": draft}, indent=2))
        return 2
    binding = canonical_binding(op="poaswap_intent_cancel", wallet_alias=alias, actor=wallet["address"], target=args.intent_id)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Cancel buy intent {args.intent_id}")
        print(json.dumps({"ok": True, "dry_run": True, "wallet": alias, "intent_id": args.intent_id, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"🧹 Cancel Buy Intent {short_id(args.intent_id, 8, 4)} ({alias})")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    signed = sign_poaswap_intent(wallet["privkey"], draft["body"], expected_canonical=draft.get("canonical"))
    post_body: Dict[str, Any] = {"body": signed["body"], "sig": signed["sig"]}
    if draft.get("action_id"):
        post_body["confirm"] = draft["action_id"]
    c_p, resp = rest_post("/intents/cancel", post_body)
    if c_p == 200 and isinstance(resp, dict) and resp.get("dry_run") and resp.get("action_id"):
        post_body["confirm"] = resp["action_id"]
        c_p, resp = rest_post("/intents/cancel", post_body)
    print(json.dumps({"ok": c_p in (200, 201), "http_status": c_p, "result": resp}, indent=2))
    return 0 if c_p in (200, 201) else 2


# ── Emblem Vault Direct Signer (poaswap.io/start/guide#withdraw-sol) ─────────


def _compact_u16(n: int) -> bytes:
    out = bytearray()
    rem = int(n)
    while True:
        elem = rem & 0x7F
        rem >>= 7
        if rem == 0:
            out.append(elem)
            break
        out.append(elem | 0x80)
    return bytes(out)


def build_unsigned_sol_v0_transfer(from_pubkey_b58: str, to_pubkey_b58: str, lamports: int, recent_blockhash_b58: str) -> Tuple[bytes, bytes]:
    """
    Build an exact Solana v0 VersionedTransaction with 1 SystemProgram.transfer instruction
    and 64 zero signature bytes, returning `(tx_bytes, message_bytes)`.
    """
    if lamports <= 0:
        raise ValueError("lamports must be positive integer")
    from_pk = b58decode(from_pubkey_b58, expected_len=32)
    to_pk = b58decode(to_pubkey_b58, expected_len=32)
    bh = b58decode(recent_blockhash_b58, expected_len=32)
    if from_pk == to_pk:
        raise ValueError("Source and destination Solana addresses must differ")

    # v0 message prefix (0x80), header: 1 req sig, 0 ro signed, 1 ro unsigned (SystemProgram)
    # account keys: [from_pk (signer, writable), to_pk (writable), SYSTEM_PROGRAM_ID (readonly)]
    ix_data = struct.pack("<IQ", 2, int(lamports))  # SystemInstruction::Transfer = 2
    message = b"".join(
        [
            bytes([0x80]),  # v0 version prefix
            bytes([1, 0, 1]),  # MessageHeader
            _compact_u16(3),
            from_pk,
            to_pk,
            SYSTEM_PROGRAM_ID,
            bh,
            _compact_u16(1),  # 1 instruction
            bytes([2]),  # program_id_index = 2 (SystemProgram)
            _compact_u16(2),
            bytes([0, 1]),  # accounts: [from=0, to=1]
            _compact_u16(len(ix_data)),
            ix_data,
            _compact_u16(0),  # 0 address table lookups
        ]
    )
    tx_bytes = _compact_u16(1) + (b"\x00" * 64) + message
    return tx_bytes, message


def _emblem_verify_and_info(api_key: str) -> Dict[str, Any]:
    """Authenticate to auth.emblemvault.ai with memory-only JWT (NEVER logged/saved) & fetch vault/info."""
    c1, r1, _ = http_request_json(
        "POST",
        EMBLEM_AUTH_URL,
        body={"appId": EMBLEM_POA_APP_ID, "password": api_key},
        timeout=15.0,
    )
    jwt = ((r1.get("session") or {}).get("authToken") if isinstance(r1, dict) else None) or (r1.get("authToken") if isinstance(r1, dict) else None)
    if c1 != 200 or not jwt:
        raise RuntimeError(f"Emblem auth failed (HTTP {c1})")
    c2, r2, _ = http_request_json(
        "POST",
        f"{EMBLEM_API_BASE}/vault/info",
        headers={"Authorization": f"Bearer {jwt}"},
        body={},
        timeout=15.0,
    )
    if c2 != 200 or not isinstance(r2, dict):
        raise RuntimeError(f"Emblem vault/info failed (HTTP {c2})")
    return {"jwt": str(jwt), "info": r2}


def _solana_rpc(method: str, params: List[Any]) -> Any:
    c, r, _ = http_request_json(
        "POST",
        SOLANA_RPC_URL,
        body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        timeout=15.0,
    )
    if c != 200 or not isinstance(r, dict) or "error" in r:
        raise RuntimeError(f"Solana RPC {method} error (HTTP {c}): {redact_secrets(str(r)[:200])}")
    return r.get("result")


def cmd_emblem_info(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.account)
    sess = _emblem_verify_and_info(doc["api_key"])
    info = sess["info"]
    sol_addr = info.get("address") or info.get("solanaAddress")
    vault_id = info.get("vaultId") or info.get("id")
    poa_addr = doc.get("address") or ""
    link_match = None
    if poa_addr:
        cl, rl, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/links/{poa_addr}", timeout=10.0)
        if cl == 200 and isinstance(rl, dict):
            linked_sol = rl.get("chain_addr") or rl.get("solana") or (rl.get("chains") or {}).get("solana")
            link_match = bool(linked_sol and sol_addr and str(linked_sol) == str(sol_addr))
    sol_lamports = None
    if sol_addr:
        try:
            sol_lamports = (_solana_rpc("getBalance", [sol_addr]) or {}).get("value")
        except Exception:
            pass
    print(
        json.dumps(
            {
                "ok": True,
                "account": alias,
                "vault_id": vault_id,
                "solana_address": sol_addr,
                "evm_address": info.get("evmAddress") or info.get("ethereumAddress"),
                "minepoa_link_verified": link_match,
                "sol_lamports": sol_lamports,
                "sol_balance": round(sol_lamports / 1e9, 9) if isinstance(sol_lamports, int) else None,
            },
            indent=2,
        )
    )
    return 0


def cmd_emblem_withdraw_sol(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.account)
    lamports = int(args.lamports)
    dest = args.to.strip()
    b58decode(dest, expected_len=32)  # fail closed on invalid Solana pubkey

    sess = _emblem_verify_and_info(doc["api_key"])
    info = sess["info"]
    sol_addr = str(info.get("address") or info.get("solanaAddress") or "")
    vault_id = str(info.get("vaultId") or info.get("id") or "")
    if not sol_addr or not vault_id:
        raise RuntimeError("Emblem vault/info did not return Solana address and vaultId.")

    # Mandatory address verification against minepoa /api/links/<poa1>
    poa_addr = doc.get("address") or ""
    if not poa_addr:
        raise RuntimeError("Hosted account has no stored poa1 address; run `poaswap_keys.py hosted-me` first.")
    cl, rl, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/links/{poa_addr}", timeout=10.0)
    linked_sol = (rl.get("chain_addr") or rl.get("solana")) if (cl == 200 and isinstance(rl, dict)) else None
    if not linked_sol or str(linked_sol) != sol_addr:
        raise RuntimeError(
            f"VAULT_ADDRESS_MISMATCH: Emblem address ({sol_addr}) != minepoa /api/links/{poa_addr} ({linked_sol}). STOP."
        )

    bal_before = int((_solana_rpc("getBalance", [sol_addr]) or {}).get("value", 0))
    dest_before = int((_solana_rpc("getBalance", [dest]) or {}).get("value", 0))
    if bal_before < lamports + 5000:
        raise RuntimeError(f"INSUFFICIENT_SOL: Vault has {bal_before} lamports; needs {lamports} + 5000 fee reserve.")

    binding = canonical_binding(
        op="emblem_withdraw_sol",
        wallet_alias=alias,
        actor=sol_addr,
        target=dest,
        amount_micros=lamports,
        params={"vault_id": vault_id, "lamports": lamports},
    )

    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Withdraw {lamports / 1e9:.6f} SOL from Emblem vault to {short_id(dest)}")
        print(
            json.dumps(
                {
                    "ok": True,
                    "dry_run": True,
                    "account": alias,
                    "vault_id": vault_id,
                    "from_sol": sol_addr,
                    "to_sol": dest,
                    "lamports": lamports,
                    "sol_amount": f"{lamports / 1e9:.9f}".rstrip("0").rstrip("."),
                    "vault_balance_before": bal_before,
                    "dest_balance_before": dest_before,
                    "minepoa_link_verified": True,
                    "confirm_token": tok["confirm_token"],
                },
                indent=2,
            )
        )
        if args.notify:
            send_preset("confirm-spend", text=f"💸 Withdraw Emblem SOL (Dry Run)\n• From: {short_id(sol_addr, 8, 5)} (verified link)\n• To: {short_id(dest, 8, 5)}\n• Amount: {lamports / 1e9:.6f} SOL ({lamports:,} lamports)\n• Vault Balance: {bal_before / 1e9:.6f} SOL")
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    bh_res = _solana_rpc("getLatestBlockhash", [{"commitment": "finalized"}])
    blockhash = (bh_res.get("value") or {}).get("blockhash")
    unsigned_tx, expected_msg = build_unsigned_sol_v0_transfer(sol_addr, dest, lamports, blockhash)
    unsigned_b64 = base64.b64encode(unsigned_tx).decode("ascii")

    c_sg, r_sg, _ = http_request_json(
        "POST",
        f"{EMBLEM_API_BASE}/sign-solana-transaction",
        headers={"Authorization": f"Bearer {sess['jwt']}"},
        body={"vaultId": vault_id, "transactionToSign": unsigned_b64, "broadcast": False, "versionedTransaction": True},
        timeout=20.0,
    )
    if c_sg != 200 or not isinstance(r_sg, dict):
        raise RuntimeError(f"Emblem sign-solana-transaction failed (HTTP {c_sg})")
    signed_b64 = (
        (r_sg.get("signedTransaction") or {}).get("serializedSignedTransaction")
        if isinstance(r_sg.get("signedTransaction"), dict)
        else None
    ) or r_sg.get("serializedSignedTransaction")
    if not signed_b64:
        raise RuntimeError("Emblem signer did not return serializedSignedTransaction")

    signed_bytes = base64.b64decode(signed_b64)
    # Verify exact signed message bytes equal what we built (byte-for-byte after 1-byte sig count + 64-byte sig!)
    if len(signed_bytes) != len(unsigned_tx) or signed_bytes[65:] != expected_msg:
        raise RuntimeError("SIGNED_MESSAGE_MISMATCH: Emblem returned modified transaction bytes! Broadcast aborted.")

    tx_sig = _solana_rpc("sendTransaction", [signed_b64, {"encoding": "base64"}])
    # Poll signature status briefly (non-infinite, up to 30s)
    final_status = "submitted"
    for _ in range(10):
        time.sleep(3)
        st_res = _solana_rpc("getSignatureStatuses", [[tx_sig], {"searchTransactionHistory": True}])
        val = (st_res.get("value") or [None])[0]
        if isinstance(val, dict):
            if val.get("err"):
                final_status = f"error:{val['err']}"
                break
            if val.get("confirmationStatus") in ("confirmed", "finalized"):
                final_status = str(val["confirmationStatus"])
                break

    bal_after = int((_solana_rpc("getBalance", [sol_addr]) or {}).get("value", 0))
    dest_after = int((_solana_rpc("getBalance", [dest]) or {}).get("value", 0))
    out = {
        "ok": final_status in ("confirmed", "finalized", "submitted"),
        "signature": tx_sig,
        "solscan_url": f"https://solscan.io/tx/{tx_sig}",
        "confirmation_status": final_status,
        "lamports_sent": lamports,
        "vault_before": bal_before,
        "vault_after": bal_after,
        "dest_before": dest_before,
        "dest_after": dest_after,
        "dest_delta": dest_after - dest_before,
    }
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed("Emblem SOL Withdrawal", summary=f"{lamports / 1e9:.6f} SOL ({final_status})", receipt=f"https://solscan.io/tx/{tx_sig}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Swap Execution & Emblem Direct Signer")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_oc = sub.add_parser("offer-create", help="Post hosted POA sell offer on minepoa.com")
    p_oc.add_argument("--account", default=None)
    p_oc.add_argument("--amount", required=True)
    p_oc.add_argument("--chain", required=True, choices=["solana", "ethereum", "base"])
    p_oc.add_argument("--asset", required=True)
    p_oc.add_argument("--want-amount", required=True)
    p_oc.add_argument("--to", default=None)
    p_oc.add_argument("--ttl", type=int, default=3600)
    p_oc.add_argument("--memo", default="")
    p_oc.add_argument("--version", choices=["auto", "1", "2"], default="auto", help="Swap offer version (auto prefers v2 attested for SOL/ETH)")
    p_oc.add_argument("--idem", default=None)
    p_oc.add_argument("--dry-run", action="store_true")
    p_oc.add_argument("--confirm", default=None)
    p_oc.add_argument("--notify", action="store_true")

    p_ox = sub.add_parser("offer-cancel", help="Cancel expired hosted sell offer for full POA refund")
    p_ox.add_argument("--account", default=None)
    p_ox.add_argument("--offer", required=True)
    p_ox.add_argument("--idem", default=None)
    p_ox.add_argument("--dry-run", action="store_true")
    p_ox.add_argument("--confirm", default=None)
    p_ox.add_argument("--notify", action="store_true")

    p_tk = sub.add_parser("swap-take", help="Buy POA via one-call vault receipt-before-broadcast flow")
    p_tk.add_argument("--account", default=None)
    p_tk.add_argument("--offer", required=True)
    p_tk.add_argument("--resume-receipt", action="store_true")
    p_tk.add_argument("--idem", default=None)
    p_tk.add_argument("--dry-run", action="store_true")
    p_tk.add_argument("--confirm", default=None)
    p_tk.add_argument("--notify", action="store_true")

    p_pr = sub.add_parser("pending-receipts", help="Maker check-in to sign pending swap release receipts")
    p_pr.add_argument("--account", default=None)

    p_sr = sub.add_parser("swap-receipt", help="Check whether seller has signed release receipt for a take")
    p_sr.add_argument("--account", default=None)
    p_sr.add_argument("--offer", required=True)
    p_sr.add_argument("--ref", required=True)

    p_sco = sub.add_parser("sc-offer-create", help="Self-custody on-ledger swap-offer tx")
    p_sco.add_argument("--wallet", default=None)
    p_sco.add_argument("--amount", required=True)
    p_sco.add_argument("--chain", required=True, choices=["solana", "ethereum", "base"])
    p_sco.add_argument("--asset", required=True)
    p_sco.add_argument("--want-amount", required=True)
    p_sco.add_argument("--to", default=None)
    p_sco.add_argument("--ttl", type=int, default=3600)
    p_sco.add_argument("--memo", default="")
    p_sco.add_argument("--version", choices=["auto", "1", "2"], default="auto", help="Swap offer version (auto uses v2 attested for native SOL/ETH)")
    p_sco.add_argument("--nonce", type=int, default=None, help="Optional explicit sender nonce override")
    p_sco.add_argument("--dry-run", action="store_true")
    p_sco.add_argument("--confirm", default=None)
    p_sco.add_argument("--notify", action="store_true")

    p_scx = sub.add_parser("sc-offer-cancel", help="Self-custody on-ledger swap-cancel tx")
    p_scx.add_argument("--wallet", default=None)
    p_scx.add_argument("--offer", required=True)
    p_scx.add_argument("--nonce", type=int, default=None, help="Optional explicit sender nonce override")
    p_scx.add_argument("--dry-run", action="store_true")
    p_scx.add_argument("--confirm", default=None)
    p_scx.add_argument("--notify", action="store_true")

    p_scc = sub.add_parser("sc-chains-update", help="Self-custody verified chains-update tx (auto-signs poa-owns proofs for vaulted wallets)")
    p_scc.add_argument("--wallet", default=None)
    p_scc.add_argument("--crypto-wallet", default=None, help="Vaulted Solana/EVM wallet alias to link & auto-sign poa-owns proof (e.g. sol-02)")
    p_scc.add_argument("--chain", default=None, help="Optional chain hint with --crypto-wallet (solana or evm)")
    p_scc.add_argument("--chains-json", default=None)
    p_scc.add_argument("--proofs-json", default=None)
    p_scc.add_argument("--allow-unverified", action="store_true", help="Explicitly allow chains-update without poa-owns ownership proof (breaks swap offers)")
    p_scc.add_argument("--nonce", type=int, default=None, help="Optional explicit sender nonce override")
    p_scc.add_argument("--dry-run", action="store_true")
    p_scc.add_argument("--confirm", default=None)
    p_scc.add_argument("--notify", action="store_true")

    p_scb = sub.add_parser("sc-chains-batch", help="Batch self-custody chains-update with auto poa-owns proofs (1 approval token)")
    p_scb.add_argument("--plan-file", required=True, help="JSON array or CSV: wallet,crypto_wallet[,chain]")
    p_scb.add_argument("--state-file", default=None, help="Checkpoint file so retries skip already-submitted wallets")
    p_scb.add_argument("--workers", type=int, default=4, help="Parallel dry-run workers (max 4)")
    p_scb.add_argument("--delay", type=float, default=0.5, help="Delay seconds between live wallet submits")
    p_scb.add_argument("--allow-partial", action="store_true", help="Mint confirm token even if some dry-runs failed")
    p_scb.add_argument("--dry-run", action="store_true")
    p_scb.add_argument("--confirm", default=None)
    p_scb.add_argument("--confirm-pending", action="store_true", help="Consume token from ~/.poaswap/pending_chains_batch.json")
    p_scb.add_argument("--notify", action="store_true")

    p_sob = sub.add_parser("sc-offers-batch", help="Batch self-custody swap-offer creation with --max-poa cap (1 approval token)")
    p_sob.add_argument("--plan-file", required=True, help="JSON array or CSV: wallet,amount,chain,asset,want_amount,to[,ttl][,memo]")
    p_sob.add_argument("--max-poa", required=True, help="Hard aggregate POA spend cap")
    p_sob.add_argument("--ttl", type=int, default=86400, help="Default offer TTL seconds when omitted in plan")
    p_sob.add_argument("--state-file", default=None, help="Checkpoint file so retries skip already-submitted offers")
    p_sob.add_argument("--workers", type=int, default=4, help="Parallel dry-run workers (max 4)")
    p_sob.add_argument("--delay", type=float, default=0.5, help="Delay seconds between live wallet submits")
    p_sob.add_argument("--dry-run", action="store_true")
    p_sob.add_argument("--confirm", default=None)
    p_sob.add_argument("--confirm-pending", action="store_true", help="Consume token from ~/.poaswap/pending_offers_batch.json")
    p_sob.add_argument("--notify", action="store_true")

    p_sxb = sub.add_parser("sc-cancels-batch", help="Batch self-custody swap-cancel across expired offers (1 approval token)")
    p_sxb.add_argument("--auto-expired", action="store_true", help="Auto-discover all expired self-custody offers from live minepoa.com/api/swaps")
    p_sxb.add_argument("--wallets", default=None, help="Optional comma-separated wallet aliases filter with --auto-expired")
    p_sxb.add_argument("--plan-file", default=None, help="Optional JSON array or CSV: wallet,offer_id[,amount_poa]")
    p_sxb.add_argument("--state-file", default=None, help="Checkpoint file so retries skip already-cancelled offers")
    p_sxb.add_argument("--workers", type=int, default=3, help="Parallel dry-run workers (max 4)")
    p_sxb.add_argument("--delay", type=float, default=0.5, help="Delay seconds between live cancel submits")
    p_sxb.add_argument("--allow-partial", action="store_true", help="Mint confirm token even if some dry-runs failed")
    p_sxb.add_argument("--offline-verify", action="store_true", help="Sign locally after live expired check when /api/submit?dry=1 is timing out")
    p_sxb.add_argument("--dry-run", action="store_true")
    p_sxb.add_argument("--confirm", default=None)
    p_sxb.add_argument("--confirm-pending", action="store_true", help="Consume staged token & items from ~/.poaswap/pending_cancels_batch.json")
    p_sxb.add_argument("--notify", action="store_true")

    p_sct = sub.add_parser("sc-swap-take", help="Buy POA with self-custody keys (receipt-before-broadcast via coord-req + durable nonce)")
    p_sct.add_argument("--offer", default=None, help="64-hex offer id (or comma-separated up to 2)")
    p_sct.add_argument("--auto", action="store_true", help="Auto-pick best uncontested verified ask(s) on --pair (prefers fast makers within 1.25x floor)")
    p_sct.add_argument("--pair", default="SOL-solana")
    p_sct.add_argument("--count", type=int, default=1, help="Number of offers to take with --auto (1..2)")
    p_sct.add_argument("--max-price", type=float, default=None, help="Optional max price per 1M POA cap with --auto")
    p_sct.add_argument("--cheapest-only", action="store_true", help="Ignore maker responsiveness ranking and pick strictly lowest price")
    p_sct.add_argument("--exclude-maker", default=None, help="Comma-separated maker PoA address(es) or prefixes to skip")
    p_sct.add_argument("--include-voided-makers", action="store_true", help="Do not penalize makers whose takes recently timed out")
    p_sct.add_argument("--skip-afk", action="store_true", help="Exclude unresponsive/AFK tier-4 makers (refuses >2.5x floor jump unless --max-price is set)")
    p_sct.add_argument("--wallet", default=None, help="Receiving PoA wallet alias (default k01)")
    p_sct.add_argument("--from-crypto", default=None, help="Paying crypto wallet alias (default sol-main / evm-main)")
    p_sct.add_argument("--nonce-slot", type=int, default=None, help="Explicit Solana durable nonce slot (0..9)")
    p_sct.add_argument("--allow-recent-blockhash", action="store_true", help="Opt out of Solana durable nonce (not recommended)")
    p_sct.add_argument("--dry-run", action="store_true")
    p_sct.add_argument("--confirm", default=None)
    p_sct.add_argument("--notify", action="store_true")

    p_stc = sub.add_parser("sc-take-complete", help="Stage 2: verify maker receipt offline, broadcast payment ONCE & submit swap-fill")
    p_stc.add_argument("--offer", default=None, help="Optional specific offer id (defaults to all receipt_ready takes)")
    p_stc.add_argument("--dry-run", action="store_true")
    p_stc.add_argument("--confirm", default=None)
    p_stc.add_argument("--notify", action="store_true")

    p_sts = sub.add_parser("sc-takes-status", help="Show active/completed self-custody POA buys (optional --poll)")
    p_sts.add_argument("--poll", action="store_true", help="Poll minepoa /api/swap-receipt-read once (>= 10s throttle)")
    p_sts.add_argument("--card", action="store_true")
    p_sts.add_argument("--all-fills", action="store_true", help="Show all completed 24h swap fills with TX links")
    p_sts.add_argument("--notify", action="store_true")

    p_svr = sub.add_parser("sc-v2-resign", help="Re-sign stuck v2_landed Swap v2 fills with fresh nonces (0 extra SOL/ETH spent)")
    p_svr.add_argument("--offer", default=None, help="64-hex offer id or prefix")
    p_svr.add_argument("--all-stuck", action="store_true", help="Re-sign all v2_landed takes missing fill receipt")
    p_svr.add_argument("--dry-run", action="store_true")
    p_svr.add_argument("--notify", action="store_true")

    p_sbq = sub.add_parser("sc-buy-queue", help="Multi-wave self-custody POA buy queue (auto-stages next 2-offer wave for 1-tap approval)")
    p_sbq.add_argument("--pick-price", action="store_true", help="Send a 1-tap inline max-price picker card based on live floor")
    p_sbq.add_argument("--start", action="store_true", help="Start/arm a new multi-wave buy queue")
    p_sbq.add_argument("--status", action="store_true", help="Show current multi-wave buy queue status")
    p_sbq.add_argument("--stop", action="store_true", help="Stop the active multi-wave buy queue")
    p_sbq.add_argument("--target-fills", type=int, default=8, help="Total POA buys to complete across waves (1..50)")
    p_sbq.add_argument("--wave-size", type=int, default=1, help="Offers per wave (1..2; default 1 for Swap v2 nonce safety)")
    p_sbq.add_argument("--pair", default="SOL-solana")
    p_sbq.add_argument("--max-price", type=float, default=None, help="Optional max price per 1M POA cap")
    p_sbq.add_argument("--wallet", default=None, help="Receiving PoA wallet alias (default k01)")
    p_sbq.add_argument("--from-crypto", default=None, help="Paying crypto wallet alias (default sol-main)")
    p_sbq.add_argument("--cheapest-only", action="store_true", help="Pick strictly cheapest asks instead of preferring fast makers")
    p_sbq.add_argument("--skip-afk", action="store_true", help="Automatically skip 🔴 AFK tier-4 makers up to --max-price")
    p_sbq.add_argument("--exclude-maker", default=None, help="Comma-separated maker address(es) to exclude")
    p_sbq.add_argument("--card", action="store_true")
    p_sbq.add_argument("--notify", action="store_true")

    p_cpb = sub.add_parser("confirm-pending", help="Execute the active staged pending action/batch after user taps Approve")
    p_cpb.add_argument(
        "--op",
        default=None,
        choices=["sc_cancels_batch", "sc_offers_batch", "sc_chains_batch", "sc_swap_take", "sc_take_complete", "sol_nonce_init", "sol_transfer", "sc_swap_offer", "sc_chains_update", "poaswap_intent_post"],
    )
    p_cpb.add_argument("--delay", type=float, default=0.5)
    p_cpb.add_argument("--notify", action="store_true")

    p_ip = sub.add_parser("intent-post", help="Sign and post a POASwap.io RFQ buy intent locally")
    p_ip.add_argument("--wallet", default=None)
    p_ip.add_argument("--pair", required=True)
    p_ip.add_argument("--size", required=True)
    p_ip.add_argument("--max-price", required=True)
    p_ip.add_argument("--ttl", type=int, default=3600)
    p_ip.add_argument("--dry-run", action="store_true")
    p_ip.add_argument("--confirm", default=None)
    p_ip.add_argument("--notify", action="store_true")

    p_ic = sub.add_parser("intent-cancel", help="Sign and cancel a POASwap.io RFQ buy intent locally")
    p_ic.add_argument("--wallet", default=None)
    p_ic.add_argument("--intent-id", required=True)
    p_ic.add_argument("--dry-run", action="store_true")
    p_ic.add_argument("--confirm", default=None)
    p_ic.add_argument("--notify", action="store_true")

    p_ei = sub.add_parser("emblem-info", help="Read verified Emblem Vault Solana/EVM addresses & balance")
    p_ei.add_argument("--account", default=None)

    p_ew = sub.add_parser("emblem-withdraw-sol", help="Withdraw SOL from PoA-linked Emblem Vault via direct signer")
    p_ew.add_argument("--account", default=None)
    p_ew.add_argument("--lamports", type=int, required=True)
    p_ew.add_argument("--to", required=True)
    p_ew.add_argument("--dry-run", action="store_true")
    p_ew.add_argument("--confirm", default=None)
    p_ew.add_argument("--notify", action="store_true")

    args = parser.parse_args()
    dispatch = {
        "offer-create": cmd_offer_create,
        "offer-cancel": cmd_offer_cancel,
        "swap-take": cmd_swap_take,
        "pending-receipts": cmd_pending_receipts,
        "swap-receipt": cmd_swap_receipt,
        "sc-offer-create": cmd_sc_offer_create,
        "sc-offer-cancel": cmd_sc_offer_cancel,
        "sc-chains-update": cmd_sc_chains_update,
        "sc-chains-batch": cmd_sc_chains_batch,
        "sc-offers-batch": cmd_sc_offers_batch,
        "sc-cancels-batch": cmd_sc_cancels_batch,
        "sc-swap-take": cmd_sc_swap_take,
        "sc-take-complete": cmd_sc_take_complete,
        "sc-takes-status": cmd_sc_takes_status,
        "sc-v2-resign": cmd_sc_v2_resign,
        "sc-buy-queue": cmd_sc_buy_queue,
        "confirm-pending": cmd_confirm_pending,
        "intent-post": cmd_intent_post,
        "intent-cancel": cmd_intent_cancel,
        "emblem-info": cmd_emblem_info,
        "emblem-withdraw-sol": cmd_emblem_withdraw_sol,
    }
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
