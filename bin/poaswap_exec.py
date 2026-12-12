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
    sign_identity_link_tx,
    sign_poaswap_intent,
    sign_swap_cancel_tx,
    sign_swap_offer_tx,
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
    notify_process_completed,
    notify_process_failed,
    notify_process_in_flight,
    notify_process_started,
    send_preset,
)

MINEPOA_BASE = os.environ.get("POA_BASE_URL", "https://minepoa.com").rstrip("/")
EMBLEM_AUTH_URL = "https://auth.emblemvault.ai/api/auth/password/verify"
EMBLEM_API_BASE = "https://api.emblemvault.ai"
EMBLEM_POA_APP_ID = "3c027687-96e2-4146-8390-63b92917498a"
SOLANA_RPC_URL = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
SYSTEM_PROGRAM_ID = b"\x00" * 32


def make_idempotency_key(prefix: str, parts: List[str]) -> str:
    """Deterministic Idempotency-Key matching minepoa [A-Za-z0-9._:-]{1,128}."""
    raw = "|".join(str(x) for x in parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
    clean_p = re.sub(r"[^A-Za-z0-9._:-]", "-", prefix)[:24]
    return f"{clean_p}-{digest}"


def preflight_write_safety(
    *,
    require_swaps_live: bool = True,
    hosted_api_key: Optional[str] = None,
) -> Tuple[bool, str, Dict[str, Any]]:
    """
    Mandatory pre-write safety check per poaswap.io/llms.txt & minepoa.com/go.md:
    1. Swaps must be `available: true` on poaswap.io/api/v1/swaps/status.
    2. No active critical or pause notice on minepoa.com/api/notices.
    3. For hosted writes, minepoa.com/api/hosted/me must answer 200 with no pause system_notice.
    """
    diag: Dict[str, Any] = {}
    if require_swaps_live:
        c_sw, sw = rest_get("/swaps/status")
        diag["swaps_status"] = sw if isinstance(sw, dict) else {"http_status": c_sw}
        if c_sw != 200 or not isinstance(sw, dict) or not sw.get("available"):
            reason = (sw or {}).get("reason") or (sw or {}).get("message") or f"HTTP {c_sw}"
            return False, f"SWAPS_UNAVAILABLE: {reason}", diag

    c_n, notices, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/notices", timeout=10.0)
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

    return True, "OK", diag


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

    if args.dry_run or not args.confirm:
        ok_pre, pre_msg, pre_diag = preflight_write_safety(require_swaps_live=True, hosted_api_key=doc["api_key"])
        tok = mint_token(binding, summary=f"Sell {format_poa_human(amt_norm)} POA for {want_amt} {asset} on {chain}") if ok_pre else None
        out = {
            "ok": ok_pre,
            "dry_run": True,
            "preflight": pre_msg,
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
                card = (
                    f"🏷️ Verify Sell POA Offer (Dry Run)\n"
                    f"• Account: {alias} [hosted]\n"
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

    ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True, hosted_api_key=doc["api_key"])
    if not ok_pre:
        print(json.dumps({"ok": False, "code": "PREFLIGHT_BLOCKED", "error": pre_msg}, indent=2))
        return 2

    if args.notify:
        notify_process_started("Post Swap Sell Offer", wallet=alias, details=f"{format_poa_human(amt_norm)} POA -> {want_amt} {asset} ({chain})")

    q = urllib.parse.urlencode({"amount": amt_norm, "chain": chain, "asset": asset, "want_amount": want_amt, "to": pay_to, "ttl": ttl, "memo": memo})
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

    binding = canonical_binding(
        op="sc_swap_offer",
        wallet_alias=alias,
        actor=wallet["address"],
        target=f"{chain}:{asset}:{want_amt}",
        amount_micros=amt_micros,
        params={"to": pay_to, "ttl": ttl, "memo": memo},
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
        )

    if args.dry_run or not args.confirm:
        ok_pre, pre_msg, _ = preflight_write_safety(require_swaps_live=True)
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
        tok = mint_token(binding, summary=f"Self-custody sell {format_poa_human(amt_norm)} POA -> {want_amt} {asset}") if ok_all else None
        out = {
            "ok": ok_all,
            "dry_run": True,
            "preflight": pre_msg,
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
            send_preset("confirm-swap", text=f"🏷️ Self-Custody Sell Offer (Dry Run ✓)\n• Wallet: {alias}\n• Lock: {format_poa_human(amt_norm)} POA\n• Want: {want_amt} {asset} ({chain})\n• Pay To: {short_id(pay_to, 8, 5)}")
        return 0 if out["ok"] else 2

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
        if dry_check.get("nonce_healed_from") is not None:
            out["nonce_healed_from"] = dry_check["nonce_healed_from"]
        print(json.dumps(out, indent=2))
        if args.notify and dry_check["ok"]:
            desc = ", ".join(f"{k}={short_id(v, 6, 4)}" for k, v in chains.items())
            p_note = f"✓ poa-owns proof ({', '.join(sorted(proofs.keys()))})" if proofs else "⚠️ UNVERIFIED"
            send_preset("confirm-key", text=f"🔗 Update Verified Chains Map ({alias})\n• Chains: {desc}\n• Ownership Proof: {p_note}")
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
    """Return all unexpired pending_*batch*.json pointers (pruning stale expired pointers)."""
    sd = get_state_dir()
    now_s = int(time.time())
    active: List[Tuple[Path, Dict[str, Any]]] = []
    for p in sorted(sd.glob("pending_*batch*.json")):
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
            _atomic_write_state(
                get_state_dir() / "pending_chains_batch.json",
                {
                    "op": "sc_chains_batch",
                    "plan_file": str(Path(args.plan_file).expanduser()),
                    "state_file": str(state_path),
                    "confirm_token": tok["confirm_token"],
                    "ready": ready,
                    "expires_at": int(time.time()) + 600,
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
            _atomic_write_state(
                get_state_dir() / "pending_offers_batch.json",
                {
                    "op": "sc_offers_batch",
                    "plan_file": str(Path(args.plan_file).expanduser()),
                    "state_file": str(state_path),
                    "max_poa": str(args.max_poa),
                    "total_poa": total_poa,
                    "confirm_token": tok["confirm_token"],
                    "ready": ready,
                    "expires_at": int(time.time()) + 600,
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
            _atomic_write_state(
                get_state_dir() / "pending_cancels_batch.json",
                {
                    "op": "sc_cancels_batch",
                    "plan_file": str(Path(args.plan_file).expanduser()) if getattr(args, "plan_file", None) else None,
                    "state_file": str(state_path),
                    "total_poa": total_poa,
                    "live_verified_expired": live_verified_expired,
                    "items": [{"wallet": p["wallet"], "offer_id": p["offer_id"], "amount_poa": p["amount_poa"]} for p in prepared],
                    "confirm_token": tok["confirm_token"],
                    "ready": ready,
                    "expires_at": int(time.time()) + 600,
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


def cmd_confirm_pending(args: argparse.Namespace) -> int:
    """Execute the single active staged pending batch without exposing raw confirm tokens in shell argv."""
    op_filter = (getattr(args, "op", None) or "").strip() or None
    matches = _load_active_pending_batches(op=op_filter)
    if not matches:
        print(json.dumps({"ok": False, "code": "NO_PENDING_BATCH", "error": "No unexpired pending batch found. Re-run --dry-run --notify first."}, indent=2))
        return 2
    if len(matches) > 1 and not op_filter:
        ops = [str(d.get("op")) for _, d in matches]
        print(json.dumps({"ok": False, "code": "AMBIGUOUS_PENDING_BATCH", "ops": ops, "error": "Multiple pending batches active; pass --op <op>."}, indent=2))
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
        print(json.dumps({"ok": True, "dry_run": True, "wallet": alias, "address": wallet["address"], "draft_preview": draft["body"], "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"📣 Post Signed Buy Intent (RFQ)\n• Wallet: {alias}\n• Size: {format_poa_human(args.size)} POA on {args.pair}\n• Max Price: {args.max_price} / 1M POA · TTL {args.ttl}s")
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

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

    p_cpb = sub.add_parser("confirm-pending", help="Execute the single active staged pending batch after user taps Approve Batch")
    p_cpb.add_argument("--op", default=None, choices=["sc_cancels_batch", "sc_offers_batch", "sc_chains_batch"])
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
