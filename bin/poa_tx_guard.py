#!/usr/bin/env python3
"""
poa_tx_guard.py — Dual-Clock Fund Accounting, 6-State Tx Lifecycle, 202 Job Store,
Swap Watch Queue, Rate-Limit Guard & Checkpoint Clock for POASWAP-AGENT.

Hard operational guarantees:
1. Checkpointed balance snapshots lag up to `checkpoint_lag_seconds` (1800s / 30m) behind tip;
   dual-clock accounting computes both checkpointed and effective spendable POA in integer micros.
2. Explorer/receipt lookups share a per-minute budget & Retry-After negative cache (never hammers on 503).
3. Every non-rejected native tx is locked `DO_NOT_RESEND` until definitively confirmed or rejected.
4. `202` queued jobs (`job_id`, `poll_url`) are stored 0600 on disk so they survive restarts, and
   same-origin validation guarantees credentials NEVER leave `https://minepoa.com`.
5. Active swaps (takes waiting for `receipt_ready` and maker open offers) are persisted in the
   unified watch queue for the 1-minute background watcher.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import secrets
import sys
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import CHAIN_ID, format_micros_to_poa, parse_poa_to_micros
from poa_http import http_request_json

MINEPOA_BASE = os.environ.get("POA_BASE_URL", "https://minepoa.com").rstrip("/")
POASCAN_ANCHORS_URL = os.environ.get("POA_POASCAN_ANCHORS_URL", "https://poascan.io/api/v1/anchors")
POASWAP_ORIGIN = os.environ.get("POASWAP_ORIGIN", "https://poaswap.io").rstrip("/")

# 6-state fund & tx lifecycle
STATE_SIGNED_LOCAL = "SIGNED_LOCAL"
STATE_BROADCAST_UNKNOWN = "BROADCAST_UNKNOWN"
STATE_INCLUDED_OPEN_WINDOW = "INCLUDED_OPEN_WINDOW"
STATE_PEER_FINAL = "PEER_FINAL"
STATE_CHECKPOINT_COVERED = "CHECKPOINT_COVERED"
STATE_REJECTED_DEFINITIVE = "REJECTED_DEFINITIVE"

DO_NOT_RESEND_STATES = frozenset(
    {
        STATE_BROADCAST_UNKNOWN,
        STATE_INCLUDED_OPEN_WINDOW,
        STATE_PEER_FINAL,
        STATE_CHECKPOINT_COVERED,
    }
)

TXLOOKUP_PER_MIN = int(os.environ.get("POA_TXLOOKUP_PER_MIN", "20"))
TXLOOKUP_NEG_TTL_S = int(os.environ.get("POA_TXLOOKUP_NEG_TTL", "60"))
DEFAULT_CHECKPOINT_LAG_S = 1800
CHECKPOINT_STALL_GRACE_S = 300
DEFAULT_QUORUM_K = 5
PARAMS_CACHE_TTL_S = 3600


def is_do_not_resend(state: str) -> bool:
    return state in DO_NOT_RESEND_STATES


def _cache_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "cache"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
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


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


# ── Strict Same-Origin Job URL Validator (minepoa.com/go.md + poaswap.io/llms.txt) ──


def validate_minepoa_job_url(poll_url: str, *, origin: str = MINEPOA_BASE) -> Tuple[bool, str]:
    """
    Validate that `poll_url` resolves strictly to a same-origin `https://minepoa.com/api/job/...`
    (or `/chain/<id>/api/job/...`) path before ever attaching auth or polling.
    """
    if not isinstance(poll_url, str) or not poll_url.strip():
        return False, "Empty poll_url"
    raw = poll_url.strip()
    base = urllib.parse.urlparse(origin)
    if raw.startswith("/"):
        resolved = f"{base.scheme}://{base.netloc}{raw}"
    else:
        resolved = raw
    parsed = urllib.parse.urlparse(resolved)
    if parsed.scheme != "https":
        return False, f"Refused non-HTTPS job URL scheme: {parsed.scheme!r}"
    if parsed.netloc.lower() != base.netloc.lower():
        return False, f"Refused off-origin job URL host: {parsed.netloc!r} != {base.netloc!r}"
    if parsed.username or parsed.password:
        return False, "Refused job URL containing embedded credentials"
    path = parsed.path or ""
    if not (path.startswith("/api/job/") or (path.startswith("/chain/") and "/api/job/" in path)):
        return False, f"Refused non-job path: {path!r}"
    if ".." in path:
        return False, "Refused path traversal in poll_url"
    return True, resolved


# ── Shared Tx-Lookup Rate-Limit & Negative-Cache Guard ───────────────────────


def _txlookup_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "txlookup.json"


def check_txlookup_allowed(
    txid: str,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> Tuple[bool, Optional[int], str]:
    now_t = float(now if now is not None else time.time())
    data = _read_json(_txlookup_path(state_dir), {"window": [], "neg": {}})
    neg = data.get("neg", {})
    nb = neg.get(txid)
    if isinstance(nb, (int, float)) and nb > now_t:
        return False, int(nb), f"Negative cache active until {int(nb)} ({int(nb - now_t)}s remaining)"

    window = [ts for ts in data.get("window", []) if isinstance(ts, (int, float)) and now_t - ts < 60.0]
    if len(window) >= TXLOOKUP_PER_MIN:
        oldest = min(window)
        wait_until = int(oldest + 61)
        return False, wait_until, f"Tx-lookup rate window full ({len(window)}/{TXLOOKUP_PER_MIN}/min); wait until {wait_until}"
    return True, None, "OK"


def record_txlookup_call(
    txid: str,
    *,
    http_status: Optional[int] = None,
    retry_after_s: Optional[int] = None,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> None:
    now_t = float(now if now is not None else time.time())
    path = _txlookup_path(state_dir)
    data = _read_json(path, {"window": [], "neg": {}})
    window = [ts for ts in data.get("window", []) if isinstance(ts, (int, float)) and now_t - ts < 60.0]
    window.append(now_t)
    neg = {k: v for k, v in data.get("neg", {}).items() if isinstance(v, (int, float)) and v > now_t}
    if http_status in (404, 429, 502, 503, 504):
        ttl = max(TXLOOKUP_NEG_TTL_S, int(retry_after_s or TXLOOKUP_NEG_TTL_S))
        neg[txid] = int(now_t + ttl)
    elif http_status == 200:
        neg.pop(txid, None)
    _atomic_write_json(path, {"window": window, "neg": neg})


def http_get_json_with_headers(url: str, timeout: int = 10) -> Tuple[int, Any, Dict[str, str]]:
    return http_request_json("GET", url, timeout=timeout)


def _parse_retry_after(headers: Dict[str, str], body: Any) -> Optional[int]:
    ra = headers.get("retry-after")
    if ra and ra.isdigit():
        return int(ra)
    if isinstance(body, dict):
        for k in ("retry_after_seconds", "retry_after"):
            v = body.get(k)
            if isinstance(v, (int, float)) and v > 0:
                return int(v)
    return None


def fetch_receipt_guarded(
    txid: str,
    *,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    allowed, retry_nb, reason = check_txlookup_allowed(txid, state_dir=state_dir, now=now)
    if not allowed:
        return {
            "ok": False,
            "throttled": True,
            "retry_not_before": retry_nb,
            "reason": reason,
        }
    for path in (f"/api/receipt/{txid}", f"/chain/{CHAIN_ID}/api/receipt/{txid}"):
        code, body, hdrs = http_get_json_with_headers(f"{MINEPOA_BASE}{path}", timeout=10)
        ra = _parse_retry_after(hdrs, body)
        if code == 200 and isinstance(body, dict):
            record_txlookup_call(txid, http_status=200, state_dir=state_dir, now=now)
            return {"ok": True, "http_status": 200, "receipt": body}
        if code in (429, 502, 503, 504):
            record_txlookup_call(txid, http_status=code, retry_after_s=ra, state_dir=state_dir, now=now)
            return {
                "ok": False,
                "http_status": code,
                "retry_after": max(TXLOOKUP_NEG_TTL_S, ra or TXLOOKUP_NEG_TTL_S),
                "retry_not_before": int((now or time.time()) + max(TXLOOKUP_NEG_TTL_S, ra or TXLOOKUP_NEG_TTL_S)),
                "body": body,
            }
        if code == 404:
            record_txlookup_call(txid, http_status=404, retry_after_s=TXLOOKUP_NEG_TTL_S, state_dir=state_dir, now=now)
            return {"ok": False, "http_status": 404, "not_found": True, "recheck_after_s": TXLOOKUP_NEG_TTL_S}
    return {"ok": False, "http_status": 0, "error": "Receipt endpoint unreachable"}


# ── 6-State Tx Classifier ────────────────────────────────────────────────────


def classify_tx_state(
    *,
    receipt: Optional[Dict[str, Any]] = None,
    addr_tx: Optional[Dict[str, Any]] = None,
    current_checkpoint_height: Optional[int] = None,
    k_quorum: int = DEFAULT_QUORUM_K,
    prior_state: Optional[str] = None,
    tx_nonce: Optional[int] = None,
    confirmed_next_nonce: Optional[int] = None,
    receipt_not_found: bool = False,
) -> Dict[str, Any]:
    atts = 0
    if isinstance(addr_tx, dict) and isinstance(addr_tx.get("atts"), int):
        atts = addr_tx["atts"]
    final_flag = bool(isinstance(addr_tx, dict) and addr_tx.get("final") in (1, True))
    tx_height = addr_tx.get("height") if isinstance(addr_tx, dict) else None

    if isinstance(receipt, dict) and receipt.get("status") == "rejected":
        return {
            "state": STATE_REJECTED_DEFINITIVE,
            "do_not_resend": False,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "next_nonce": receipt.get("next_nonce"),
            "reject_code": receipt.get("code"),
            "reject_hint": receipt.get("hint"),
        }

    cp_covered = bool(isinstance(receipt, dict) and receipt.get("checkpoint_covered") is True)
    if (
        not cp_covered
        and isinstance(tx_height, int)
        and isinstance(current_checkpoint_height, int)
        and tx_height <= current_checkpoint_height
    ):
        cp_covered = True
    if cp_covered:
        return {
            "state": STATE_CHECKPOINT_COVERED,
            "do_not_resend": True,
            "atts": max(atts, k_quorum),
            "quorum_k": k_quorum,
            "checkpoint_covered": True,
            "next_nonce": (receipt or {}).get("next_nonce"),
        }

    if final_flag or atts >= k_quorum:
        return {
            "state": STATE_PEER_FINAL,
            "do_not_resend": True,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "next_nonce": (receipt or {}).get("next_nonce"),
        }

    included = bool(
        (isinstance(receipt, dict) and receipt.get("status") == "included")
        or (isinstance(addr_tx, dict) and bool(addr_tx.get("id")))
    )
    if included:
        return {
            "state": STATE_INCLUDED_OPEN_WINDOW,
            "do_not_resend": True,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "next_nonce": (receipt or {}).get("next_nonce"),
        }

    if prior_state in (STATE_INCLUDED_OPEN_WINDOW, STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED):
        return {
            "state": prior_state,
            "do_not_resend": True,
            "atts": atts,
            "quorum_k": k_quorum,
            "checkpoint_covered": prior_state == STATE_CHECKPOINT_COVERED,
            "note": "Retained prior confirmed state while API lookup is degraded.",
        }

    if (
        receipt_not_found
        and addr_tx is None
        and isinstance(tx_nonce, int)
        and isinstance(confirmed_next_nonce, int)
        and tx_nonce < confirmed_next_nonce
    ):
        return {
            "state": STATE_REJECTED_DEFINITIVE,
            "do_not_resend": False,
            "atts": 0,
            "quorum_k": k_quorum,
            "checkpoint_covered": False,
            "next_nonce": confirmed_next_nonce,
            "reject_code": "NONCE_SUPERSEDED",
            "reject_hint": (
                f"TxID 404 and sender next_nonce={confirmed_next_nonce} > tx_nonce={tx_nonce}; "
                "packet can never execute."
            ),
        }

    return {
        "state": STATE_BROADCAST_UNKNOWN,
        "do_not_resend": True,
        "atts": 0,
        "quorum_k": k_quorum,
        "checkpoint_covered": False,
    }


# ── Dual-Clock Effective Balance Calculator ──────────────────────────────────


def load_native_journal_entries(state_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    jdir = (state_dir or get_state_dir()) / "journal" / "native"
    if not jdir.exists():
        return []
    out = []
    for f in sorted(jdir.glob("*.json")):
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                out.append(d)
        except Exception:
            pass
    return out


def compute_effective_balance(
    address: str,
    addr_data: Dict[str, Any],
    *,
    k_quorum: int = DEFAULT_QUORUM_K,
    journal_entries: Optional[List[Dict[str, Any]]] = None,
    checkpoint_cutoff_ts: Optional[int] = None,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    cp_bal_str = str(addr_data.get("balance") or "0.000000")
    cp_micros = parse_poa_to_micros(cp_bal_str, allow_zero=True)
    bal_as_of = addr_data.get("balance_as_of") if isinstance(addr_data.get("balance_as_of"), dict) else {}
    cp_height = bal_as_of.get("checkpoint_height")
    if cp_height is None:
        cp_height = addr_data.get("checkpoint_height")

    cutoff_ts = checkpoint_cutoff_ts
    if cutoff_ts is None and cp_height is not None:
        clk = _read_json(_checkpoint_clock_path(state_dir), {})
        if clk.get("height") == cp_height and isinstance(clk.get("anchored_at_ts"), int):
            cutoff_ts = clk["anchored_at_ts"]

    final_in = 0
    final_out = 0
    pending_in = 0
    pending_out = 0
    open_window_txs: List[Dict[str, Any]] = []
    seen_txids = set()

    raw_txs = addr_data.get("txs") if isinstance(addr_data.get("txs"), list) else []
    now_s = int(time.time())
    for t in raw_txs:
        if not isinstance(t, dict):
            continue
        tid = t.get("id")
        if tid:
            seen_txids.add(tid)
        if t.get("type") not in ("transfer", "swap-offer"):
            continue
        tx_height = t.get("height")
        tx_ts = t.get("ts") if isinstance(t.get("ts"), int) else None
        if isinstance(tx_height, int) and isinstance(cp_height, int) and tx_height <= cp_height:
            continue
        if isinstance(tx_height, int) and cp_height is None:
            continue
        if tx_height is None and isinstance(cutoff_ts, int) and isinstance(tx_ts, int) and tx_ts <= cutoff_ts:
            continue
        if tx_height is None and cutoff_ts is None and isinstance(tx_ts, int) and tx_ts <= (now_s - 3600):
            continue
        amt_raw = str(t.get("amount") or "").strip()
        if not amt_raw:
            continue
        try:
            micros = parse_poa_to_micros(amt_raw, allow_zero=True)
        except Exception:
            continue
        atts = t.get("atts") if isinstance(t.get("atts"), int) else 0
        is_final = bool(t.get("final") in (1, True) or atts >= k_quorum)
        is_out = t.get("from_addr") == address
        is_in = t.get("to_addr") == address and t.get("type") == "transfer"
        memo = str(t.get("memo") or "")

        if is_out and not is_in:
            if is_final:
                final_out += micros
            else:
                pending_out += micros
        elif is_in and not is_out:
            if is_final:
                final_in += micros
            else:
                pending_in += micros

        open_window_txs.append(
            {
                "txid": tid,
                "type": t.get("type"),
                "direction": "out" if is_out else ("in" if is_in else "other"),
                "amount_poa": format_micros_to_poa(micros),
                "atts": atts,
                "peer_final": is_final,
                "memo": memo,
                "ts": t.get("ts"),
            }
        )

    local_unseen_by_nonce: Dict[Any, Tuple[int, str]] = {}
    if journal_entries:
        for j in journal_entries:
            st = j.get("state") or j.get("status")
            if st in (STATE_REJECTED_DEFINITIVE, "REJECTED", STATE_CHECKPOINT_COVERED):
                continue
            body = j.get("body") if isinstance(j.get("body"), dict) else {}
            if body.get("from") != address:
                continue
            if body.get("type") not in ("transfer", "swap-offer"):
                continue
            tid = j.get("txid")
            if tid and tid in seen_txids:
                continue
            created = int(j.get("created_at") or body.get("ts") or 0)
            if created:
                if isinstance(cutoff_ts, int) and created <= cutoff_ts:
                    continue
                if (now_s - created) > 6 * 3600:
                    continue
            try:
                m = parse_poa_to_micros(str(body.get("amount", "0")), allow_zero=True)
                nkey = body.get("nonce") if isinstance(body.get("nonce"), int) else (tid or secrets.token_hex(4))
                prev = local_unseen_by_nonce.get(nkey)
                if prev is None or m > prev[0]:
                    local_unseen_by_nonce[nkey] = (m, str(tid or ""))
            except Exception:
                pass
    local_unseen_out = sum(v[0] for v in local_unseen_by_nonce.values())
    local_unseen_txids = [v[1] for v in local_unseen_by_nonce.values() if v[1]]

    effective_micros = max(0, cp_micros + final_in - final_out - pending_out - local_unseen_out)
    return {
        "checkpoint_height": cp_height,
        "checkpointed_micros": cp_micros,
        "checkpointed_poa": format_micros_to_poa(cp_micros),
        "open_window_final_in_micros": final_in,
        "open_window_final_in_poa": format_micros_to_poa(final_in),
        "open_window_final_out_micros": final_out,
        "open_window_final_out_poa": format_micros_to_poa(final_out),
        "open_window_pending_in_micros": pending_in,
        "open_window_pending_in_poa": format_micros_to_poa(pending_in),
        "open_window_pending_out_micros": pending_out,
        "open_window_pending_out_poa": format_micros_to_poa(pending_out),
        "local_unseen_out_micros": local_unseen_out,
        "local_unseen_out_poa": format_micros_to_poa(local_unseen_out),
        "local_unseen_txids": local_unseen_txids,
        "effective_spendable_micros": effective_micros,
        "effective_spendable_poa": format_micros_to_poa(effective_micros),
        "open_window_tx_count": len(open_window_txs),
        "open_window_txs": open_window_txs[:10],
    }


def find_active_duplicate_transfer(
    from_addr: str,
    to_addr: str,
    amount_micros: int,
    memo: str,
    *,
    state_dir: Optional[Path] = None,
) -> Optional[Dict[str, Any]]:
    target_amt = format_micros_to_poa(amount_micros)
    for j in load_native_journal_entries(state_dir):
        st = j.get("state") or j.get("status")
        if st in (STATE_REJECTED_DEFINITIVE, "REJECTED", STATE_CHECKPOINT_COVERED):
            continue
        body = j.get("body") if isinstance(j.get("body"), dict) else {}
        if (
            body.get("type") == "transfer"
            and body.get("from") == from_addr
            and body.get("to") == to_addr
            and body.get("amount") == target_amt
            and str(body.get("memo") or "") == str(memo or "")
        ):
            return {
                "txid": j.get("txid"),
                "state": st,
                "nonce": body.get("nonce"),
                "created_at": j.get("created_at"),
                "do_not_resend": True,
            }
    return None


_BAD_NONCE_RE = re.compile(r"\bbad[\s_-]*nonce\s+\d+\s*\(\s*expected\s+(\d+)\s*\)", re.IGNORECASE)
_EXPECTED_NONCE_RE = re.compile(r"\bexpected\s+nonce\s+(\d+)\b", re.IGNORECASE)


def local_journal_next_nonce(
    from_addr: str,
    *,
    state_dir: Optional[Path] = None,
    max_unseen_age_s: Optional[int] = 900,
    now: Optional[float] = None,
) -> int:
    """
    Highest non-rejected local outgoing nonce + 1 for `from_addr` (0 if none).
    Confirmed states (`INCLUDED_OPEN_WINDOW`, `PEER_FINAL`, `CHECKPOINT_COVERED`) always count.
    Unconfirmed states (`SIGNED_LOCAL`, `BROADCAST_UNKNOWN`, `UNKNOWN`, `SUBMITTED`) only raise
    the floor while fresh (`<= max_unseen_age_s`, default 15m) so old dropped txs never permanently
    wedge a wallet with `bad nonce`.
    """
    now_s = int(now if now is not None else time.time())
    confirmed_states = {STATE_INCLUDED_OPEN_WINDOW, STATE_PEER_FINAL, STATE_CHECKPOINT_COVERED}
    highest = 0
    for j in load_native_journal_entries(state_dir):
        st = j.get("state") or j.get("status")
        if st in (STATE_REJECTED_DEFINITIVE, "REJECTED"):
            continue
        body = j.get("body") if isinstance(j.get("body"), dict) else {}
        if body.get("from") != from_addr or not isinstance(body.get("nonce"), int):
            continue
        if st not in confirmed_states and max_unseen_age_s is not None:
            created = int(j.get("created_at") or body.get("ts") or 0)
            if created and (now_s - created) > max_unseen_age_s:
                continue
        highest = max(highest, body["nonce"])
    return highest + 1 if highest > 0 else 0


def has_recent_local_nonce(
    from_addr: str,
    nonce: int,
    *,
    max_age_s: int = 120,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> bool:
    """Return True if a non-rejected local journal tx for `from_addr` used `nonce` within `max_age_s`."""
    now_s = int(now if now is not None else time.time())
    for j in load_native_journal_entries(state_dir):
        st = j.get("state") or j.get("status")
        if st in (STATE_REJECTED_DEFINITIVE, "REJECTED"):
            continue
        body = j.get("body") if isinstance(j.get("body"), dict) else {}
        if body.get("from") == from_addr and body.get("nonce") == nonce:
            created = int(j.get("created_at") or body.get("ts") or 0)
            if not created or (now_s - created) <= max_age_s:
                return True
    return False


def extract_bad_nonce_expected(resp: Any) -> Optional[int]:
    """
    Extract authoritative `expected` next_nonce from a definitive node `bad nonce X (expected Y)`
    rejection (supports both numeric `next_nonce` JSON field and text regex fallback).
    """
    if not isinstance(resp, dict):
        if isinstance(resp, str):
            m = _BAD_NONCE_RE.search(resp) or _EXPECTED_NONCE_RE.search(resp)
            if m:
                val = int(m.group(1))
                return val if val >= 1 else None
        return None
    err_blob = " ".join(str(resp.get(k) or "") for k in ("error", "code", "hint", "message"))
    nn = resp.get("next_nonce")
    if isinstance(nn, int) and not isinstance(nn, bool) and nn >= 1 and "nonce" in err_blob.lower():
        return nn
    m = _BAD_NONCE_RE.search(err_blob) or _EXPECTED_NONCE_RE.search(err_blob)
    if m:
        val = int(m.group(1))
        return val if val >= 1 else None
    return None


_NONCE_HINT_LOCK = threading.Lock()


def _nonce_hints_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "nonce_hints.json"


def get_nonce_hint(
    from_addr: str,
    *,
    max_age_s: int = 900,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> int:
    """Return fresh server-observed `next_nonce` hint for `from_addr` (0 if absent/expired)."""
    now_s = int(now if now is not None else time.time())
    with _NONCE_HINT_LOCK:
        data = _read_json(_nonce_hints_path(state_dir), {})
    rec = data.get(from_addr) if isinstance(data, dict) else None
    if not isinstance(rec, dict):
        return 0
    nn = rec.get("next_nonce")
    ts = int(rec.get("updated_at") or 0)
    if isinstance(nn, int) and nn >= 1 and ts and (now_s - ts) <= max_age_s:
        return nn
    return 0


def record_nonce_hint(
    from_addr: str,
    next_nonce: int,
    *,
    source: str = "server",
    replace: bool = False,
    state_dir: Optional[Path] = None,
    now: Optional[float] = None,
) -> None:
    """Persist authoritative server-observed `next_nonce` atomically (`0600`) for cross-invocation reuse."""
    if not from_addr or not isinstance(next_nonce, int) or next_nonce < 1:
        return
    now_s = int(now if now is not None else time.time())
    path = _nonce_hints_path(state_dir)
    with _NONCE_HINT_LOCK:
        data = _read_json(path, {})
        if not isinstance(data, dict):
            data = {}
        # Prune entries older than 1h so the hint file stays tiny
        cleaned: Dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, dict) and (now_s - int(v.get("updated_at") or 0)) <= 3600:
                cleaned[k] = v
        prev = cleaned.get(from_addr)
        prev_nn = int(prev.get("next_nonce") or 0) if isinstance(prev, dict) else 0
        val = next_nonce if replace else max(prev_nn, next_nonce)
        cleaned[from_addr] = {"next_nonce": val, "source": source, "updated_at": now_s}
        _atomic_write_json(path, cleaned)


def extract_retry_after_seconds(resp: Any, headers: Optional[Dict[str, str]] = None, default: Optional[int] = None) -> Optional[int]:
    """Read `retry_after_seconds` from JSON body (`origin busy`) or HTTP `Retry-After` header."""
    if isinstance(resp, dict):
        ra = resp.get("retry_after_seconds")
        if isinstance(ra, (int, float)) and ra > 0:
            return int(round(ra))
    if isinstance(headers, dict):
        hdr = headers.get("retry-after") or headers.get("Retry-After")
        if hdr and str(hdr).strip().isdigit():
            val = int(str(hdr).strip())
            if val > 0:
                return val
    return default


# ── Checkpoint Clock & Stall Diagnostics ─────────────────────────────────────


def _checkpoint_clock_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "checkpoint_clock.json"


def _parse_iso_ts(val: Any) -> Optional[int]:
    if not isinstance(val, str) or not val:
        return None
    try:
        return int(datetime.datetime.fromisoformat(val.replace("Z", "+00:00")).timestamp())
    except Exception:
        return None


def classify_checkpoint_age(
    *,
    checkpoint_height: Optional[int],
    age_s: Optional[int],
    nominal_lag_s: int = DEFAULT_CHECKPOINT_LAG_S,
    grace_s: int = CHECKPOINT_STALL_GRACE_S,
) -> str:
    if checkpoint_height is None:
        return "NODE_DEGRADED"
    if age_s is None:
        return "UNKNOWN_AGE"
    if age_s > nominal_lag_s + grace_s:
        return "LAGGING_PAST_NOMINAL"
    return "HEALTHY"


def _params_cache_path(state_dir: Optional[Path] = None) -> Path:
    return _cache_dir(state_dir) / "params.json"


def _fetch_params_cached(state_dir: Optional[Path] = None, now_s: Optional[int] = None) -> Tuple[int, Any]:
    now_t = int(now_s if now_s is not None else time.time())
    p = _params_cache_path(state_dir)
    cached = _read_json(p, None)
    if isinstance(cached, dict) and isinstance(cached.get("fetched_at"), int):
        if now_t - cached["fetched_at"] < PARAMS_CACHE_TTL_S and isinstance(cached.get("data"), dict):
            return 200, cached["data"]
    c_pr, pr, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/params", timeout=8)
    if c_pr == 200 and isinstance(pr, dict):
        _atomic_write_json(p, {"fetched_at": now_t, "data": pr})
    return c_pr, pr


def inspect_checkpoint_health(
    *,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    now_s = int(now if now is not None else time.time())
    with ThreadPoolExecutor(max_workers=4) as ex:
        f_st = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/status", 10)
        f_pr = ex.submit(_fetch_params_cached, state_dir, now_s)
        f_ep = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/epochs", 8)
        f_anc = ex.submit(http_get_json_with_headers, POASCAN_ANCHORS_URL, 6)
        c_st, st, _ = f_st.result()
        c_pr, pr = f_pr.result()
        c_ep, ep, _ = f_ep.result()
        c_anc, anc, _ = f_anc.result()

    cp_height = st.get("checkpoint_height") if (c_st == 200 and isinstance(st, dict)) else None
    k_quorum = int(st.get("K") or (pr.get("K") if isinstance(pr, dict) else 0) or DEFAULT_QUORUM_K) if isinstance(st, dict) else DEFAULT_QUORUM_K
    nominal_lag_s = int(pr.get("checkpoint_lag_seconds") or DEFAULT_CHECKPOINT_LAG_S) if (c_pr == 200 and isinstance(pr, dict)) else DEFAULT_CHECKPOINT_LAG_S

    anchored_at_ts: Optional[int] = None
    anchors_summary: Dict[str, Any] = {}
    if c_anc == 200:
        rows = anc if isinstance(anc, list) else (anc.get("anchors") if isinstance(anc, dict) else [])
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            chain_name = str(row.get("chain") or row.get("network") or "").lower()
            h_val = row.get("checkpoint_height") or row.get("height")
            ts_val = _parse_iso_ts(row.get("anchored_at") or row.get("created_at"))
            if chain_name and chain_name not in anchors_summary:
                anchors_summary[chain_name] = {"height": h_val, "anchored_at": row.get("anchored_at") or row.get("created_at")}
            if h_val == cp_height and ts_val is not None:
                anchored_at_ts = ts_val if anchored_at_ts is None else min(anchored_at_ts, ts_val)

    clock_path = _checkpoint_clock_path(state_dir)
    clock_data = _read_json(clock_path, {})
    if cp_height is not None:
        changed = False
        if clock_data.get("height") != cp_height:
            clock_data = {"height": cp_height, "first_seen_ts": now_s}
            changed = True
        if anchored_at_ts is not None and clock_data.get("anchored_at_ts") != anchored_at_ts:
            clock_data["anchored_at_ts"] = anchored_at_ts
            changed = True
        if changed:
            _atomic_write_json(clock_path, clock_data)

    effective_anchor_ts = anchored_at_ts or (
        clock_data.get("anchored_at_ts") if clock_data.get("height") == cp_height else None
    )
    age_source = "unknown"
    age_s: Optional[int] = None
    if isinstance(effective_anchor_ts, int):
        age_s = max(0, now_s - effective_anchor_ts)
        age_source = "poascan_anchor"
    elif isinstance(clock_data.get("first_seen_ts"), int) and clock_data.get("height") == cp_height:
        age_s = max(0, now_s - clock_data["first_seen_ts"])
        age_source = "local_observed_since"

    verdict = classify_checkpoint_age(checkpoint_height=cp_height, age_s=age_s, nominal_lag_s=nominal_lag_s)
    epochs_present = False
    if c_ep == 200:
        if isinstance(ep, list):
            epochs_present = len(ep) > 0
        elif isinstance(ep, dict):
            epochs_present = any(isinstance(ep.get(k), list) and len(ep[k]) > 0 for k in ("epochs", "records", "items"))

    return {
        "ok": c_st == 200,
        "verdict": verdict,
        "checkpoint_height": cp_height,
        "checkpoint_cutoff_ts": effective_anchor_ts if isinstance(effective_anchor_ts, int) else None,
        "checkpoint_age_s": age_s,
        "checkpoint_age_min": round(age_s / 60.0, 1) if age_s is not None else None,
        "age_source": age_source,
        "nominal_lag_s": nominal_lag_s,
        "nominal_lag_min": round(nominal_lag_s / 60.0, 1),
        "quorum_k": k_quorum,
        "epochs_closed": st.get("epochs_closed") if isinstance(st, dict) else None,
        "close_records_present": epochs_present,
        "as_of": st.get("as_of") if isinstance(st, dict) else None,
        "anchors": anchors_summary,
    }


# ── Unified Background Watch Queue (Native Txs + 202 Jobs + Active Swaps) ────


def watch_queue_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "watch_queue.json"


def load_watch_queue(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    data = _read_json(watch_queue_path(state_dir), {"items": {}, "jobs": {}, "swaps": {}})
    if not isinstance(data, dict):
        data = {}
    data.setdefault("items", {})
    data.setdefault("jobs", {})
    data.setdefault("swaps", {})
    return data


def save_watch_queue(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write_json(watch_queue_path(state_dir), data)


def enqueue_tx_watch(
    *,
    txid: str,
    from_addr: str,
    to_addr: str,
    amount_poa: str,
    memo: str,
    wallet_alias: str,
    nonce: int,
    initial_state: str,
    tx_type: str = "transfer",
    quiet_watch: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    q = load_watch_queue(state_dir)
    entry = {
        "txid": txid,
        "tx_type": tx_type,
        "from_addr": from_addr,
        "to_addr": to_addr,
        "amount_poa": amount_poa,
        "memo": memo,
        "wallet_alias": wallet_alias,
        "nonce": nonce,
        "state": initial_state,
        "do_not_resend": is_do_not_resend(initial_state),
        "quiet_watch": bool(quiet_watch),
        "notified_peer_final": False,
        "notified_checkpointed": False,
        "created_at": int(time.time()),
        "updated_at": int(time.time()),
    }
    q["items"][txid] = entry
    save_watch_queue(q, state_dir)
    return entry


def enqueue_job_watch(
    *,
    job_id: str,
    poll_url: str,
    op: str,
    account_alias: str,
    offer_id: str = "",
    retry_after_s: int = 5,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    ok, resolved_or_err = validate_minepoa_job_url(poll_url)
    if not ok:
        raise ValueError(f"INVALID_JOB_URL: {resolved_or_err}")
    q = load_watch_queue(state_dir)
    now_s = int(time.time())
    entry = {
        "job_id": job_id,
        "poll_url": resolved_or_err,
        "op": op,
        "account_alias": account_alias,
        "offer_id": offer_id,
        "state": "queued",
        "retry_after_s": max(5, int(retry_after_s or 5)),
        "next_poll_ts": now_s + max(5, int(retry_after_s or 5)),
        "created_at": now_s,
        "updated_at": now_s,
    }
    q["jobs"][job_id] = entry
    save_watch_queue(q, state_dir)
    return entry


def enqueue_swap_watch(
    *,
    offer_id: str,
    role: str,
    account_alias: str = "",
    ref: str = "",
    pair: str = "",
    poa_amount: str = "",
    want_summary: str = "",
    last_stage: str = "Open",
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Track an active swap take (`role='taker'`) or maker offer (`role='maker'`) in background."""
    q = load_watch_queue(state_dir)
    now_s = int(time.time())
    key = f"{role}:{offer_id}:{ref[:12]}" if ref else f"{role}:{offer_id}"
    entry = {
        "key": key,
        "offer_id": offer_id,
        "role": role,
        "account_alias": account_alias,
        "ref": ref,
        "pair": pair,
        "poa_amount": poa_amount,
        "want_summary": want_summary,
        "last_stage": last_stage,
        "receipt_ready_notified": False,
        "poll_interval_s": 60,
        "next_poll_ts": now_s + 60,
        "created_at": now_s,
        "updated_at": now_s,
    }
    q["swaps"][key] = entry
    save_watch_queue(q, state_dir)
    return entry
