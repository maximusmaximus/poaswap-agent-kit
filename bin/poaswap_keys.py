#!/usr/bin/env python3
"""
poaswap_keys.py — Unified Self-Custody (poa-keygen v1) + Hosted/AgentConnect PoA Key Vault
and Native POA Token Manager for POASWAP-AGENT.

Supports:
1. Offline poa-keygen v1 Ed25519 wallets (~/.poaswap/wallets/*.json, 0600):
   generate, import, pull-local (from local PoA wallet directories such as ~/.poa),
   list, dual-clock balance (--all --card), set-default, rename, native transfer/sweep
   (with 6-state DO_NOT_RESEND lock, >= 5,000 POA probe option, non-blocking watcher),
   ownership proofs, join-pow, checkpoint-health, tx-status, watch-list, delete, export-secret.
2. Hosted / AgentConnect accounts (~/.poaswap/hosted/*.json, 0600):
   hosted-import (pk_... or GUID, NEVER on argv), hosted-pull (e.g. ~/.poa/key),
   hosted-list, hosted-me (spendable/vesting locked/chains/notices),
   hosted-link-vault (AgentConnect opt-in + /api/link-auto), hosted-send (with Idempotency-Key),
   hosted-delete, plus internal helper `mint_agentconnect_bearer()` for swap-take/Emblem ops.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import (
    CHAIN_ID,
    CryptoError,
    format_micros_to_poa,
    generate_poa_wallet,
    parse_poa_to_micros,
    redact_secrets,
    sign_native_transfer,
    sign_ownership_proof,
    validate_poa_address,
    verify_ownership_proof,
    verify_wallet_dict,
    wallet_from_privkey_b58,
)
from poa_http import (
    format_poa_human,
    format_wallet_groups,
    http_request_json,
    short_id,
)
from poa_tx_guard import (
    DEFAULT_QUORUM_K,
    STATE_BROADCAST_UNKNOWN,
    STATE_CHECKPOINT_COVERED,
    STATE_INCLUDED_OPEN_WINDOW,
    STATE_PEER_FINAL,
    STATE_REJECTED_DEFINITIVE,
    STATE_SIGNED_LOCAL,
    classify_tx_state,
    compute_effective_balance,
    enqueue_job_watch,
    enqueue_tx_watch,
    extract_bad_nonce_expected,
    extract_retry_after_seconds,
    fetch_receipt_guarded,
    find_active_duplicate_transfer,
    get_nonce_hint,
    has_recent_local_nonce,
    http_get_json_with_headers,
    inspect_checkpoint_health,
    is_do_not_resend,
    load_native_journal_entries,
    load_watch_queue,
    local_journal_next_nonce,
    record_nonce_hint,
)
from poaswap_notify import (
    notify_process_completed,
    notify_process_failed,
    notify_process_in_flight,
    notify_process_started,
    send_preset,
)

MINEPOA_BASE = os.environ.get("POA_BASE_URL", "https://minepoa.com").rstrip("/")
POASCAN_BASE = os.environ.get("POASCAN_BASE_URL", "https://poascan.io").rstrip("/")
PROBE_THRESHOLD_POA = os.environ.get("POA_PROBE_THRESHOLD_POA", "5000")
ALIAS_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$")


def wallets_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "wallets"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def hosted_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "hosted"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def tx_journal_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "journal" / "native"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def index_path(state_dir: Optional[Path] = None) -> Path:
    return wallets_dir(state_dir) / "index.json"


def hosted_index_path(state_dir: Optional[Path] = None) -> Path:
    return hosted_dir(state_dir) / "index.json"


def _atomic_write(path: Path, data: Any) -> None:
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


def _load_index(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = index_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("wallets"), dict):
                return d
        except Exception:
            pass
    return {"default": None, "wallets": {}}


def _save_index(idx: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write(index_path(state_dir), idx)


def _load_hosted_index(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = hosted_index_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("accounts"), dict):
                return d
        except Exception:
            pass
    return {"default": None, "accounts": {}}


def _save_hosted_index(idx: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write(hosted_index_path(state_dir), idx)


def validate_alias(alias: str) -> str:
    a = (alias or "").strip()
    if not ALIAS_RE.match(a):
        raise ValueError(f"Invalid alias {alias!r}. Use 1..48 chars [a-zA-Z0-9_.-], starting alphanumeric.")
    return a


def wallet_path(alias: str, state_dir: Optional[Path] = None) -> Path:
    return wallets_dir(state_dir) / f"{validate_alias(alias)}.json"


def hosted_path(alias: str, state_dir: Optional[Path] = None) -> Path:
    return hosted_dir(state_dir) / f"{validate_alias(alias)}.json"


def save_wallet(
    alias: str,
    wallet: Dict[str, Any],
    *,
    label: str = "",
    tag: str = "",
    set_default: bool = False,
    overwrite: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    a = validate_alias(alias)
    clean = verify_wallet_dict(wallet)
    p = wallet_path(a, state_dir)
    if p.exists() and not overwrite:
        raise FileExistsError(f"Wallet alias '{a}' already exists ({p}). Choose another alias or pass --overwrite.")
    _atomic_write(p, clean)
    idx = _load_index(state_dir)
    human_label = (label or "").strip()
    idx["wallets"][a] = {
        "alias": a,
        "label": human_label,
        "address": clean["address"],
        "pubkey": clean["pubkey"],
        "created": clean["created"],
        "tag": tag,
        "updated_at": int(time.time()),
    }
    if set_default or not idx.get("default"):
        idx["default"] = a
    _save_index(idx, state_dir)
    return {
        "alias": a,
        "label": human_label,
        "address": clean["address"],
        "pubkey": clean["pubkey"],
        "created": clean["created"],
        "tag": tag,
        "is_default": idx["default"] == a,
        "file": str(p),
    }


def load_wallet(alias: Optional[str] = None, state_dir: Optional[Path] = None) -> Tuple[str, Dict[str, Any]]:
    idx = _load_index(state_dir)
    a = alias or idx.get("default")
    if not a:
        raise FileNotFoundError("No self-custody wallet selected and no default wallet exists. Run `poaswap_keys.py generate` or `pull-local` first.")
    p: Optional[Path] = None
    if ALIAS_RE.match(a.strip()):
        cand = wallet_path(a, state_dir)
        if cand.exists():
            a = a.strip()
            p = cand
    if p is None:
        for k, meta in idx.get("wallets", {}).items():
            if str(meta.get("label") or "").lower() == a.strip().lower() or k.lower() == a.strip().lower():
                a = k
                p = wallet_path(a, state_dir)
                break
    if p is None or not p.exists():
        raise FileNotFoundError(f"Wallet '{a}' not found in vault.")
    raw = json.loads(p.read_text(encoding="utf-8"))
    return a, verify_wallet_dict(raw)


def resolve_address_or_alias(target: str, state_dir: Optional[Path] = None) -> str:
    t = (target or "").strip()
    if t.startswith("poa1"):
        return validate_poa_address(t)
    idx = _load_index(state_dir)
    if t in idx["wallets"]:
        return validate_poa_address(idx["wallets"][t]["address"])
    for meta in idx["wallets"].values():
        if str(meta.get("label") or "").lower() == t.lower():
            return validate_poa_address(meta["address"])
    hidx = _load_hosted_index(state_dir)
    if t in hidx["accounts"] and hidx["accounts"][t].get("address"):
        return validate_poa_address(hidx["accounts"][t]["address"])
    # Check saved POA contacts in ~/.poaswap/contacts.json
    cpath = (state_dir or get_state_dir()) / "contacts.json"
    if cpath.exists():
        try:
            cdata = json.loads(cpath.read_text(encoding="utf-8")).get("contacts", {})
            for calias, cmeta in cdata.items():
                if str(cmeta.get("chain") or "").lower() != "poa":
                    continue
                if t == calias or t.lower() == str(cmeta.get("label") or "").lower():
                    return validate_poa_address(cmeta["address"])
        except Exception:
            pass
    raise ValueError(f"Unknown destination '{t}'. Supply a valid poa1... address, saved wallet label/alias, or POA contact.")


# ── Hosted / AgentConnect Vault Helpers ──────────────────────────────────────


def save_hosted_account(
    alias: str,
    api_key: str,
    *,
    address: str = "",
    name: str = "",
    chains: Optional[Dict[str, Any]] = None,
    set_default: bool = False,
    overwrite: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    a = validate_alias(alias)
    key_clean = (api_key or "").strip()
    if len(key_clean) < 12 or any(ch.isspace() for ch in key_clean):
        raise ValueError("Invalid hosted PoA key / GUID.")
    p = hosted_path(a, state_dir)
    if p.exists() and not overwrite:
        raise FileExistsError(f"Hosted account '{a}' already exists. Choose another alias or pass --overwrite.")
    doc = {
        "version": 1,
        "alias": a,
        "api_key": key_clean,
        "address": address,
        "name": name,
        "chains": chains or {},
        "bearer": None,
        "bearer_ts": 0,
        "updated_at": int(time.time()),
    }
    _atomic_write(p, doc)
    idx = _load_hosted_index(state_dir)
    idx["accounts"][a] = {
        "alias": a,
        "address": address,
        "name": name,
        "key_hint": (key_clean[:6] + "…" + key_clean[-4:]) if len(key_clean) > 12 else "***",
        "chains": chains or {},
        "updated_at": doc["updated_at"],
    }
    if set_default or not idx.get("default"):
        idx["default"] = a
    _save_hosted_index(idx, state_dir)
    return {
        "alias": a,
        "address": address,
        "name": name,
        "is_default": idx["default"] == a,
        "chains": chains or {},
    }


def load_hosted_account(alias: Optional[str] = None, state_dir: Optional[Path] = None) -> Tuple[str, Dict[str, Any]]:
    idx = _load_hosted_index(state_dir)
    a = alias or idx.get("default")
    if not a:
        raise FileNotFoundError("No hosted PoA account configured. Import one with `poaswap_keys.py hosted-import --alias main --key-file <path>`.")
    p = hosted_path(a, state_dir)
    if not p.exists():
        raise FileNotFoundError(f"Hosted account '{a}' not found.")
    doc = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not doc.get("api_key"):
        raise ValueError(f"Hosted account '{a}' file is corrupted.")
    return a, doc


def fetch_hosted_me(api_key: str) -> Dict[str, Any]:
    """Read /api/hosted/me using Authorization: Bearer header ONLY (never ?key= in URL)."""
    code, data, _ = http_request_json(
        "GET",
        f"{MINEPOA_BASE}/api/hosted/me",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=12.0,
    )
    return {"ok": code == 200 and isinstance(data, dict), "http_status": code, "data": data}


def mint_agentconnect_bearer(
    alias: Optional[str] = None,
    *,
    vault_opt_in: bool = False,
    force_refresh: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Mint or return a cached AgentConnect short-lived bearer token for `alias` using JSON POST body
    (NEVER query string). Checks `poa_unify.adopted` when `vault_opt_in=True`.
    """
    a, doc = load_hosted_account(alias, state_dir)
    now_s = int(time.time())
    if not force_refresh and doc.get("bearer") and (now_s - int(doc.get("bearer_ts") or 0)) < 1200:
        return {"ok": True, "alias": a, "bearer": doc["bearer"], "cached": True, "address": doc.get("address")}

    body: Dict[str, Any] = {"guid": doc["api_key"]}
    if vault_opt_in:
        body["vault"] = 1
    code, resp, _ = http_request_json(
        "POST",
        f"{MINEPOA_BASE}/lableak/.well-known/agentconnect/join",
        body=body,
        timeout=15.0,
    )
    if code != 200 or not isinstance(resp, dict):
        return {"ok": False, "http_status": code, "error": redact_secrets(str(resp)[:250])}

    # Activation link flow if join returns activation_url / token
    token = resp.get("token") or resp.get("auth_token") or resp.get("access_token")
    act_url = resp.get("activation_url") or resp.get("activate_url") or resp.get("url")
    unify = resp.get("poa_unify")
    if not token and isinstance(act_url, str) and act_url.startswith("https://minepoa.com/"):
        c2, r2, _ = http_request_json("GET", act_url, timeout=15.0)
        if c2 == 200 and isinstance(r2, dict):
            token = r2.get("token") or r2.get("auth_token") or r2.get("access_token")
            unify = r2.get("poa_unify", unify)
            resp = r2

    if vault_opt_in and isinstance(unify, dict) and unify.get("adopted") is False:
        return {
            "ok": False,
            "error": "VAULT_ADOPT_FALSE: poa_unify.adopted is false — stop without retries or repair calls.",
            "poa_unify": unify,
        }
    if not token:
        return {"ok": False, "error": "AgentConnect did not return a bearer token.", "response_keys": sorted(resp.keys())}

    doc["bearer"] = str(token)
    doc["bearer_ts"] = now_s
    _atomic_write(hosted_path(a, state_dir), doc)
    return {"ok": True, "alias": a, "bearer": str(token), "cached": False, "poa_unify": unify, "address": doc.get("address")}


# ── Live Chain Reads (Dual-Clock Balances, Nonce, Tips) ──────────────────────


def fetch_network_status() -> Dict[str, Any]:
    code, data, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/status", timeout=10)
    if code == 200 and isinstance(data, dict):
        return data
    raise RuntimeError(f"Failed to query minepoa /api/status (HTTP {code})")


def fetch_address_state(
    address: str,
    *,
    include_checkpoint_health: bool = False,
    state_dir: Optional[Path] = None,
    cp_health_override: Optional[Dict[str, Any]] = None,
    journal_entries_override: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    validate_poa_address(address)
    if include_checkpoint_health and cp_health_override is None:
        with ThreadPoolExecutor(max_workers=3) as ex:
            f_cp = ex.submit(inspect_checkpoint_health, state_dir=state_dir)
            f_ad = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/explorer/address/{address}", 10)
            f_ac = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/account/{address}", 8)
            cp_health = f_cp.result()
            code, data, _ = f_ad.result()
            c_acc, acc_data, _ = f_ac.result()
    else:
        cp_health = cp_health_override
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_ad = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/explorer/address/{address}", 10)
            f_ac = ex.submit(http_get_json_with_headers, f"{MINEPOA_BASE}/api/account/{address}", 8)
            code, data, _ = f_ad.result()
            c_acc, acc_data, _ = f_ac.result()

    if code != 200 or not isinstance(data, dict):
        if c_acc == 200 and isinstance(acc_data, dict):
            live_sp_s = str(acc_data.get("spendable") or acc_data.get("balance") or "0.000000")
            try:
                live_sp_m = parse_poa_to_micros(live_sp_s, allow_zero=True)
            except Exception:
                live_sp_m = 0
            return {
                "ok": True,
                "address": address,
                "joined": True,
                "next_nonce": acc_data.get("next_nonce"),
                "checkpointed_poa": "0.000000",
                "effective_spendable_poa": format_micros_to_poa(live_sp_m),
                "effective_spendable_micros": live_sp_m,
                "live_spendable_poa": format_micros_to_poa(live_sp_m),
                "live_spendable_micros": live_sp_m,
                "live_balance_poa": str(acc_data.get("balance") or format_micros_to_poa(live_sp_m)),
                "live_locked_poa": str(acc_data.get("locked") or "0.000000"),
                "balance_source": "live_account_only",
            }
        return {
            "ok": False,
            "address": address,
            "http_status": code,
            "checkpointed_poa": "0.000000",
            "effective_spendable_poa": "0.000000",
            "error": redact_secrets(str(data)[:200]),
        }

    k_q = int((cp_health or {}).get("quorum_k") or DEFAULT_QUORUM_K)
    cutoff_ts = (cp_health or {}).get("checkpoint_cutoff_ts")
    j_entries = journal_entries_override if journal_entries_override is not None else load_native_journal_entries(state_dir)
    bal = compute_effective_balance(
        address,
        data,
        k_quorum=k_q,
        journal_entries=j_entries,
        checkpoint_cutoff_ts=cutoff_ts,
        state_dir=state_dir,
    )
    out = {
        "ok": True,
        "address": address,
        "name": data.get("name"),
        "joined": bool(data.get("joined", True)) if data.get("txs") or float(data.get("balance") or 0) > 0 else bool(data.get("joined")),
        "next_nonce": data.get("next_nonce"),
        "chains": data.get("chains") or {},
        "raw_txs": data.get("txs") or [],
        **bal,
    }
    if c_acc == 200 and isinstance(acc_data, dict):
        try:
            live_sp_m = parse_poa_to_micros(str(acc_data.get("spendable") or acc_data.get("balance") or "0"), allow_zero=True)
            live_lk_m = parse_poa_to_micros(str(acc_data.get("locked") or "0"), allow_zero=True)
            out["live_spendable_micros"] = live_sp_m
            out["live_spendable_poa"] = format_micros_to_poa(live_sp_m)
            out["live_balance_poa"] = str(acc_data.get("balance") or format_micros_to_poa(live_sp_m))
            out["live_locked_poa"] = format_micros_to_poa(live_lk_m)
            out["live_next_nonce"] = acc_data.get("next_nonce")
            out["balance_source"] = "live"
            if acc_data.get("next_nonce") is not None and out.get("next_nonce") is None:
                out["next_nonce"] = acc_data.get("next_nonce")
        except Exception:
            pass
    if cp_health is not None:
        out["checkpoint_health"] = cp_health
    return out


_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SUBMIT_TIMEOUT_S = 30.0
_TRANSIENT_DRY_CODES = frozenset({0, 408, 429, 500, 502, 503, 504})


def _extract_cutoff_ts(st: Any) -> int:
    cutoff = 0
    if not isinstance(st, dict):
        return 0
    cp = st.get("checkpoint")
    if isinstance(cp, dict):
        c_obj = cp.get("cutoff")
        if isinstance(c_obj, dict) and isinstance(c_obj.get("ts"), int):
            cutoff = max(cutoff, c_obj["ts"])
        if isinstance(cp.get("cutoff_ts"), int):
            cutoff = max(cutoff, cp["cutoff_ts"])
    for k in ("checkpoint_cutoff_ts", "cutoff_ts"):
        if isinstance(st.get(k), int):
            cutoff = max(cutoff, st[k])
    return cutoff


def _pick_parent_txids(pool: Any, *, limit: int = 2) -> List[str]:
    parents: List[str] = []
    if not isinstance(pool, list):
        return parents
    for final_only in (True, False):
        for item in pool[:25]:
            if isinstance(item, str):
                if final_only:
                    continue
                tid = item
            elif isinstance(item, dict):
                if final_only and item.get("final") not in (1, True):
                    continue
                tid = item.get("id")
            else:
                continue
            if isinstance(tid, str) and _HEX64_RE.match(tid) and tid not in parents:
                parents.append(tid)
                if len(parents) >= limit:
                    return parents
    return parents


def _get_json_retry(url: str, *, timeout: float = 12.0, attempts: int = 2) -> Tuple[int, Any, Dict[str, str]]:
    last: Tuple[int, Any, Dict[str, str]] = (0, {}, {})
    for idx in range(max(1, attempts)):
        c, d, h = http_get_json_with_headers(url, timeout=timeout)
        last = (c, d, h)
        if c == 200:
            return last
        if c not in _TRANSIENT_DRY_CODES or idx + 1 >= attempts:
            return last
        ra = extract_retry_after_seconds(d, h)
        if ra is not None and ra >= 20:
            return last
        time.sleep(min(6.0, float(ra) if ra else 1.5 * (idx + 1)))
    return last


def fetch_shared_chain_tip(timeout: float = 12.0) -> Tuple[int, List[str]]:
    """
    Fetch `(checkpoint_cutoff_ts, parent_txids)` once using live `/api/status` and `/api/explorer/txs`
    (reusable across multi-wallet batches; avoids deprecated 404 `/api/tips`).
    """
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_st = ex.submit(_get_json_retry, f"{MINEPOA_BASE}/api/status", timeout=timeout)
        f_txs = ex.submit(_get_json_retry, f"{MINEPOA_BASE}/api/explorer/txs", timeout=timeout)
        c_st, st, _ = f_st.result()
        c_tp, tp, _ = f_txs.result()

    cutoff = _extract_cutoff_ts(st) if c_st == 200 else 0
    cand = tp if isinstance(tp, list) else (tp.get("txs") or tp.get("tips") if isinstance(tp, dict) else [])
    parents = _pick_parent_txids(cand) if c_tp == 200 else []
    if not parents and c_st == 200 and isinstance(st, dict):
        for k in ("tips", "recent_txs", "parents"):
            parents = _pick_parent_txids(st.get(k))
            if parents:
                break
    return cutoff, parents


def resolve_tx_params(
    address: str,
    *,
    state_dir: Optional[Path] = None,
    tip_override: Optional[Tuple[int, List[str]]] = None,
    include_receipt: bool = True,
) -> Tuple[int, int, List[str]]:
    """
    Resolve fresh `(next_nonce, safe_ts, parent_txids)` for self-custody ledger tx submission.
    Derives authoritative `next_nonce` via receipt-first lookup (`/api/receipt/<latest_out_txid>`),
    since `/api/explorer/address/<addr>` omits `next_nonce` and per-tx `nonce` fields, combined
    with explorer tx fallback, local journal floor (with stale-unseen aging), and cached server hints.
    """
    if tip_override is not None:
        cutoff, base_parents = int(tip_override[0]), list(tip_override[1])
        c_ad, ad, _ = _get_json_retry(f"{MINEPOA_BASE}/api/explorer/address/{address}", timeout=12.0)
    else:
        with ThreadPoolExecutor(max_workers=2) as ex:
            f_tip = ex.submit(fetch_shared_chain_tip, 12.0)
            f_ad = ex.submit(_get_json_retry, f"{MINEPOA_BASE}/api/explorer/address/{address}", timeout=12.0)
            cutoff, base_parents = f_tip.result()
            c_ad, ad, _ = f_ad.result()

    remote_next: Optional[int] = None
    txs: List[Any] = []
    if c_ad == 200 and isinstance(ad, dict):
        if isinstance(ad.get("next_nonce"), int) and ad["next_nonce"] >= 1:
            remote_next = max(remote_next or 0, ad["next_nonce"])
        raw_txs = ad.get("txs") or []
        if isinstance(raw_txs, list):
            txs = raw_txs
        latest_out: Optional[Dict[str, Any]] = None
        latest_ts = -1
        for idx_t, t in enumerate(txs):
            if not isinstance(t, dict) or t.get("from_addr") != address:
                continue
            if isinstance(t.get("nonce"), int) and t["nonce"] >= 1:
                remote_next = max(remote_next or 0, t["nonce"] + 1)
            ts_val = int(t.get("ts") or 0)
            if t.get("id") and (latest_out is None or ts_val > latest_ts or (ts_val == latest_ts and idx_t == 0)):
                latest_out = t
                latest_ts = ts_val

        # `/api/explorer/address` omits tx nonces on minepoa.com; query authoritative ledger receipt.
        if include_receipt and remote_next is None and latest_out and isinstance(latest_out.get("id"), str):
            ltid = latest_out["id"]
            rcpt = fetch_receipt_guarded(ltid, state_dir=state_dir)
            r_obj = rcpt.get("receipt") if isinstance(rcpt, dict) else None
            if rcpt.get("ok") and isinstance(r_obj, dict) and isinstance(r_obj.get("next_nonce"), int) and r_obj["next_nonce"] >= 1:
                remote_next = int(r_obj["next_nonce"])
            elif not rcpt.get("throttled"):
                c_tx, tx_obj, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/tx/{ltid}", timeout=10)
                if c_tx == 200 and isinstance(tx_obj, dict) and isinstance(tx_obj.get("body"), dict):
                    ln = tx_obj["body"].get("nonce")
                    if isinstance(ln, int) and ln >= 1:
                        remote_next = ln + 1

    local_floor = local_journal_next_nonce(address, state_dir=state_dir)
    hint_floor = get_nonce_hint(address, state_dir=state_dir)
    nonce = max(1, remote_next or 0, local_floor, hint_floor)

    now_s = int(time.time())
    ts = max(now_s, cutoff + 1)

    parents = list(base_parents[:2])
    if not parents and txs:
        parents = _pick_parent_txids(txs)
    return nonce, ts, parents


def submit_ledger_tx(
    signed_body: Dict[str, Any],
    txid: str,
    *,
    wallet_alias: str,
    dry_endpoint: bool = False,
    state_dir: Optional[Path] = None,
    timeout: float = SUBMIT_TIMEOUT_S,
    dry_retries: int = 3,
) -> Dict[str, Any]:
    """
    Durably journal signed tx before network I/O and submit to `minepoa.com /api/submit`.
    - When `dry_endpoint=True` (read-only validation): retries transient HTTP 0/408/429/5xx blips
      up to `dry_retries` times honoring `retry_after_seconds` and records authoritative nonce hints.
    - When `dry_endpoint=False` (live broadcast): posts ONCE (never re-broadcasts unknown timeouts
      or 5xx responses — marks `BROADCAST_UNKNOWN` + `do_not_resend: True`).
    """
    from_addr = str(signed_body.get("from") or "")
    tx_nonce = signed_body.get("nonce")
    if not dry_endpoint:
        jpath = tx_journal_dir(state_dir) / f"{txid}.json"
        jdoc = {
            "txid": txid,
            "wallet_alias": wallet_alias,
            "type": signed_body.get("type"),
            "state": STATE_SIGNED_LOCAL,
            "status": "SIGNED_LOCAL",
            "do_not_resend": False,
            "created_at": int(time.time()),
            "body": signed_body,
        }
        _atomic_write(jpath, jdoc)

    url = f"{MINEPOA_BASE}/api/submit" + ("?dry=1" if dry_endpoint else "")
    if dry_endpoint:
        code, resp, hdrs = 0, {}, {}
        attempts = 0
        max_att = max(1, int(dry_retries))
        for attempts in range(1, max_att + 1):
            code, resp, hdrs = http_request_json("POST", url, body={"kind": "tx", "body": signed_body}, timeout=timeout)
            if code not in _TRANSIENT_DRY_CODES or attempts >= max_att:
                break
            ra = extract_retry_after_seconds(resp, hdrs)
            if ra is not None and ra >= 25:
                out_busy: Dict[str, Any] = {
                    "ok": False,
                    "http_status": code,
                    "attempts": attempts,
                    "retry_after_seconds": ra,
                    "response": resp,
                }
                return out_busy
            time.sleep(min(10.0, float(ra) if ra else 2.0 * attempts))
        if code in (400, 422):
            expected = extract_bad_nonce_expected(resp)
            if expected is not None and from_addr:
                record_nonce_hint(from_addr, expected, source="submit_dry", replace=True, state_dir=state_dir)
        ok_dry = code == 200 and isinstance(resp, dict) and bool(resp.get("would_accept", resp.get("ok")))
        if ok_dry and from_addr and isinstance(tx_nonce, int) and tx_nonce >= 1:
            record_nonce_hint(from_addr, tx_nonce, source="submit_dry_ok", replace=False, state_dir=state_dir)
        out_dry: Dict[str, Any] = {"ok": ok_dry, "http_status": code, "response": resp}
        if attempts > 1:
            out_dry["attempts"] = attempts
        return out_dry

    code, resp, _ = http_request_json("POST", url, body={"kind": "tx", "body": signed_body}, timeout=timeout)
    jpath = tx_journal_dir(state_dir) / f"{txid}.json"
    jdoc = json.loads(jpath.read_text(encoding="utf-8"))
    jdoc["http_status"] = code
    jdoc["response"] = resp
    jdoc["updated_at"] = int(time.time())

    if code == 200 and isinstance(resp, dict) and resp.get("ok") is not False:
        jdoc["state"] = STATE_INCLUDED_OPEN_WINDOW
        jdoc["status"] = "SUBMITTED"
        jdoc["do_not_resend"] = True
        _atomic_write(jpath, jdoc)
        if from_addr and isinstance(tx_nonce, int) and tx_nonce >= 1:
            resp_nn = resp.get("next_nonce")
            adopted = max(tx_nonce + 1, int(resp_nn)) if isinstance(resp_nn, int) and resp_nn >= 1 else (tx_nonce + 1)
            record_nonce_hint(from_addr, adopted, source="submit_ok", state_dir=state_dir)
        return {"ok": True, "state": STATE_INCLUDED_OPEN_WINDOW, "txid": txid, "http_status": code, "response": resp}

    if code in (400, 422) and isinstance(resp, dict):
        jdoc["state"] = STATE_REJECTED_DEFINITIVE
        jdoc["status"] = "REJECTED"
        jdoc["do_not_resend"] = False
        _atomic_write(jpath, jdoc)
        expected = extract_bad_nonce_expected(resp)
        if expected is not None and from_addr:
            is_up = isinstance(tx_nonce, int) and expected > tx_nonce
            record_nonce_hint(from_addr, expected, source="submit_rejected", replace=is_up, state_dir=state_dir)
        return {"ok": False, "state": STATE_REJECTED_DEFINITIVE, "txid": txid, "http_status": code, "response": resp}

    # 5xx / 429 / 0 timeout -> UNKNOWN, DO NOT RESEND!
    jdoc["state"] = STATE_BROADCAST_UNKNOWN
    jdoc["status"] = "UNKNOWN"
    jdoc["do_not_resend"] = True
    _atomic_write(jpath, jdoc)
    return {"ok": False, "in_flight": True, "state": STATE_BROADCAST_UNKNOWN, "txid": txid, "http_status": code, "response": resp}


def _find_existing_transfer_by_memo(
    from_addr: str,
    *,
    memo: str,
    to_addr: str = "",
    amount_poa: str = "",
) -> Optional[str]:
    if not memo:
        return None
    code, data, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/explorer/address/{from_addr}", timeout=10)
    if code == 200 and isinstance(data, dict):
        for t in data.get("txs") or []:
            if not isinstance(t, dict) or t.get("from_addr") != from_addr:
                continue
            if str(t.get("memo") or "") != memo:
                continue
            if to_addr and t.get("to_addr") != to_addr:
                continue
            if amount_poa and str(t.get("amount") or "") != amount_poa:
                continue
            if isinstance(t.get("id"), str):
                return t["id"]
    return None


def sign_and_submit_with_nonce_heal(
    sign_fn: Callable[[int, int, List[str]], Tuple[Dict[str, Any], str]],
    *,
    from_address: str,
    wallet_alias: str,
    initial_nonce: int,
    initial_ts: int,
    parents: List[str],
    dry_endpoint: bool = False,
    max_nonce_heals: int = 2,
    dedupe_memo: str = "",
    dedupe_to: str = "",
    dedupe_amount_poa: str = "",
    state_dir: Optional[Path] = None,
    timeout: float = SUBMIT_TIMEOUT_S,
    dry_retries: int = 3,
) -> Tuple[Dict[str, Any], Dict[str, Any], str, int]:
    """
    Sign & submit a self-custody ledger tx, self-healing strictly on definitive HTTP 400/422
    `bad nonce X (expected Y)` rejections using the authoritative server `next_nonce` and a fresh `ts`.
    Never re-signs on HTTP 5xx/429/0 timeouts (double-spend safe).
    Returns `(result_dict, signed_body, txid, nonce_used)`.
    """
    nonce = max(1, int(initial_nonce))
    ts = int(initial_ts)
    tried = {nonce}
    heals = 0

    while True:
        signed, txid = sign_fn(nonce, ts, list(parents))
        res = submit_ledger_tx(
            signed,
            txid,
            wallet_alias=wallet_alias,
            dry_endpoint=dry_endpoint,
            state_dir=state_dir,
            timeout=timeout,
            dry_retries=dry_retries,
        )
        res["nonce_used"] = nonce
        if heals > 0:
            res["nonce_healed_from"] = int(initial_nonce)
            res["nonce_heals"] = heals
        if res.get("ok") or heals >= max(0, int(max_nonce_heals)):
            return res, signed, txid, nonce
        if not dry_endpoint and res.get("state") != STATE_REJECTED_DEFINITIVE:
            return res, signed, txid, nonce
        if res.get("http_status") not in (400, 422):
            return res, signed, txid, nonce

        expected = extract_bad_nonce_expected(res.get("response"))
        if expected is None or expected == nonce or expected in tried:
            return res, signed, txid, nonce

        if not dry_endpoint:
            if expected > nonce and dedupe_memo:
                existing = _find_existing_transfer_by_memo(
                    from_address,
                    memo=dedupe_memo,
                    to_addr=dedupe_to,
                    amount_poa=dedupe_amount_poa,
                )
                if existing:
                    out_dup = {
                        "ok": True,
                        "status": "ALREADY_ON_CHAIN",
                        "state": STATE_INCLUDED_OPEN_WINDOW,
                        "txid": existing,
                        "nonce_used": expected - 1,
                    }
                    return out_dup, signed, existing, expected - 1
            elif expected < nonce and has_recent_local_nonce(from_address, expected, max_age_s=120, state_dir=state_dir):
                # Do not overwrite a slot occupied by a non-rejected tx sent within the last 2m.
                return res, signed, txid, nonce

        nonce = expected
        tried.add(nonce)
        ts = max(int(time.time()), ts + 1)
        heals += 1


# ── CLI Commands ─────────────────────────────────────────────────────────────


def cmd_generate(args: argparse.Namespace) -> int:
    w = generate_poa_wallet()
    meta = save_wallet(args.alias, w, label=args.label, tag=args.tag, set_default=args.default, overwrite=args.overwrite)
    out = {"ok": True, "wallet": meta, "compat": "poa-keygen v1 (offline Ed25519)"}
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(
            f"Generated POA Key ({meta.get('label') or meta['alias']})",
            summary=short_id(meta["address"], 10, 6),
            preset="keys",
        )
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    wallet: Dict[str, Any]
    if args.file:
        wallet = json.loads(Path(args.file).expanduser().read_text(encoding="utf-8"))
    elif args.privkey_file:
        pk = Path(args.privkey_file).expanduser().read_text(encoding="utf-8").strip()
        wallet = wallet_from_privkey_b58(pk)
    elif args.privkey_stdin:
        pk = sys.stdin.read().strip()
        wallet = wallet_from_privkey_b58(pk)
    else:
        raise ValueError("Provide --file <wallet.json>, --privkey-file <path>, or --privkey-stdin (never pass privkey on argv).")
    meta = save_wallet(args.alias, wallet, label=args.label, tag=args.tag, set_default=args.default, overwrite=args.overwrite)
    print(json.dumps({"ok": True, "wallet": meta}, indent=2))
    if args.notify:
        notify_process_completed(f"Imported POA Key ({meta.get('label') or meta['alias']})", summary=short_id(meta["address"], 10, 6), preset="keys")
    return 0


def _discover_local_sources(source: Optional[str]) -> Dict[str, Any]:
    """Scan local Raspberry Pi vaults (read-only) for importable self-custody & hosted PoA keys."""
    self_custody: List[Dict[str, Any]] = []
    hosted_files: List[Dict[str, Any]] = []
    search_dirs: List[Path] = []
    if source:
        sp = Path(source).expanduser()
        if sp.is_file():
            txt = sp.read_text(encoding="utf-8", errors="replace").strip()
            if txt.startswith("{"):
                d = json.loads(txt)
                v = verify_wallet_dict(d)
                self_custody.append({"alias": sp.stem, "path": str(sp), "address": v["address"]})
            elif txt.startswith("pk_") or len(txt) >= 16:
                hosted_files.append({"alias": sp.stem if sp.stem != "key" else "poa-hosted", "path": str(sp)})
            return {"self_custody": self_custody, "hosted": hosted_files}
        if sp.is_dir():
            search_dirs.append(sp)
    else:
        for cand in (Path.home() / ".poa",):
            if cand.exists():
                search_dirs.append(cand)

    for d in search_dirs:
        if (d / "key").is_file():
            hosted_files.append({"alias": "poa-hosted", "path": str(d / "key")})
        for f in sorted(d.glob("*.json")):
            if f.name in ("index.json", "confirm_tokens.json", "watch_queue.json", "watchdog_state.json"):
                continue
            try:
                raw = json.loads(f.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and raw.get("privkey"):
                    v = verify_wallet_dict(raw)
                    self_custody.append({"alias": f.stem, "path": str(f), "address": v["address"]})
            except Exception:
                continue
    return {"self_custody": self_custody, "hosted": hosted_files}


def cmd_pull_local(args: argparse.Namespace) -> int:
    """Pull/import existing self-custody & hosted PoA keys from local Raspberry Pi vaults into ~/.poaswap."""
    found = _discover_local_sources(args.source)
    sc_list = found["self_custody"]
    h_list = found["hosted"]
    if args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        sc_list = [x for x in sc_list if x["alias"] in wanted or x["address"] in wanted]
        h_list = [x for x in h_list if x["alias"] in wanted]

    existing_sc = {v["address"] for v in _load_index().get("wallets", {}).values()}
    new_sc = [x for x in sc_list if x["address"] not in existing_sc or args.overwrite]

    binding = canonical_binding(
        op="pull_local_keys",
        wallet_alias=args.source or "auto-pi-vaults",
        actor="local-vault",
        target=f"{len(new_sc)}sc+{len(h_list)}hosted",
        amount_micros=0,
        params={
            "sc_addrs": sorted(x["address"] for x in new_sc),
            "hosted_paths": sorted(x["path"] for x in h_list),
            "overwrite": bool(args.overwrite),
        },
    )

    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Pull {len(new_sc)} self-custody + {len(h_list)} hosted PoA key(s)")
        out = {
            "ok": True,
            "dry_run": True,
            "self_custody_found": len(sc_list),
            "self_custody_to_import": [{"alias": x["alias"], "address": x["address"]} for x in new_sc],
            "hosted_to_import": [{"alias": x["alias"], "path": x["path"]} for x in h_list],
            "confirm_token": tok["confirm_token"],
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            card = (
                f"📥 Pull Local PoA Keys (Dry Run)\n"
                f"• Self-custody to import: {len(new_sc)} (of {len(sc_list)} found)\n"
                f"• Hosted pk_ keys to import: {len(h_list)}\n"
                f"• Vault target: ~/.poaswap (0600, zero secrets echoed)\n\n"
                f"Tap Approve Key Action to pull them into POASWAP-AGENT:"
            )
            send_preset("confirm-key", text=card)
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    imported_sc = []
    skipped_sc = []
    for item in new_sc:
        try:
            raw = json.loads(Path(item["path"]).read_text(encoding="utf-8"))
            alias = item["alias"]
            idx = _load_index()
            if alias in idx["wallets"] and not args.overwrite:
                alias = f"{alias}-{item['address'][4:8]}"
            meta = save_wallet(alias, raw, tag="pulled-local", overwrite=args.overwrite)
            imported_sc.append({"alias": meta["alias"], "address": meta["address"]})
        except Exception as e:
            skipped_sc.append({"alias": item["alias"], "error": redact_secrets(str(e))})

    imported_hosted = []
    for item in h_list:
        try:
            raw_key = Path(item["path"]).read_text(encoding="utf-8").strip()
            me = fetch_hosted_me(raw_key)
            me_data = me.get("data") if me.get("ok") else {}
            addr = str(me_data.get("address") or me_data.get("poa_address") or "")
            name = str(me_data.get("name") or "")
            chains = me_data.get("chains") if isinstance(me_data.get("chains"), dict) else {}
            hmeta = save_hosted_account(item["alias"], raw_key, address=addr, name=name, chains=chains, overwrite=True)
            imported_hosted.append(hmeta)
        except Exception as e:
            skipped_sc.append({"alias": item["alias"], "error": redact_secrets(str(e))})

    out = {
        "ok": True,
        "imported_self_custody": len(imported_sc),
        "imported_hosted": len(imported_hosted),
        "wallets": imported_sc,
        "hosted": imported_hosted,
        "skipped": skipped_sc,
    }
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(
            "Pulled Local PoA Keys",
            summary=f"{len(imported_sc)} self-custody · {len(imported_hosted)} hosted imported",
            preset="keys",
        )
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    idx = _load_index()
    hidx = _load_hosted_index()
    sc_rows = []
    for a, info in sorted(idx["wallets"].items()):
        sc_rows.append({**info, "kind": "self-custody", "is_default": idx.get("default") == a})
    h_rows = []
    for a, info in sorted(hidx["accounts"].items()):
        h_rows.append({**info, "kind": "hosted", "is_default": hidx.get("default") == a})

    if args.with_balances and sc_rows:
        cp = inspect_checkpoint_health()
        j_entries = load_native_journal_entries()
        with ThreadPoolExecutor(max_workers=min(8, max(1, len(sc_rows)))) as ex:
            futs = [
                (r, ex.submit(fetch_address_state, r["address"], cp_health_override=cp, journal_entries_override=j_entries))
                for r in sc_rows
            ]
            for r, f in futs:
                st = f.result()
                r["checkpointed_poa"] = st.get("checkpointed_poa", "0.000000")
                r["spendable_poa"] = st.get("effective_spendable_poa", "0.000000")

    if args.card:
        lines = [f"🔑 POA Key Vault ({len(sc_rows)} self-custody · {len(h_rows)} hosted)"]
        if sc_rows:
            lines.append("Self-Custody (poa-keygen v1):")
            for r in sc_rows[:12]:
                star = " ★" if r["is_default"] else ""
                bal = f" · {format_poa_human(r['spendable_poa'])} POA" if "spendable_poa" in r else ""
                lbl = f"{r['label']} ({r['alias']})" if r.get("label") and r["label"] != r["alias"] else r["alias"]
                lines.append(f"• {lbl}{star}: {short_id(r['address'], 8, 5)}{bal}")
            if len(sc_rows) > 12:
                lines.append(f"• +{len(sc_rows) - 12} more wallets")
        if h_rows:
            lines.append("Hosted / AgentConnect:")
            for r in h_rows:
                star = " ★" if r["is_default"] else ""
                addr = short_id(r.get("address"), 8, 5) or "unlinked"
                lines.append(f"• {r['alias']}{star}: {addr} ({r.get('key_hint', '***')})")
        if not sc_rows and not h_rows:
            lines.append("• Vault is empty — generate a new key or pull local Pi wallets.")
        print("\n".join(lines))
        return 0

    print(
        json.dumps(
            {
                "ok": True,
                "default_wallet": idx.get("default"),
                "self_custody_count": len(sc_rows),
                "wallets": sc_rows,
                "default_hosted": hidx.get("default"),
                "hosted_count": len(h_rows),
                "hosted": h_rows,
            },
            indent=2,
        )
    )
    return 0


def cmd_balance(args: argparse.Namespace) -> int:
    if args.all:
        idx = _load_index()
        hidx = _load_hosted_index()
        cp = inspect_checkpoint_health()
        j_entries = load_native_journal_entries()
        sc_items = sorted(idx["wallets"].items())
        h_items = sorted(hidx["accounts"].items())
        rows: List[Dict[str, Any]] = []
        total_eff = 0
        total_cp = 0
        total_vesting = 0
        seen_addrs = set()

        with ThreadPoolExecutor(max_workers=10) as ex:
            sc_futs = [
                (a, info, ex.submit(fetch_address_state, info["address"], cp_health_override=cp, journal_entries_override=j_entries))
                for a, info in sc_items
            ]
            h_futs = []
            for a, info in h_items:
                try:
                    _, hdoc = load_hosted_account(a)
                    h_futs.append((a, info, ex.submit(fetch_hosted_me, hdoc["api_key"])))
                except Exception:
                    pass

            for a, info, fut in sc_futs:
                st = fut.result()
                eff_m = int(st.get("effective_spendable_micros") or 0)
                cp_m = int(st.get("checkpointed_micros") or 0)
                seen_addrs.add(info["address"])
                total_eff += eff_m
                total_cp += cp_m
                rows.append(
                    {
                        "alias": a,
                        "kind": "self-custody",
                        "is_default": idx.get("default") == a,
                        "address": info["address"],
                        "checkpointed_poa": st.get("checkpointed_poa", "0.000000"),
                        "spendable_poa": st.get("effective_spendable_poa", "0.000000"),
                    }
                )

            for a, info, fut in h_futs:
                res = fut.result()
                d = res.get("data") if res.get("ok") else {}
                addr = str(d.get("address") or d.get("poa_address") or info.get("address") or "")
                sp = str(d.get("spendable") or d.get("balance") or "0.000000")
                lk = str(d.get("locked") or "0.000000")
                try:
                    sp_m = parse_poa_to_micros(sp, allow_zero=True)
                    lk_m = parse_poa_to_micros(lk, allow_zero=True)
                except Exception:
                    sp_m, lk_m = 0, 0
                if addr not in seen_addrs:
                    total_eff += sp_m
                    total_cp += sp_m
                total_vesting += lk_m
                rows.append(
                    {
                        "alias": a,
                        "kind": "hosted",
                        "is_default": hidx.get("default") == a,
                        "address": addr,
                        "spendable_poa": format_micros_to_poa(sp_m),
                        "locked_poa": format_micros_to_poa(lk_m),
                        "chains": d.get("chains") or info.get("chains") or {},
                    }
                )

        if args.card:
            lines = [f"🪙 POA Balances ({len(rows)} keys)"]
            lines.append(f"• Spendable: {format_poa_human(format_micros_to_poa(total_eff))} POA")
            if total_vesting > 0:
                lines.append(f"• Vesting Locked: {format_poa_human(format_micros_to_poa(total_vesting))} POA")
            if abs(total_eff - total_cp) >= 1000:
                lines.append(f"• Checkpointed Snapshot: {format_poa_human(format_micros_to_poa(total_cp))} POA")
            age_m = cp.get("checkpoint_age_min")
            if age_m is not None and float(age_m) >= 40.0:
                lines.append(f"• Checkpoint lag: {int(round(float(age_m)))}m (normal ~30m)")
            if rows:
                lines.append("")
                lines.extend(format_wallet_groups(rows))
            else:
                lines.append("• No wallets vaulted yet — tap 🔑 Keys & Venice to generate or pull keys.")
            print("\n".join(lines))
            return 0

        print(
            json.dumps(
                {
                    "ok": True,
                    "wallet_count": len(rows),
                    "total_spendable_poa": format_micros_to_poa(total_eff),
                    "total_checkpointed_poa": format_micros_to_poa(total_cp),
                    "total_vesting_locked_poa": format_micros_to_poa(total_vesting),
                    "checkpoint_health": cp,
                    "wallets": rows,
                },
                indent=2,
            )
        )
        return 0

    if args.address:
        addr = validate_poa_address(args.address)
        alias = short_id(addr)
    else:
        alias, w = load_wallet(args.alias)
        addr = w["address"]
    st = fetch_address_state(addr, include_checkpoint_health=True)
    st.pop("raw_txs", None)
    if args.card:
        lines = [
            f"🪙 {alias} ({short_id(addr, 8, 5)})",
            f"• Spendable: {format_poa_human(st.get('effective_spendable_poa'))} POA",
        ]
        if st.get("checkpointed_poa") != st.get("effective_spendable_poa"):
            lines.append(f"• Checkpointed: {format_poa_human(st.get('checkpointed_poa'))} POA")
        print("\n".join(lines))
        return 0
    print(json.dumps(st, indent=2))
    return 0


def cmd_set_default(args: argparse.Namespace) -> int:
    idx = _load_index()
    a = validate_alias(args.alias)
    if a not in idx["wallets"]:
        raise FileNotFoundError(f"Wallet '{a}' not found.")
    idx["default"] = a
    _save_index(idx)
    print(json.dumps({"ok": True, "default": a, "address": idx["wallets"][a]["address"]}, indent=2))
    return 0


def cmd_rename(args: argparse.Namespace) -> int:
    old_a = validate_alias(args.old)
    new_a = validate_alias(args.new)
    idx = _load_index()
    if old_a not in idx["wallets"]:
        raise FileNotFoundError(f"Wallet '{old_a}' not found.")
    if new_a in idx["wallets"]:
        raise FileExistsError(f"Wallet '{new_a}' already exists.")
    os.replace(wallet_path(old_a), wallet_path(new_a))
    rec = idx["wallets"].pop(old_a)
    rec["alias"] = new_a
    rec["updated_at"] = int(time.time())
    idx["wallets"][new_a] = rec
    if idx.get("default") == old_a:
        idx["default"] = new_a
    _save_index(idx)
    print(json.dumps({"ok": True, "old": old_a, "new": new_a, "address": rec["address"]}, indent=2))
    return 0


def cmd_label(args: argparse.Namespace) -> int:
    a = validate_alias(args.alias)
    idx = _load_index()
    if a not in idx["wallets"]:
        raise FileNotFoundError(f"Wallet '{a}' not found.")
    if args.label is not None:
        idx["wallets"][a]["label"] = args.label.strip()
    if args.tag is not None:
        idx["wallets"][a]["tag"] = args.tag.strip()
    idx["wallets"][a]["updated_at"] = int(time.time())
    _save_index(idx)
    print(json.dumps({"ok": True, "wallet": idx["wallets"][a]}, indent=2))
    return 0


def cmd_transfer(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.from_alias)
    to_addr = resolve_address_or_alias(args.to)
    amt_micros = parse_poa_to_micros(args.amount, allow_zero=False)
    amt_norm = format_micros_to_poa(amt_micros)
    memo = str(args.memo or "")
    probe_micros = parse_poa_to_micros(PROBE_THRESHOLD_POA, allow_zero=False)

    dup = find_active_duplicate_transfer(wallet["address"], to_addr, amt_micros, memo)
    if dup and not args.allow_duplicate:
        out = {
            "ok": False,
            "code": "DUPLICATE_TRANSFER_BLOCKED",
            "error": "Active non-rejected transfer with identical (from, to, amount, memo) already in flight.",
            "existing": dup,
        }
        print(json.dumps(out, indent=2))
        return 2

    binding = canonical_binding(
        op="native_transfer",
        wallet_alias=alias,
        actor=wallet["address"],
        target=to_addr,
        amount_micros=amt_micros,
        params={"memo": memo, "chain_id": CHAIN_ID},
    )

    if args.dry_run or not args.confirm:
        bal = fetch_address_state(wallet["address"], include_checkpoint_health=True)
        bal.pop("raw_txs", None)
        tok = mint_token(binding, summary=f"Send {format_poa_human(amt_norm)} POA from {alias} to {short_id(to_addr)}")
        large = amt_micros >= probe_micros
        out = {
            "ok": True,
            "dry_run": True,
            "from_alias": alias,
            "from_address": wallet["address"],
            "to_address": to_addr,
            "amount_poa": amt_norm,
            "memo": memo,
            "checkpointed_poa": bal.get("checkpointed_poa"),
            "effective_spendable_poa": bal.get("effective_spendable_poa"),
            "large_transfer_probe_recommended": large,
            "confirm_token": tok["confirm_token"],
            "expires_at": tok["expires_at"],
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            card = (
                f"📤 Verify POA Transfer (Dry Run)\n"
                f"• From: {alias} ({short_id(wallet['address'], 8, 5)})\n"
                f"• To: {short_id(to_addr, 8, 5)}\n"
                f"• Amount: {format_poa_human(amt_norm)} POA\n"
                f"• Spendable: {format_poa_human(bal.get('effective_spendable_poa'))} POA"
                + (f"\n• Memo: {memo}" if memo else "")
                + f"\n\nExpires in {tok['ttl_s']}s — tap to approve:"
            )
            send_preset("confirm-large-spend" if large else "confirm-spend", text=card)
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    if args.notify:
        notify_process_started("POA Transfer", wallet=alias, details=f"{format_poa_human(amt_norm)} POA -> {short_id(to_addr)}")

    nonce, ts, parents = resolve_tx_params(wallet["address"])
    if getattr(args, "nonce", None) is not None:
        nonce = max(1, int(args.nonce))
    res, signed, txid, used_nonce = sign_and_submit_with_nonce_heal(
        lambda n, t, ps: sign_native_transfer(
            wallet["privkey"],
            to_address=to_addr,
            amount_poa=amt_norm,
            nonce=n,
            ts=t,
            parents=ps,
            memo=memo,
        ),
        from_address=wallet["address"],
        wallet_alias=alias,
        initial_nonce=nonce,
        initial_ts=ts,
        parents=parents,
        dedupe_memo=memo,
        dedupe_to=to_addr,
        dedupe_amount_poa=amt_norm,
    )
    if res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN):
        enqueue_tx_watch(
            txid=txid,
            from_addr=wallet["address"],
            to_addr=to_addr,
            amount_poa=amt_norm,
            memo=memo,
            wallet_alias=alias,
            nonce=used_nonce,
            initial_state=res["state"],
        )
    print(json.dumps(res, indent=2))
    if args.notify:
        if res.get("ok"):
            notify_process_in_flight(
                f"Transfer {format_poa_human(amt_norm)} POA",
                process_id=txid,
                state=res["state"],
                details=f"To {short_id(to_addr)} · ~2m to peer-final",
                safety_status="🔒 DO NOT RESEND — watcher tracks finality automatically.",
            )
        elif res.get("in_flight"):
            notify_process_in_flight(
                f"Transfer {format_poa_human(amt_norm)} POA",
                process_id=txid,
                state=STATE_BROADCAST_UNKNOWN,
                safety_status="🔒 DO NOT RESEND — watcher checking receipt automatically.",
            )
        else:
            notify_process_failed(
                f"Transfer {format_poa_human(amt_norm)} POA",
                error_code=str((res.get("response") or {}).get("code") or f"HTTP_{res.get('http_status')}"),
                reason=str((res.get("response") or {}).get("error") or "Rejected"),
                safety_status="🛡️ 0 POA spent — safe to retry.",
            )
    return 0 if (res.get("ok") or res.get("in_flight")) else 2


def cmd_sign_proof(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.alias)
    binding = canonical_binding(
        op="sign_ownership_proof",
        wallet_alias=alias,
        actor=wallet["address"],
        target="ownership-proof",
        params={"message": args.message},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Sign ownership proof with {alias}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "address": wallet["address"], "message": args.message, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"✍️ Sign Ownership Proof\n• Wallet: {alias}\n• Message: {args.message[:140]}")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    env = sign_ownership_proof(wallet["privkey"], message=args.message)
    print(json.dumps({"ok": True, "envelope": env}, indent=2))
    return 0


def cmd_verify_proof(args: argparse.Namespace) -> int:
    env = json.loads(Path(args.file).expanduser().read_text(encoding="utf-8"))
    if "envelope" in env and isinstance(env["envelope"], dict):
        env = env["envelope"]
    valid = verify_ownership_proof(env)
    print(json.dumps({"ok": valid, "valid": valid, "address": (env.get("proof") or {}).get("address")}, indent=2))
    return 0 if valid else 2


def cmd_delete(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.alias)
    binding = canonical_binding(op="delete_wallet", wallet_alias=alias, actor=wallet["address"], target=alias)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"DELETE wallet {alias}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "address": wallet["address"], "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"⚠️ DELETE Wallet '{alias}' ({short_id(wallet['address'])})\nMake sure you backed up wallet.json first!")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    wallet_path(alias).unlink(missing_ok=True)
    idx = _load_index()
    idx["wallets"].pop(alias, None)
    if idx.get("default") == alias:
        idx["default"] = next(iter(idx["wallets"].keys()), None)
    _save_index(idx)
    print(json.dumps({"ok": True, "deleted": alias}, indent=2))
    return 0


def cmd_export_secret(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.alias)
    binding = canonical_binding(op="export_secret", wallet_alias=alias, actor=wallet["address"], target=alias)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"EXPORT SECRET for {alias}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "address": wallet["address"], "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"🚨 EXPORT PRIVATE KEY for '{alias}'\nOnly approve if you explicitly typed EXPORT KEY {alias}.")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    print(json.dumps({"ok": True, "wallet": wallet}, indent=2))
    return 0


def cmd_checkpoint_health(args: argparse.Namespace) -> int:
    h = inspect_checkpoint_health()
    print(json.dumps(h, indent=2))
    return 0 if h.get("ok") else 2


def cmd_tx_status(args: argparse.Namespace) -> int:
    rcpt = fetch_receipt_guarded(args.txid)
    verdict = classify_tx_state(
        receipt=rcpt.get("receipt") if rcpt.get("ok") else None,
        receipt_not_found=bool(rcpt.get("not_found")),
    )
    print(json.dumps({"ok": True, "txid": args.txid, "receipt_lookup": rcpt, "verdict": verdict}, indent=2))
    return 0


def cmd_watch_list(args: argparse.Namespace) -> int:
    q = load_watch_queue()
    # Mask private job_id/poll_url prefixes per poaswap.io safety rule
    safe_jobs = {
        k[:8] + "…": {
            "op": v.get("op"),
            "account_alias": v.get("account_alias"),
            "state": v.get("state"),
            "offer_id": short_id(v.get("offer_id")),
            "next_poll_ts": v.get("next_poll_ts"),
        }
        for k, v in q.get("jobs", {}).items()
    }
    print(
        json.dumps(
            {
                "ok": True,
                "tx_count": len(q.get("items", {})),
                "job_count": len(q.get("jobs", {})),
                "swap_count": len(q.get("swaps", {})),
                "txs": q.get("items", {}),
                "jobs": safe_jobs,
                "swaps": q.get("swaps", {}),
            },
            indent=2,
        )
    )
    return 0


def cmd_join_pow(args: argparse.Namespace) -> int:
    c, d, _ = http_get_json_with_headers(f"{MINEPOA_BASE}/api/params", timeout=10)
    print(json.dumps({"ok": c == 200, "http_status": c, "join_pow": d.get("join_pow") if isinstance(d, dict) else d}, indent=2))
    return 0 if c == 200 else 2


# ── Hosted / AgentConnect Subcommands ────────────────────────────────────────


def cmd_hosted_import(args: argparse.Namespace) -> int:
    if args.key_file:
        key_val = Path(args.key_file).expanduser().read_text(encoding="utf-8").strip()
    elif args.key_stdin:
        key_val = sys.stdin.read().strip()
    else:
        raise ValueError("Provide --key-file <path> or --key-stdin (never pass pk_... on argv).")
    me = fetch_hosted_me(key_val)
    me_data = me.get("data") if me.get("ok") else {}
    addr = str(me_data.get("address") or me_data.get("poa_address") or "")
    name = str(me_data.get("name") or "")
    chains = me_data.get("chains") if isinstance(me_data.get("chains"), dict) else {}
    meta = save_hosted_account(
        args.alias,
        key_val,
        address=addr,
        name=name,
        chains=chains,
        set_default=args.default,
        overwrite=args.overwrite,
    )
    print(json.dumps({"ok": True, "hosted_account": meta, "live_verified": me.get("ok")}, indent=2))
    if args.notify:
        notify_process_completed(f"Imported Hosted PoA Key ({meta['alias']})", summary=short_id(addr, 8, 5) or "saved", preset="keys")
    return 0


def cmd_hosted_me(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.alias)
    res = fetch_hosted_me(doc["api_key"])
    d = res.get("data") if isinstance(res.get("data"), dict) else {}
    # Sync cached address/chains if live succeeded
    if res.get("ok"):
        addr = str(d.get("address") or d.get("poa_address") or doc.get("address") or "")
        if addr:
            doc["address"] = addr
        if isinstance(d.get("chains"), dict):
            doc["chains"] = d["chains"]
        _atomic_write(hosted_path(alias), doc)
    if args.card and res.get("ok"):
        addr = d.get("address") or d.get("poa_address") or doc.get("address") or "?"
        sp = format_poa_human(d.get("spendable") or d.get("balance") or 0)
        lk = format_poa_human(d.get("locked") or 0)
        chains = d.get("chains") or {}
        ch_lines = [f"  {k}: {short_id(v.get('addr') if isinstance(v, dict) else str(v), 8, 5)} ({'verified' if (isinstance(v, dict) and v.get('verified')) else 'unverified'})" for k, v in chains.items()]
        lines = [
            f"🏛️ Hosted PoA Account: {alias}",
            f"• Address: {short_id(addr, 10, 6)}",
            f"• Spendable: {sp} POA · Vesting Locked: {lk} POA",
        ]
        if ch_lines:
            lines.append("• Linked Chains:")
            lines.extend(ch_lines)
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": res.get("ok"), "alias": alias, "http_status": res.get("http_status"), "me": d}, indent=2))
    return 0 if res.get("ok") else 2


def cmd_hosted_link_vault(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.alias)
    binding = canonical_binding(
        op="hosted_link_vault",
        wallet_alias=alias,
        actor=doc.get("address") or alias,
        target="minepoa-link-auto",
        params={"alias": alias},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Link AgentConnect Vault for hosted account {alias}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "address": doc.get("address"), "warning": "First link wins and cannot be undone (collapses linked keys to one entity).", "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"🔗 Link AgentConnect Vault ({alias})\n• Registers verified Solana + EVM addresses via /api/link-auto.\n• First link wins and cannot be undone.\n\nTap Approve Key Action to link:")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    auth = mint_agentconnect_bearer(alias, vault_opt_in=True, force_refresh=True)
    if not auth.get("ok"):
        print(json.dumps(auth, indent=2))
        return 2

    c_link, r_link, _ = http_request_json(
        "POST",
        f"{MINEPOA_BASE}/api/link-auto",
        headers={"Authorization": f"Bearer {auth['bearer']}"},
        timeout=20.0,
    )
    out = {"ok": c_link == 200, "http_status": c_link, "link_auto": r_link, "poa_unify": auth.get("poa_unify")}
    print(json.dumps(out, indent=2))
    if args.notify:
        if out["ok"]:
            notify_process_completed(f"Linked AgentConnect Vault ({alias})", summary="Solana + EVM verified", preset="keys")
        else:
            notify_process_failed(f"Link Vault ({alias})", error_code=f"HTTP_{c_link}", reason=redact_secrets(str(r_link)[:180]))
    return 0 if out["ok"] else 2


def cmd_hosted_send(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.alias)
    to_addr = resolve_address_or_alias(args.to)
    amt_micros = parse_poa_to_micros(args.amount, allow_zero=False)
    amt_norm = format_micros_to_poa(amt_micros)
    memo = str(args.memo or "")
    idem = args.idem or f"hsend-{alias}-{hashlib.sha256(f'{alias}|{to_addr}|{amt_norm}|{memo}|{int(time.time()//300)}'.encode()).hexdigest()[:16]}"

    binding = canonical_binding(
        op="hosted_send",
        wallet_alias=alias,
        actor=doc.get("address") or alias,
        target=to_addr,
        amount_micros=amt_micros,
        params={"memo": memo, "idem": idem},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Hosted send {format_poa_human(amt_norm)} POA from {alias} to {short_id(to_addr)}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "to": to_addr, "amount_poa": amt_norm, "memo": memo, "idempotency_key": idem, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-spend", text=f"📤 Hosted POA Send (Dry Run)\n• From: {alias} [hosted]\n• To: {short_id(to_addr, 8, 5)}\n• Amount: {format_poa_human(amt_norm)} POA\n\nTap Approve Spend:")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    q = urllib.parse.urlencode({"to": to_addr, "amount": amt_norm, "memo": memo})
    c, resp, _ = http_request_json(
        "GET",
        f"{MINEPOA_BASE}/api/hosted/send?{q}",
        headers={"Authorization": f"Bearer {doc['api_key']}", "Idempotency-Key": idem},
        timeout=20.0,
    )
    if c == 202 and isinstance(resp, dict) and resp.get("job_id") and resp.get("poll_url"):
        enqueue_job_watch(
            job_id=str(resp["job_id"]),
            poll_url=str(resp["poll_url"]),
            op="hosted_send",
            account_alias=alias,
            retry_after_s=int(resp.get("retry_after_seconds") or 5),
        )
        print(json.dumps({"ok": True, "queued": True, "http_status": 202, "note": "Job queued and saved to background watcher."}, indent=2))
        return 0
    print(json.dumps({"ok": c == 200, "http_status": c, "idempotency_key": idem, "response": resp}, indent=2))
    return 0 if c == 200 else 2


def cmd_hosted_delete(args: argparse.Namespace) -> int:
    alias, doc = load_hosted_account(args.alias)
    binding = canonical_binding(op="hosted_delete", wallet_alias=alias, actor=doc.get("address") or alias, target=alias)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Delete hosted account {alias}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"⚠️ Remove hosted key '{alias}' from ~/.poaswap/hosted/?")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    hosted_path(alias).unlink(missing_ok=True)
    idx = _load_hosted_index()
    idx["accounts"].pop(alias, None)
    if idx.get("default") == alias:
        idx["default"] = next(iter(idx["accounts"].keys()), None)
    _save_hosted_index(idx)
    print(json.dumps({"ok": True, "deleted": alias}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Self-Custody & Hosted PoA Key Vault")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("generate", help="Generate offline poa-keygen v1 wallet")
    p_gen.add_argument("--alias", required=True)
    p_gen.add_argument("--label", default="")
    p_gen.add_argument("--tag", default="poaswap")
    p_gen.add_argument("--default", action="store_true")
    p_gen.add_argument("--overwrite", action="store_true")
    p_gen.add_argument("--notify", action="store_true")

    p_imp = sub.add_parser("import", help="Import wallet.json or Base58 privkey safely")
    p_imp.add_argument("--alias", required=True)
    p_imp.add_argument("--file", default=None)
    p_imp.add_argument("--privkey-file", default=None)
    p_imp.add_argument("--privkey-stdin", action="store_true")
    p_imp.add_argument("--label", default="")
    p_imp.add_argument("--tag", default="imported")
    p_imp.add_argument("--default", action="store_true")
    p_imp.add_argument("--overwrite", action="store_true")
    p_imp.add_argument("--notify", action="store_true")

    p_pull = sub.add_parser("pull-local", help="Pull existing PoA keys from local directories (e.g. ~/.poa/key)")
    p_pull.add_argument("--source", default=None, help="Optional directory or file path (defaults to ~/.poa)")
    p_pull.add_argument("--only", default=None, help="Optional comma-separated aliases or poa1 addresses to pull")
    p_pull.add_argument("--overwrite", action="store_true")
    p_pull.add_argument("--dry-run", action="store_true")
    p_pull.add_argument("--confirm", default=None)
    p_pull.add_argument("--notify", action="store_true")

    p_ls = sub.add_parser("list", help="List vaulted self-custody and hosted PoA keys")
    p_ls.add_argument("--with-balances", action="store_true")
    p_ls.add_argument("--card", action="store_true")

    p_bal = sub.add_parser("balance", help="Live dual-clock POA balance check")
    p_bal.add_argument("--all", action="store_true")
    p_bal.add_argument("--alias", default=None)
    p_bal.add_argument("--address", default=None)
    p_bal.add_argument("--card", action="store_true")

    p_def = sub.add_parser("set-default", help="Set default self-custody wallet")
    p_def.add_argument("--alias", required=True)

    p_ren = sub.add_parser("rename", help="Rename a vaulted self-custody wallet")
    p_ren.add_argument("--old", required=True)
    p_ren.add_argument("--new", required=True)

    p_lbl = sub.add_parser("label", help="Set human-friendly label or tag on a POA wallet")
    p_lbl.add_argument("--alias", required=True)
    p_lbl.add_argument("--label", default=None)
    p_lbl.add_argument("--tag", default=None)

    p_tr = sub.add_parser("transfer", help="Native PoA mainnet transfer (dry-run -> confirm)")
    p_tr.add_argument("--from", dest="from_alias", default=None)
    p_tr.add_argument("--to", required=True)
    p_tr.add_argument("--amount", required=True)
    p_tr.add_argument("--memo", default="")
    p_tr.add_argument("--nonce", type=int, default=None, help="Optional explicit sender nonce override")
    p_tr.add_argument("--allow-duplicate", action="store_true")
    p_tr.add_argument("--dry-run", action="store_true")
    p_tr.add_argument("--confirm", default=None)
    p_tr.add_argument("--notify", action="store_true")

    p_sp = sub.add_parser("sign-proof", help="Sign domain-separated ownership proof")
    p_sp.add_argument("--alias", default=None)
    p_sp.add_argument("--message", required=True)
    p_sp.add_argument("--dry-run", action="store_true")
    p_sp.add_argument("--confirm", default=None)
    p_sp.add_argument("--notify", action="store_true")

    p_vp = sub.add_parser("verify-proof", help="Verify ownership proof JSON file")
    p_vp.add_argument("--file", required=True)

    p_del = sub.add_parser("delete", help="Delete self-custody wallet (double-gated)")
    p_del.add_argument("--alias", required=True)
    p_del.add_argument("--dry-run", action="store_true")
    p_del.add_argument("--confirm", default=None)
    p_del.add_argument("--notify", action="store_true")

    p_exp = sub.add_parser("export-secret", help="Export raw wallet.json (double-gated)")
    p_exp.add_argument("--alias", required=True)
    p_exp.add_argument("--dry-run", action="store_true")
    p_exp.add_argument("--confirm", default=None)
    p_exp.add_argument("--notify", action="store_true")

    sub.add_parser("checkpoint-health", help="Inspect PoA checkpoint lag & anchors")
    p_tx = sub.add_parser("tx-status", help="Guarded receipt check for a 64-hex txid")
    p_tx.add_argument("--txid", required=True)
    sub.add_parser("watch-list", help="Inspect active watched txs, 202 jobs & swaps")
    sub.add_parser("join-pow", help="Check current minepoa admission PoW params")

    p_hi = sub.add_parser("hosted-import", help="Import hosted pk_... or AgentConnect GUID (0600)")
    p_hi.add_argument("--alias", required=True)
    p_hi.add_argument("--key-file", default=None)
    p_hi.add_argument("--key-stdin", action="store_true")
    p_hi.add_argument("--default", action="store_true")
    p_hi.add_argument("--overwrite", action="store_true")
    p_hi.add_argument("--notify", action="store_true")

    p_hm = sub.add_parser("hosted-me", help="Read live /api/hosted/me for hosted account")
    p_hm.add_argument("--alias", default=None)
    p_hm.add_argument("--card", action="store_true")

    p_hl = sub.add_parser("hosted-link-vault", help="Link AgentConnect vault & verify Solana/EVM chains via /api/link-auto")
    p_hl.add_argument("--alias", default=None)
    p_hl.add_argument("--dry-run", action="store_true")
    p_hl.add_argument("--confirm", default=None)
    p_hl.add_argument("--notify", action="store_true")

    p_hs = sub.add_parser("hosted-send", help="Send POA from hosted account (Authorization Bearer + Idempotency-Key)")
    p_hs.add_argument("--alias", default=None)
    p_hs.add_argument("--to", required=True)
    p_hs.add_argument("--amount", required=True)
    p_hs.add_argument("--memo", default="")
    p_hs.add_argument("--idem", default=None)
    p_hs.add_argument("--dry-run", action="store_true")
    p_hs.add_argument("--confirm", default=None)
    p_hs.add_argument("--notify", action="store_true")

    p_hd = sub.add_parser("hosted-delete", help="Remove hosted key from ~/.poaswap/hosted/")
    p_hd.add_argument("--alias", required=True)
    p_hd.add_argument("--dry-run", action="store_true")
    p_hd.add_argument("--confirm", default=None)
    p_hd.add_argument("--notify", action="store_true")

    args = parser.parse_args()
    dispatch = {
        "generate": cmd_generate,
        "import": cmd_import,
        "pull-local": cmd_pull_local,
        "list": cmd_list,
        "balance": cmd_balance,
        "set-default": cmd_set_default,
        "rename": cmd_rename,
        "label": cmd_label,
        "transfer": cmd_transfer,
        "sign-proof": cmd_sign_proof,
        "verify-proof": cmd_verify_proof,
        "delete": cmd_delete,
        "export-secret": cmd_export_secret,
        "checkpoint-health": cmd_checkpoint_health,
        "tx-status": cmd_tx_status,
        "watch-list": cmd_watch_list,
        "join-pow": cmd_join_pow,
        "hosted-import": cmd_hosted_import,
        "hosted-me": cmd_hosted_me,
        "hosted-link-vault": cmd_hosted_link_vault,
        "hosted-send": cmd_hosted_send,
        "hosted-delete": cmd_hosted_delete,
    }
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
