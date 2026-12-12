#!/usr/bin/env python3
"""
poa_confirm.py — Single-use, time-limited HMAC confirmation tokens (`psw1_<32hex>`).

Every POA-spending, swap-executing, Emblem-withdrawing, key-mutating, or Venice-key-applying
action MUST first run in dry-run mode to mint a token cryptographically bound to the exact
operation, wallet/account, actor, target, integer micro-POA amount, and canonical parameters hash.
Execution fails closed unless the exact valid token is supplied with `--confirm <token>` within TTL.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_crypto import canonical_json

TOKEN_PREFIX = "psw1_"
TOKEN_RE = re.compile(r"^psw1_[0-9a-f]{32}$")
DEFAULT_TTL_S = 180
MIN_TTL_S = 60
MAX_TTL_S = 300


def get_state_dir() -> Path:
    base = os.environ.get("POASWAP_HOME")
    p = Path(base) if base else (Path.home() / ".poaswap")
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except Exception:
        pass
    return p


def _secret_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "confirm_secret"


def _store_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "confirm_tokens.json"


def _ensure_secret(state_dir: Optional[Path] = None) -> bytes:
    sp = _secret_path(state_dir)
    if sp.exists():
        raw = sp.read_bytes().strip()
        if len(raw) >= 32:
            return raw
    secret = secrets.token_hex(32).encode("ascii")
    sp.write_bytes(secret + b"\n")
    try:
        os.chmod(sp, 0o600)
    except Exception:
        pass
    return secret


def _load_store(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    path = _store_path(state_dir)
    if not path.exists():
        return {"tokens": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("tokens"), dict):
            return data
    except Exception:
        pass
    return {"tokens": {}}


def _save_store(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    path = _store_path(state_dir)
    tmp = path.parent / f".confirm_tmp_{os.getpid()}_{secrets.token_hex(4)}.json"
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


def canonical_binding(
    *,
    op: str,
    wallet_alias: str,
    actor: str,
    target: str,
    amount_micros: int = 0,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministic binding object tying a confirm token to exact spend/swap/key fields."""
    params_hash = hashlib.sha256(canonical_json(params or {}).encode("utf-8")).hexdigest()
    return {
        "op": str(op).strip().lower(),
        "wallet_alias": str(wallet_alias).strip(),
        "actor": str(actor).strip(),
        "target": str(target).strip(),
        "amount_micros": int(amount_micros),
        "params_sha256": params_hash,
    }


def _compute_mac(secret: bytes, token: str, binding: Dict[str, Any], expires_at: int) -> str:
    msg = f"{token}|{expires_at}|{canonical_json(binding)}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def mint_token(
    binding: Dict[str, Any],
    *,
    ttl_s: int = DEFAULT_TTL_S,
    summary: str = "",
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
    allow_short_ttl: bool = False,
    allow_long_ttl: bool = False,
) -> Dict[str, Any]:
    now_ts = int(now if now is not None else time.time())
    low = 1 if allow_short_ttl else MIN_TTL_S
    high = 1800 if allow_long_ttl else MAX_TTL_S
    ttl = max(low, min(high, int(ttl_s)))
    expires_at = now_ts + ttl
    token = TOKEN_PREFIX + secrets.token_hex(16)
    secret = _ensure_secret(state_dir)
    mac = _compute_mac(secret, token, binding, expires_at)

    store = _load_store(state_dir)
    tokens = store["tokens"]
    for k in list(tokens.keys()):
        if tokens[k].get("expires_at", 0) < now_ts:
            del tokens[k]

    tokens[token] = {
        "binding": binding,
        "expires_at": expires_at,
        "created_at": now_ts,
        "mac": mac,
        "summary": summary,
        "consumed": False,
    }
    _save_store(store, state_dir)
    return {
        "confirm_token": token,
        "expires_at": expires_at,
        "ttl_s": ttl,
        "binding": binding,
        "summary": summary,
    }


def _resolve_min_age_s(state_dir: Optional[Path] = None, explicit: Optional[int] = None) -> int:
    if explicit is not None:
        return max(0, int(explicit))
    env_val = os.environ.get("POA_CONFIRM_MIN_AGE_S")
    if env_val is not None and env_val.strip() != "":
        try:
            return max(0, int(env_val.strip()))
        except ValueError:
            return 0
    # When running against the default live ~/.poaswap state dir (not temp test dirs),
    # fall back to the Hermes profile .env so subprocess env filtering cannot bypass the guard.
    poaswap_home = os.environ.get("POASWAP_HOME")
    default_home = Path.home() / ".poaswap"
    is_live_default = (state_dir is None) and (not poaswap_home or Path(poaswap_home).expanduser().resolve() == default_home.resolve())
    if is_live_default:
        prof = os.environ.get("POA_PROFILE_NAME", "poaswap").strip() or "poaswap"
        env_path = Path.home() / ".hermes" / "profiles" / prof / ".env"
        if env_path.is_file():
            try:
                for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    s = line.strip()
                    if s.startswith("POA_CONFIRM_MIN_AGE_S="):
                        return max(0, int(s.split("=", 1)[1].strip().strip('"').strip("'")))
            except Exception:
                pass
    return 0


def verify_and_consume(
    token: Optional[str],
    expected_binding: Dict[str, Any],
    *,
    state_dir: Optional[Path] = None,
    now: Optional[int] = None,
    consume: bool = True,
    min_age_s: Optional[int] = None,
) -> Tuple[bool, str, str]:
    if not token:
        return False, "CONFIRM_MISSING", "Missing --confirm token. Run --dry-run first and get user button approval."
    if not isinstance(token, str) or not TOKEN_RE.match(token.strip()):
        return False, "CONFIRM_MALFORMED", "Confirm token must match psw1_<32 hex> from a --dry-run preview."
    tok = token.strip()
    now_ts = int(now if now is not None else time.time())
    store = _load_store(state_dir)
    rec = store["tokens"].get(tok)
    if not rec:
        return False, "CONFIRM_UNKNOWN", "Confirm token not found or already consumed/discarded."
    if rec.get("consumed"):
        return False, "CONFIRM_CONSUMED", "Confirm token was already used."
    expires_at = int(rec.get("expires_at", 0))
    if now_ts > expires_at:
        del store["tokens"][tok]
        _save_store(store, state_dir)
        return False, "CONFIRM_EXPIRED", "Confirm token expired. Re-run --dry-run for a fresh quote and button approval."

    eff_min_age = _resolve_min_age_s(state_dir=state_dir, explicit=min_age_s)
    if eff_min_age > 0:
        age_s = now_ts - int(rec.get("created_at") or 0)
        if age_s < eff_min_age:
            return (
                False,
                "CONFIRM_TOO_FAST",
                f"Refused immediate self-confirmation ({age_s}s < {eff_min_age}s). STOP and wait for the user to tap the Telegram approval button.",
            )

    secret = _ensure_secret(state_dir)
    stored_binding = rec.get("binding", {})
    expected_mac = _compute_mac(secret, tok, stored_binding, expires_at)
    if not hmac.compare_digest(str(rec.get("mac", "")), expected_mac):
        return False, "CONFIRM_TAMPERED", "Confirm token HMAC verification failed."

    if canonical_json(stored_binding) != canonical_json(expected_binding):
        return (
            False,
            "CONFIRM_MISMATCH",
            "Confirm token does not match this exact operation, wallet, target, amount, or parameters.",
        )

    if consume:
        del store["tokens"][tok]
        _save_store(store, state_dir)
    return True, "OK", "Confirmed"


def list_pending(state_dir: Optional[Path] = None, now: Optional[int] = None) -> Dict[str, Any]:
    now_ts = int(now if now is not None else time.time())
    store = _load_store(state_dir)
    active = []
    for tok, rec in list(store["tokens"].items()):
        if rec.get("expires_at", 0) >= now_ts and not rec.get("consumed"):
            active.append(
                {
                    "token_prefix": tok[:11] + "...",
                    "op": rec.get("binding", {}).get("op"),
                    "wallet_alias": rec.get("binding", {}).get("wallet_alias"),
                    "target": rec.get("binding", {}).get("target"),
                    "amount_micros": rec.get("binding", {}).get("amount_micros"),
                    "expires_in_s": rec["expires_at"] - now_ts,
                    "summary": rec.get("summary", ""),
                }
            )
    return {"pending_count": len(active), "pending": active}


def cancel_all(state_dir: Optional[Path] = None) -> int:
    store = _load_store(state_dir)
    count = len(store["tokens"])
    store["tokens"] = {}
    _save_store(store, state_dir)
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect or cancel pending POASwap confirmation tokens")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="List active unconsumed confirm tokens (masked)")
    sub.add_parser("cancel-all", help="Discard all pending confirm tokens")
    args = parser.parse_args()
    if args.cmd == "list":
        print(json.dumps(list_pending(), indent=2))
        return 0
    if args.cmd == "cancel-all":
        n = cancel_all()
        print(json.dumps({"ok": True, "cancelled": n}, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
