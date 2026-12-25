#!/usr/bin/env python3
"""
poa_crypto.py — Canonical Proof of Agent (PoA) & POASwap cryptography.

100% compatible with:
- https://maximusmaximus.github.io/poa-keygen/ (wallet.json v1)
- minepoa.com/client/poa.mjs (native Ed25519 / Base58 / canonical JSON txs:
  transfer, swap-offer, swap-cancel, chains-update, identity-link)
- poaswap.io (poaswap-intent-v1 RFQ buy intent & intent cancel signing)

Zero network calls; strict refusal of blind-signing dangerous protocol payloads;
comprehensive secret redaction.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_INDEX = {ch: idx for idx, ch in enumerate(B58_ALPHABET)}

CHAIN_ID = "poa-mainnet-1"
PROOF_DOMAIN = "poa-agent.ownership-proof.v1"
SWAP_CHAINS = frozenset({"solana", "ethereum", "base"})
SWAP_V2_NATIVE_ASSETS = {"solana": "SOL", "ethereum": "ETH", "base": "ETH"}
SWAP_V2_MIN_WANT = {"solana": "0.001", "ethereum": "0.0001", "base": "0.00001"}
MAX_AMOUNT_MICROS = (1 << 127) - 1
_CTRL_OR_SURROGATE_RE = re.compile(r"[\x00-\x1f\ud800-\udfff]")
_MULTILINE_CTRL_OR_SURROGATE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\ud800-\udfff]")


class CryptoError(ValueError):
    """Structured error raised on invalid keys, amounts, or canonical encoding."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


def b58encode(data: bytes) -> str:
    """Bitcoin-alphabet Base58 encoder matching poa.mjs and poa-keygen."""
    n = int.from_bytes(data, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(B58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def b58decode(text: str, expected_len: Optional[int] = None) -> bytes:
    """Strict Base58 decoder (rejects non-canonical or invalid characters)."""
    if not isinstance(text, str) or not text or len(text) > 160:
        raise CryptoError("BAD_BASE58", "Base58 string must be 1..160 chars")
    n = 0
    for ch in text:
        val = B58_INDEX.get(ch)
        if val is None:
            raise CryptoError("BAD_BASE58", f"Invalid Base58 character: {ch!r}")
        n = n * 58 + val
    raw = b"" if n == 0 else n.to_bytes((n.bit_length() + 7) // 8, "big")
    leading_zeros = 0
    for ch in text:
        if ch == "1":
            leading_zeros += 1
        else:
            break
    out = (b"\x00" * leading_zeros) + raw
    if expected_len is not None and len(out) != expected_len:
        raise CryptoError(
            "BAD_BASE58_LENGTH",
            f"Expected {expected_len} bytes, got {len(out)}",
        )
    if b58encode(out) != text:
        raise CryptoError("NON_CANONICAL_BASE58", "Base58 encoding is not canonical")
    return out


def _utf16_sort_key(s: str) -> bytes:
    """Match JavaScript's UTF-16 code unit ordering for Object.keys().sort()."""
    return s.encode("utf-16-be")


def canonical_json(value: Any, depth: int = 0) -> str:
    """
    Deterministic sorted-key whitespace-free JSON matching minepoa.com `canonical()`,
    poadomains.link `multilineText()`, and poaswap.io intent canonicalization.
    Allows LF (`\\n`) inside string values; rejects other control chars, lone surrogates,
    control chars in object keys, unsafe keys, and floats.
    """
    if depth > 24:
        raise CryptoError("JSON_DEPTH", "JSON nesting depth exceeded 24")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > (1 << 53) - 1:
            raise CryptoError("JSON_INTEGER", "Integer outside JS safe integer range")
        return str(value)
    if isinstance(value, float):
        raise CryptoError("JSON_FLOAT_FORBIDDEN", "Floats forbidden in canonical POA JSON")
    if isinstance(value, str):
        if len(value) > 1_000_000 or _MULTILINE_CTRL_OR_SURROGATE_RE.search(value):
            raise CryptoError(
                "JSON_STRING",
                "Invalid string control/surrogate char or length "
                "(LF \\n allowed in values; CR \\r, tab \\t, other 0x00-0x1f controls, and lone surrogates forbidden)",
            )
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item, depth + 1) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for k in sorted(value.keys(), key=_utf16_sort_key):
            if not isinstance(k, str) or len(k) > 1024 or _CTRL_OR_SURROGATE_RE.search(k):
                raise CryptoError("JSON_KEY", f"Invalid object key: {k!r}")
            if k in ("__proto__", "prototype", "constructor"):
                raise CryptoError("UNSAFE_KEY", f"Unsafe key rejected: {k}")
            items.append(json.dumps(k, ensure_ascii=False) + ":" + canonical_json(value[k], depth + 1))
        return "{" + ",".join(items) + "}"
    raise CryptoError("JSON_TYPE", f"Unsupported type for canonical JSON: {type(value).__name__}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_poa_to_micros(amount_str: str, allow_zero: bool = False) -> int:
    """Convert decimal POA string (up to 6 decimal places) to exact integer micros."""
    if not isinstance(amount_str, str):
        raise CryptoError("BAD_AMOUNT", "Amount must be a decimal string")
    s = amount_str.strip().replace(",", "")
    if not re.match(r"^(0|[1-9][0-9]{0,12})(?:\.[0-9]{1,6})?$", s):
        raise CryptoError("BAD_AMOUNT", f"Invalid POA decimal amount: {amount_str!r}")
    if "." in s:
        whole, frac = s.split(".", 1)
    else:
        whole, frac = s, ""
    micros = int(whole) * 1_000_000 + int(frac.ljust(6, "0"))
    if micros > MAX_AMOUNT_MICROS or (not allow_zero and micros <= 0):
        raise CryptoError("BAD_AMOUNT", f"POA amount out of bounds: {amount_str!r}")
    return micros


def format_micros_to_poa(micros: int) -> str:
    """Format exact integer micros as six-decimal POA string (e.g. '100.000000')."""
    if not isinstance(micros, int) or micros < 0 or micros > MAX_AMOUNT_MICROS:
        raise CryptoError("BAD_AMOUNT", f"Invalid micros integer: {micros!r}")
    whole, frac = divmod(micros, 1_000_000)
    return f"{whole}.{frac:06d}"


def address_from_pubkey_bytes(pub_bytes: bytes) -> str:
    if len(pub_bytes) != 32:
        raise CryptoError("BAD_PUBKEY", "Ed25519 public key must be 32 bytes")
    return "poa1" + b58encode(pub_bytes)


def pubkey_bytes_from_address(address: str) -> bytes:
    if not isinstance(address, str) or not address.startswith("poa1"):
        raise CryptoError("BAD_ADDRESS", f"Address must start with 'poa1': {address!r}")
    return b58decode(address[4:], expected_len=32)


def validate_poa_address(address: str) -> str:
    """Validate and return a canonical poa1... address."""
    raw = pubkey_bytes_from_address(address)
    canonical_addr = address_from_pubkey_bytes(raw)
    if canonical_addr != address:
        raise CryptoError("BAD_ADDRESS", "Address Base58 is not canonical")
    return canonical_addr


def keypair_from_seed(seed: bytes, created: Optional[str] = None, invited_by: Optional[str] = None) -> Dict[str, Any]:
    """
    Derive an exact poa-keygen wallet.json v1 dictionary from a 32-byte Ed25519 seed.
    100% offline.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise CryptoError("BAD_SEED", "Ed25519 seed must be exactly 32 bytes")
    seed_bytes = bytes(seed)
    priv_obj = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    pub_bytes = priv_obj.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b58 = b58encode(pub_bytes)
    priv_b58 = b58encode(seed_bytes)
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    created_iso = created or (now_utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now_utc.microsecond // 1000:03d}Z")
    return {
        "version": 1,
        "address": "poa1" + pub_b58,
        "pubkey": pub_b58,
        "privkey": priv_b58,
        "created": created_iso,
        "invited_by": invited_by,
    }


def generate_poa_wallet() -> Dict[str, Any]:
    """Generate a brand-new offline poa-keygen compatible wallet.json v1 dict."""
    return keypair_from_seed(secrets.token_bytes(32))


def wallet_from_privkey_b58(privkey_b58: str, created: Optional[str] = None, invited_by: Optional[str] = None) -> Dict[str, Any]:
    """Derive wallet.json v1 from a Base58-encoded 32-byte Ed25519 seed."""
    seed = b58decode(privkey_b58.strip(), expected_len=32)
    return keypair_from_seed(seed, created=created, invited_by=invited_by)


def verify_wallet_dict(wallet: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a wallet.json dict and confirm privkey derives pubkey and address."""
    if not isinstance(wallet, dict) or not wallet.get("privkey"):
        raise CryptoError("BAD_WALLET", "Wallet must be a JSON object with 'privkey'")
    derived = wallet_from_privkey_b58(
        str(wallet["privkey"]),
        created=wallet.get("created"),
        invited_by=wallet.get("invited_by"),
    )
    if wallet.get("address") and wallet["address"] != derived["address"]:
        raise CryptoError("WALLET_ADDRESS_MISMATCH", "Stored address does not match privkey")
    if wallet.get("pubkey") and wallet["pubkey"] != derived["pubkey"]:
        raise CryptoError("WALLET_PUBKEY_MISMATCH", "Stored pubkey does not match privkey")
    return derived


def ed25519_sign_b58(privkey_b58: str, payload: bytes) -> str:
    seed = b58decode(privkey_b58.strip(), expected_len=32)
    priv_obj = Ed25519PrivateKey.from_private_bytes(seed)
    return b58encode(priv_obj.sign(payload))


def ed25519_verify_b58(address: str, payload: bytes, sig_b58: str) -> bool:
    try:
        pub_bytes = pubkey_bytes_from_address(address)
        sig_bytes = b58decode(sig_b58.strip(), expected_len=64)
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, payload)
        return True
    except Exception:
        return False


def _validate_tx_envelope(nonce: int, ts: int, parents: List[str], *, allow_empty_parents: bool = False) -> None:
    if not isinstance(nonce, int) or nonce < 1:
        raise CryptoError("BAD_NONCE", "Transaction nonce must be >= 1")
    if not isinstance(ts, int) or ts < 1:
        raise CryptoError("BAD_TS", "Timestamp must be positive unix seconds")
    if not isinstance(parents, list) or len(parents) > 2:
        raise CryptoError("BAD_PARENTS", "Transaction requires 0..2 parent txids")
    if not allow_empty_parents and len(parents) == 0:
        raise CryptoError("BAD_PARENTS", "Transaction requires 1..2 parent txids")
    if len(set(parents)) != len(parents):
        raise CryptoError("BAD_PARENTS", "Duplicate parent txid")
    for p in parents:
        if not isinstance(p, str) or not re.match(r"^[0-9a-f]{64}$", p):
            raise CryptoError("BAD_PARENTS", f"Invalid parent txid: {p!r}")


def _sign_ledger_tx(privkey_b58: str, unsigned: Dict[str, Any]) -> Tuple[Dict[str, Any], str]:
    wallet = wallet_from_privkey_b58(privkey_b58)
    if unsigned.get("from") != wallet["address"]:
        raise CryptoError("TX_FROM_MISMATCH", "tx.from does not match wallet address")
    preimage = canonical_json(unsigned).encode("utf-8")
    txid = sha256_hex(preimage)
    sig_b58 = ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, sig_b58):
        raise CryptoError("SELF_VERIFY_FAILED", "Ledger tx signature self-verification failed")
    signed = dict(unsigned)
    signed["sig"] = sig_b58
    return signed, txid


def sign_native_transfer(
    privkey_b58: str,
    *,
    to_address: str,
    amount_poa: str,
    nonce: int,
    ts: int,
    parents: List[str],
    memo: str = "",
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """Build and sign a native PoA mainnet transfer matching minepoa.com/client/poa.mjs."""
    wallet = wallet_from_privkey_b58(privkey_b58)
    validate_poa_address(to_address)
    amt_norm = format_micros_to_poa(parse_poa_to_micros(amount_poa, allow_zero=False))
    _validate_tx_envelope(nonce, ts, parents)
    if len(memo) > 160 or _CTRL_OR_SURROGATE_RE.search(memo):
        raise CryptoError("BAD_MEMO", "Memo must be <= 160 printable chars")
    unsigned = {
        "type": "transfer",
        "cid": chain_id,
        "from": wallet["address"],
        "to": to_address,
        "amount": amt_norm,
        "memo": memo,
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    return _sign_ledger_tx(privkey_b58, unsigned)


def sign_swap_offer_tx(
    privkey_b58: str,
    *,
    amount_poa: str,
    chain: str,
    asset: str,
    want_amount: str,
    pay_to: str,
    expires_ts: int,
    nonce: int,
    ts: int,
    parents: List[str],
    memo: str = "",
    chain_id: str = CHAIN_ID,
    swap_version: Optional[int] = None,
    release: Optional[str] = None,
) -> Tuple[Dict[str, Any], str]:
    """
    Build and sign a self-custody on-ledger `swap-offer` tx matching minepoa.com/client/poa.mjs.
    Locks `amount_poa` in escrow demanding `want_amount` of `asset` on `chain` paid to `pay_to`.
    Pass `swap_version=2` for Swap v2 (`"v": 2, "release": "attested"`, native SOL/ETH only).
    """
    from decimal import Decimal

    wallet = wallet_from_privkey_b58(privkey_b58)
    amt_micros = parse_poa_to_micros(amount_poa, allow_zero=False)
    amt_norm = format_micros_to_poa(amt_micros)
    ch = str(chain or "").strip().lower()
    if ch not in SWAP_CHAINS:
        raise CryptoError("BAD_CHAIN", f"Swap chain must be one of {sorted(SWAP_CHAINS)}")
    ast = str(asset or "").strip()
    if not ast or len(ast) > 40 or _CTRL_OR_SURROGATE_RE.search(ast):
        raise CryptoError("BAD_ASSET", f"Invalid swap asset: {asset!r}")
    w_amt = str(want_amount or "").strip()
    if not re.match(r"^[0-9]+(?:\.[0-9]+)?$", w_amt) or Decimal(w_amt) <= 0:
        raise CryptoError("BAD_WANT_AMOUNT", f"Invalid want amount: {want_amount!r}")
    if swap_version is not None:
        if int(swap_version) != 2:
            raise CryptoError("V2_UNKNOWN_VERSION", f"Unsupported swap offer version: {swap_version}")
        if amt_micros < 1_000_000:
            raise CryptoError("V2_GIVE_BELOW_MIN", "Swap v2 requires locking at least 1 POA.")
        native_ast = SWAP_V2_NATIVE_ASSETS[ch]
        if ast.upper() != native_ast:
            raise CryptoError("V2_WANT_NOT_NATIVE", f"Swap v2 on {ch} requires native {native_ast}, got {ast}.")
        ast = native_ast
        min_w = Decimal(SWAP_V2_MIN_WANT[ch])
        if Decimal(w_amt) < min_w:
            raise CryptoError("V2_WANT_BELOW_MIN", f"Swap v2 on {ch} requires want >= {SWAP_V2_MIN_WANT[ch]} {native_ast}.")
    elif release is not None:
        raise CryptoError("V2_RELEASE_WITHOUT_V", "Cannot set release mode without swap_version=2.")
    to_addr = str(pay_to or "").strip()
    if len(to_addr) < 20 or len(to_addr) > 128 or _CTRL_OR_SURROGATE_RE.search(to_addr):
        raise CryptoError("BAD_PAY_TO", "Invalid external receiving address")
    if not isinstance(expires_ts, int) or expires_ts <= ts or expires_ts > ts + 30 * 86400:
        raise CryptoError("BAD_EXPIRES_TS", "expires_ts must be > ts and <= ts + 30 days")
    if len(memo) > 160 or _CTRL_OR_SURROGATE_RE.search(memo):
        raise CryptoError("BAD_MEMO", "Memo must be <= 160 printable chars")
    _validate_tx_envelope(nonce, ts, parents)
    unsigned: Dict[str, Any] = {
        "type": "swap-offer",
        "cid": chain_id,
        "from": wallet["address"],
        "amount": amt_norm,
        "want": {
            "chain": ch,
            "asset": ast,
            "amount": w_amt,
            "to": to_addr,
        },
        "expires_ts": int(expires_ts),
        "memo": memo,
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    if swap_version == 2:
        unsigned["v"] = 2
        unsigned["release"] = "attested"
    return _sign_ledger_tx(privkey_b58, unsigned)


def sign_swap_cancel_tx(
    privkey_b58: str,
    *,
    offer_id: str,
    nonce: int,
    ts: int,
    parents: List[str],
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """Build and sign a self-custody on-ledger `swap-cancel` tx matching poa.mjs."""
    wallet = wallet_from_privkey_b58(privkey_b58)
    oid = str(offer_id or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", oid):
        raise CryptoError("BAD_OFFER_ID", "offer_id must be 64 lowercase hex chars")
    _validate_tx_envelope(nonce, ts, parents)
    unsigned = {
        "type": "swap-cancel",
        "cid": chain_id,
        "from": wallet["address"],
        "offer": oid,
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    return _sign_ledger_tx(privkey_b58, unsigned)


def sign_swap_fill_tx(
    privkey_b58: str,
    *,
    offer_id: str,
    chain: str,
    ref: str,
    recv_sig: str,
    nonce: int,
    ts: int,
    parents: List[str],
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """Build and sign a self-custody on-ledger `swap-fill` tx with verified maker receipt `proof.recv_sig`."""
    wallet = wallet_from_privkey_b58(privkey_b58)
    oid = str(offer_id or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", oid):
        raise CryptoError("BAD_OFFER_ID", "offer_id must be 64 lowercase hex chars")
    ch = str(chain or "").strip().lower()
    if ch not in SWAP_CHAINS:
        raise CryptoError("BAD_CHAIN", f"Swap chain must be one of {sorted(SWAP_CHAINS)}")
    ref_s = str(ref or "").strip()
    rsig_s = str(recv_sig or "").strip()
    if not ref_s or not rsig_s:
        raise CryptoError("BAD_PROOF", "swap-fill requires non-empty proof.ref and proof.recv_sig")
    _validate_tx_envelope(nonce, ts, parents)
    unsigned = {
        "type": "swap-fill",
        "cid": chain_id,
        "from": wallet["address"],
        "offer": oid,
        "proof": {"chain": ch, "ref": ref_s, "recv_sig": rsig_s},
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    return _sign_ledger_tx(privkey_b58, unsigned)


def sign_swap_fill_v2_tx(
    privkey_b58: str,
    *,
    offer_id: str,
    chain: str,
    ref: str,
    raw_b64: str,
    nonce: int,
    ts: int,
    parents: List[str],
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """
    Build and sign a self-custody Swap v2 `swap-fill` tx (`v: 2`, attested release, no seller receipt).
    `raw_b64` is the signed, NOT-broadcast external payment tx encoded in standard base64 (<= 8192 chars).
    Sent to `POST https://minepoa.com/api/swap-v2-intent` as `{"fill": signed_fill}`.
    """
    wallet = wallet_from_privkey_b58(privkey_b58)
    oid = str(offer_id or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", oid):
        raise CryptoError("BAD_OFFER_ID", "offer_id must be 64 lowercase hex chars")
    ch = str(chain or "").strip().lower()
    if ch not in SWAP_CHAINS:
        raise CryptoError("BAD_CHAIN", f"Swap chain must be one of {sorted(SWAP_CHAINS)}")
    ref_s = str(ref or "").strip()
    raw_s = str(raw_b64 or "").strip()
    if not ref_s or not raw_s:
        raise CryptoError("BAD_PROOF", "swap-fill v2 requires non-empty proof.ref and proof.raw")
    if len(raw_s) > 8192:
        raise CryptoError("BAD_RAW_TX", "proof.raw base64 exceeds 8192 characters")
    _validate_tx_envelope(nonce, ts, parents)
    unsigned = {
        "type": "swap-fill",
        "cid": chain_id,
        "from": wallet["address"],
        "offer": oid,
        "v": 2,
        "proof": {"chain": ch, "ref": ref_s, "raw": raw_s},
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    return _sign_ledger_tx(privkey_b58, unsigned)


def sign_coord_req(
    privkey_b58: str,
    *,
    op: str,
    fields: Dict[str, Any],
    ts: Optional[int] = None,
    req_nonce: Optional[str] = None,
    chain_id: str = CHAIN_ID,
) -> Dict[str, Any]:
    """
    Build and sign a minepoa.com self-custody coordination request (`coord-req`) for
    `POST /api/swap-intent` (`op='swap-intent'`) or `POST /api/swap-receipt-read` (`op='swap-receipt'`).
    Signed with Ed25519 over canonical JSON of the unsigned body (matching poa.mjs `signBody`).
    """
    wallet = wallet_from_privkey_b58(privkey_b58)
    op_s = str(op or "").strip()
    if op_s not in ("swap-intent", "swap-receipt"):
        raise CryptoError("BAD_COORD_OP", f"Unsupported coord-req op: {op!r}")
    now_ts = int(ts if ts is not None else datetime.datetime.now(datetime.timezone.utc).timestamp())
    rn = str(req_nonce or secrets.token_hex(16)).strip().lower()
    if not re.match(r"^[0-9a-f]{16,64}$", rn):
        raise CryptoError("BAD_REQ_NONCE", "req_nonce must be 16..64 lowercase hex chars")
    unsigned: Dict[str, Any] = {
        "type": "coord-req",
        "op": op_s,
        "cid": str(chain_id or CHAIN_ID),
        "from": wallet["address"],
        "ts": now_ts,
        "req_nonce": rn,
    }
    for k, v in (fields or {}).items():
        if k in ("type", "op", "cid", "from", "ts", "req_nonce", "sig"):
            continue
        unsigned[str(k)] = v
    preimage = canonical_json(unsigned).encode("utf-8")
    sig_b58 = ed25519_sign_b58(privkey_b58, preimage)
    if not ed25519_verify_b58(wallet["address"], preimage, sig_b58):
        raise CryptoError("SELF_VERIFY_FAILED", "coord-req signature self-verification failed")
    signed = dict(unsigned)
    signed["sig"] = sig_b58
    return signed


def build_swap_receipt_msg(
    *,
    offer_id: str,
    maker: str,
    taker: str,
    poa_amount: str,
    want_chain: str,
    want_asset: str,
    want_amount: str,
    want_to: str,
    expires_ts: int,
    ref: str,
    chain_id: str = CHAIN_ID,
) -> str:
    """Exact UTF-8 receipt message matching poa.mjs `externalReceiptMsg` (`poa-swapfill-v1:` + canonical JSON)."""
    return "poa-swapfill-v1:" + canonical_json(
        {
            "chain_id": str(chain_id or CHAIN_ID),
            "offer": str(offer_id).strip().lower(),
            "maker": str(maker).strip(),
            "taker": str(taker).strip(),
            "poa_amount": format_micros_to_poa(parse_poa_to_micros(str(poa_amount), allow_zero=False)),
            "want_chain": str(want_chain).strip().lower(),
            "want_asset": str(want_asset).strip(),
            "want_amount": str(want_amount).strip(),
            "want_to": str(want_to).strip(),
            "expires_ts": int(expires_ts),
            "ref": str(ref).strip(),
        }
    )


def verify_swap_receipt_offline(
    *,
    receipt_msg: str,
    recv_sig: str,
    signer: str,
    expected_offer: str,
    expected_taker: str,
    expected_ref: str,
    expected_want_to: str,
    want_chain: str,
    expected_maker: Optional[str] = None,
    expected_poa_amount: Optional[str] = None,
    expected_want_amount: Optional[str] = None,
    chain_id: str = CHAIN_ID,
) -> Tuple[bool, str]:
    """
    Fail-closed offline cryptographic verification of a maker's release receipt BEFORE broadcasting payment.
    Verifies signer identity, `poa-swapfill-v1:` canonical payload binding, and Ed25519 / EIP-191 signature.
    """
    ch = str(want_chain or "").strip().lower()
    exp_to = str(expected_want_to or "").strip()
    sgn = str(signer or "").strip()
    if ch == "solana":
        if sgn != exp_to:
            return False, f"Receipt signer {sgn} != offer want.to {exp_to}"
    elif ch in ("ethereum", "base"):
        if sgn.lower() != exp_to.lower():
            return False, f"Receipt signer {sgn} != offer want.to {exp_to}"
    else:
        return False, f"Unsupported receipt verification chain: {ch}"

    prefix = "poa-swapfill-v1:"
    if not isinstance(receipt_msg, str) or not receipt_msg.startswith(prefix):
        return False, "Receipt message missing poa-swapfill-v1: prefix"
    try:
        payload = json.loads(receipt_msg[len(prefix):])
    except Exception as exc:
        return False, f"Receipt message JSON malformed: {exc}"
    if not isinstance(payload, dict):
        return False, "Receipt payload must be a JSON object"
    if str(payload.get("offer") or "").lower() != str(expected_offer).strip().lower():
        return False, "Receipt offer id mismatch"
    if str(payload.get("taker") or "") != str(expected_taker).strip():
        return False, "Receipt taker address mismatch"
    if str(payload.get("ref") or "") != str(expected_ref).strip():
        return False, "Receipt payment ref mismatch"
    if str(payload.get("want_chain") or "").lower() != ch:
        return False, "Receipt want_chain mismatch"
    p_to = str(payload.get("want_to") or "").strip()
    if (p_to != exp_to) if ch == "solana" else (p_to.lower() != exp_to.lower()):
        return False, "Receipt want_to mismatch"
    if chain_id and str(payload.get("chain_id") or "") not in (str(chain_id), "poa"):
        return False, f"Receipt chain_id mismatch: {payload.get('chain_id')}"
    if expected_maker and str(payload.get("maker") or "") != str(expected_maker).strip():
        return False, "Receipt maker mismatch"
    if expected_poa_amount:
        try:
            if parse_poa_to_micros(str(payload.get("poa_amount") or "0"), allow_zero=False) != parse_poa_to_micros(str(expected_poa_amount), allow_zero=False):
                return False, "Receipt poa_amount mismatch"
        except Exception:
            return False, "Receipt poa_amount unparseable"
    if expected_want_amount:
        try:
            from decimal import Decimal
            if Decimal(str(payload.get("want_amount") or "0")) != Decimal(str(expected_want_amount)):
                return False, "Receipt want_amount mismatch"
        except Exception:
            return False, "Receipt want_amount unparseable"

    # Cryptographic signature verification
    msg_bytes = receipt_msg.encode("utf-8")
    rsig = str(recv_sig or "").strip()
    if not rsig:
        return False, "Missing recv_sig"
    if ch == "solana":
        try:
            pub = Ed25519PublicKey.from_public_bytes(b58decode(exp_to, expected_len=32))
            pub.verify(b58decode(rsig, expected_len=64), msg_bytes)
            return True, "OK"
        except Exception:
            return False, "Invalid Solana Ed25519 recv_sig over receipt_msg"
    try:
        from poa_chain_crypto import evm_verify_personal_sign
        if evm_verify_personal_sign(exp_to, receipt_msg, rsig):
            return True, "OK"
        return False, "Invalid EVM EIP-191 recv_sig over receipt_msg"
    except Exception as exc:
        return False, f"EVM receipt verification failed: {exc}"


def sign_chains_update_tx(
    privkey_b58: str,
    *,
    chains: Dict[str, str],
    proofs: Optional[Dict[str, str]] = None,
    nonce: int,
    ts: int,
    parents: List[str],
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """
    Build and sign a self-custody `chains-update` tx.
    NOTE: minepoa REPLACES the entire chains map on every update — always supply the full map.
    """
    wallet = wallet_from_privkey_b58(privkey_b58)
    if not isinstance(chains, dict) or not chains:
        raise CryptoError("BAD_CHAINS", "chains must be a non-empty dict (e.g. {'solana':'...','ethereum':'0x...'})")
    clean_chains = {str(k).strip().lower(): str(v).strip() for k, v in chains.items()}
    _validate_tx_envelope(nonce, ts, parents, allow_empty_parents=True)
    unsigned: Dict[str, Any] = {
        "type": "chains-update",
        "cid": chain_id,
        "from": wallet["address"],
        "chains": clean_chains,
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    if proofs:
        unsigned["proofs"] = {str(k).strip().lower(): str(v).strip() for k, v in proofs.items()}
    return _sign_ledger_tx(privkey_b58, unsigned)


def build_identity_link_message(*, vault: str, poa: str, network: str, addr: str) -> str:
    """Exact UTF-8 attestation message signed by the entity's Solana vault key."""
    validate_poa_address(poa)
    return "poa-idlink-v1:" + canonical_json({"addr": addr, "network": network, "poa": poa, "vault": vault})


def sign_identity_link_tx(
    privkey_b58: str,
    *,
    vault: str,
    network: str,
    chain_addr: str,
    link_sig: str,
    nonce: int,
    ts: int,
    parents: List[str],
    chain_id: str = CHAIN_ID,
) -> Tuple[Dict[str, Any], str]:
    """Build and sign a self-custody `identity-link` tx."""
    wallet = wallet_from_privkey_b58(privkey_b58)
    if not re.match(r"^[A-Za-z0-9_-]{4,64}$", str(vault or "")):
        raise CryptoError("BAD_VAULT", "vault id must be 4..64 chars [A-Za-z0-9_-]")
    _validate_tx_envelope(nonce, ts, parents, allow_empty_parents=True)
    unsigned = {
        "type": "identity-link",
        "cid": chain_id,
        "from": wallet["address"],
        "vault": str(vault),
        "network": str(network),
        "chain_addr": str(chain_addr),
        "link_sig": str(link_sig),
        "nonce": nonce,
        "parents": parents,
        "ts": ts,
    }
    return _sign_ledger_tx(privkey_b58, unsigned)


def sign_poaswap_intent(privkey_b58: str, intent_body: Dict[str, Any], expected_canonical: Optional[str] = None) -> Dict[str, Any]:
    """
    Sign a POASwap.io RFQ buy intent (`poaswap-intent-v1`) or cancel draft locally.
    Fails closed if `intent_body.agent` != wallet address or if `expected_canonical` disagrees
    with our independently computed `canonical_json(intent_body)`.
    """
    if not isinstance(intent_body, dict):
        raise CryptoError("BAD_INTENT", "Intent body must be a JSON object")
    t = str(intent_body.get("type") or "")
    if not t.startswith("poaswap-intent"):
        raise CryptoError("BAD_INTENT_TYPE", f"Refused unexpected intent type: {t!r}")
    wallet = wallet_from_privkey_b58(privkey_b58)
    if intent_body.get("agent") != wallet["address"]:
        raise CryptoError(
            "INTENT_AGENT_MISMATCH",
            f"intent.agent ({intent_body.get('agent')}) != selected wallet ({wallet['address']})",
        )
    canon = canonical_json(intent_body)
    if expected_canonical is not None and expected_canonical != canon:
        raise CryptoError("INTENT_CANONICAL_MISMATCH", "Server canonical string disagrees with local canonical JSON")
    sig_b58 = ed25519_sign_b58(privkey_b58, canon.encode("utf-8"))
    if not ed25519_verify_b58(wallet["address"], canon.encode("utf-8"), sig_b58):
        raise CryptoError("SELF_VERIFY_FAILED", "Intent signature self-verification failed")
    return {"body": intent_body, "canonical": canon, "sig": sig_b58}


def sign_ownership_proof(
    privkey_b58: str,
    *,
    message: str,
    issued_at: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Domain-separated ownership proof signer.
    NEVER blind-signs raw transfer/swap/escrow/intent preimages.
    """
    if not isinstance(message, str) or not message.strip() or len(message) > 1000:
        raise CryptoError("BAD_MESSAGE", "Proof message must be 1..1000 chars")
    lower = message.lower()
    for forbidden in (
        "poa-domains.escrow",
        "poa-domains.local.intent",
        '"type":"transfer"',
        '"type":"swap-offer"',
        '"type":"swap-cancel"',
        '"type":"swap-fill"',
        '"type":"coord-req"',
        "poaswap-intent",
        "poa-swapfill-v1:",
        "poa-idlink-v1:",
        "poa-owns:",
    ):
        if forbidden in lower:
            raise CryptoError(
                "BLIND_SIGN_REFUSED",
                f"Refused to sign message containing protocol payload marker {forbidden!r}",
            )
    wallet = wallet_from_privkey_b58(privkey_b58)
    payload_obj = {
        "domain": PROOF_DOMAIN,
        "chainId": CHAIN_ID,
        "address": wallet["address"],
        "message": message,
        "issuedAt": int(issued_at if issued_at is not None else datetime.datetime.now(datetime.timezone.utc).timestamp()),
        "nonce": nonce or secrets.token_hex(8),
    }
    preimage = canonical_json(payload_obj).encode("utf-8")
    sig_b58 = ed25519_sign_b58(privkey_b58, preimage)
    return {"proof": payload_obj, "signature": sig_b58}


def verify_ownership_proof(envelope: Dict[str, Any]) -> bool:
    if not isinstance(envelope, dict):
        return False
    proof = envelope.get("proof")
    sig = envelope.get("signature")
    if not isinstance(proof, dict) or not isinstance(sig, str):
        return False
    if proof.get("domain") != PROOF_DOMAIN:
        return False
    addr = proof.get("address")
    if not isinstance(addr, str):
        return False
    try:
        preimage = canonical_json(proof).encode("utf-8")
    except CryptoError:
        return False
    return ed25519_verify_b58(addr, preimage, sig)


def redact_secrets(text: str) -> str:
    """Scrub pk_*, psk_*, poalnk_*, poases_*, VENICE_*, vclm_*, Telegram bot tokens, JWTs, and privkey JSON fields."""
    if not text:
        return text
    s = re.sub(r"\bpk_[A-Za-z0-9_-]{12,}\b", "pk_<REDACTED>", text)
    s = re.sub(r"\bpsk_[A-Za-z0-9_-]{12,}\b", "psk_<REDACTED>", s)
    s = re.sub(r"\bvclm_[A-Za-z0-9_-]{12,}\b", "vclm_<REDACTED>", s)
    s = re.sub(r"\bpoalnk_[A-Za-z0-9_-]{12,}\b", "poalnk_<REDACTED>", s)
    s = re.sub(r"\bpoases_[A-Za-z0-9_-]{12,}\b", "poases_<REDACTED>", s)
    s = re.sub(r"\bVENICE_[A-Z_]*[A-Za-z0-9_-]{12,}\b", "VENICE_<REDACTED>", s)
    s = re.sub(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b", "<REDACTED_TG_TOKEN>", s)
    s = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "<REDACTED_JWT>", s)
    s = re.sub(r'("privkey(?:_hex|_b58)?"\s*:\s*")[^"]+(")', r'\1<REDACTED>\2', s)
    s = re.sub(r'("keypair_64_b58"\s*:\s*")[^"]+(")', r'\1<REDACTED>\2', s)
    s = re.sub(r'("api_key"\s*:\s*")[^"]+(")', r'\1<REDACTED>\2', s)
    s = re.sub(r'("apiKey"\s*:\s*")[^"]+(")', r'\1<REDACTED>\2', s)
    s = re.sub(r'("password"\s*:\s*")[^"]+(")', r'\1<REDACTED>\2', s)
    return s
