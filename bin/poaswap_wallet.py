#!/usr/bin/env python3
"""
poaswap_wallet.py — Isolated Self-Custody Multi-Chain Crypto Wallet for POASWAP-AGENT.

Exclusive to POASWAP-AGENT (~/.poaswap/crypto-wallets/, 0700 dir / 0600 files).
Supports:
- Solana (SOL + SPL USDC & custom mints): offline Ed25519 keygen, live RPC balances,
  single SOL & SPL transfers (auto-ATA create idempotent), coordinated unsigned-broadcast
  POASwap buy-leg signing, durable-nonce rent checks, and `poa-owns:<poa1>` Ed25519 proofs.
- EVM (Base chainId 8453 + Ethereum chainId 1 — ETH + ERC-20 USDC): offline secp256k1
  keygen, live JSON-RPC balances, EIP-1559 Type-2 transfers, and EIP-191 `personal_sign`
  (`poa-owns:<poa1>` proofs & swap receipts).
- Human-friendly wallet labels, tags, notes, per-chain defaults, and labeled Address Book
  (~/.poaswap/contacts.json, 0600).
- Mandatory Telegram button approvals (--dry-run --notify -> psw1_ HMAC -> --confirm).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_chain_crypto import (
    EVM_CHAINS,
    SOL_NONCE_ACCOUNT_SPACE,
    SOL_SYSTEM_PROGRAM,
    SOL_USDC_MINT,
    evm_address_from_privkey,
    evm_checksum_address,
    evm_encode_erc20_transfer,
    evm_generate_keypair,
    evm_personal_sign,
    evm_sign_eip1559_tx,
    sol_associated_token_address,
    sol_compile_and_sign_v0,
    sol_derive_with_seed_address,
    sol_generate_keypair,
    sol_ix_advance_nonce_account,
    sol_ix_create_account_with_seed,
    sol_ix_create_ata_idempotent,
    sol_ix_initialize_nonce_account,
    sol_ix_set_compute_unit_limit,
    sol_ix_spl_transfer_checked,
    sol_ix_transfer,
    sol_ix_withdraw_nonce_account,
    sol_keypair_from_secret,
    sol_parse_nonce_account,
    sol_sign_bytes,
)
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import b58decode, b58encode, redact_secrets, validate_poa_address
from poa_http import format_asset_human, http_request_json, short_id
from poaswap_notify import (
    notify_process_completed,
    notify_process_failed,
    notify_process_started,
    send_preset,
)

SOLANA_RPC_URL = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
SOLANA_RPC_FALLBACKS = [
    u.strip()
    for u in (os.environ.get("SOLANA_RPC_FALLBACKS") or "https://solana-rpc.publicnode.com").split(",")
    if u.strip()
]
BASE_RPC_URL = os.environ.get("BASE_RPC_URL", EVM_CHAINS["base"]["rpc"])
ETH_RPC_URL = os.environ.get("ETH_RPC_URL", EVM_CHAINS["ethereum"]["rpc"])
ALIAS_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$")
SOL_PROBE_THRESHOLD = Decimal(os.environ.get("SOL_PROBE_THRESHOLD", "1.0"))
ETH_PROBE_THRESHOLD = Decimal(os.environ.get("ETH_PROBE_THRESHOLD", "0.25"))


def crypto_wallets_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "crypto-wallets"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def crypto_index_path(state_dir: Optional[Path] = None) -> Path:
    return crypto_wallets_dir(state_dir) / "index.json"


def contacts_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "contacts.json"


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


def load_crypto_index(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = crypto_index_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("wallets"), dict):
                d.setdefault("defaults", {})
                return d
        except Exception:
            pass
    return {"defaults": {}, "wallets": {}}


def save_crypto_index(idx: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write(crypto_index_path(state_dir), idx)


def load_contacts(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = contacts_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("contacts"), dict):
                return d
        except Exception:
            pass
    return {"contacts": {}}


def save_contacts(data: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write(contacts_path(state_dir), data)


def validate_alias(alias: str) -> str:
    a = (alias or "").strip()
    if not ALIAS_RE.match(a):
        raise ValueError(f"Invalid alias {alias!r}. Use 1..48 chars [a-zA-Z0-9_.-], starting alphanumeric.")
    return a


def crypto_wallet_path(alias: str, state_dir: Optional[Path] = None) -> Path:
    return crypto_wallets_dir(state_dir) / f"{validate_alias(alias)}.json"


def save_crypto_wallet(
    *,
    alias: str,
    chain: str,
    kp: Dict[str, Any],
    label: str = "",
    tag: str = "",
    notes: str = "",
    set_default: bool = False,
    overwrite: bool = False,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    a = validate_alias(alias)
    ch = chain.strip().lower()
    if ch not in ("solana", "evm"):
        raise ValueError("chain must be 'solana' or 'evm'")
    p = crypto_wallet_path(a, state_dir)
    if p.exists() and not overwrite:
        raise FileExistsError(f"Crypto wallet '{a}' already exists. Pick another alias or pass --overwrite.")
    now_s = int(time.time())
    human_label = (label or a).strip()
    secret_doc = {
        "version": 1,
        "alias": a,
        "chain": ch,
        "label": human_label,
        "tag": tag.strip(),
        "notes": notes.strip(),
        "address": kp["address"],
        "created_at": now_s,
        "exclusive_agent": "poaswap",
        **{k: v for k, v in kp.items() if k not in ("chain", "address")},
    }
    _atomic_write(p, secret_doc)
    idx = load_crypto_index(state_dir)
    idx["wallets"][a] = {
        "alias": a,
        "chain": ch,
        "label": human_label,
        "tag": tag.strip(),
        "notes": notes.strip(),
        "address": kp["address"],
        "created_at": now_s,
        "updated_at": now_s,
    }
    if set_default or not idx["defaults"].get(ch):
        idx["defaults"][ch] = a
    save_crypto_index(idx, state_dir)
    return {
        "alias": a,
        "chain": ch,
        "label": human_label,
        "address": kp["address"],
        "tag": tag.strip(),
        "is_default": idx["defaults"].get(ch) == a,
        "file": str(p),
    }


def load_crypto_wallet(alias: Optional[str] = None, *, chain: Optional[str] = None, state_dir: Optional[Path] = None) -> Tuple[str, Dict[str, Any]]:
    idx = load_crypto_index(state_dir)
    a = alias
    if not a and chain:
        ch = "evm" if chain.lower() in ("evm", "base", "ethereum") else "solana"
        a = idx.get("defaults", {}).get(ch)
    if not a:
        raise FileNotFoundError(
            f"No {chain or 'crypto'} wallet selected/default. Run `poaswap_wallet.py init-bundle` or `create` first."
        )
    p: Optional[Path] = None
    if ALIAS_RE.match(a.strip()):
        cand = crypto_wallet_path(a, state_dir)
        if cand.exists():
            a = a.strip()
            p = cand
    if p is None:
        # Case-insensitive match by human label or alias
        for k, meta in idx.get("wallets", {}).items():
            if str(meta.get("label") or "").lower() == a.strip().lower() or k.lower() == a.strip().lower():
                a = k
                p = crypto_wallet_path(a, state_dir)
                break
    if p is None or not p.exists():
        raise FileNotFoundError(f"Crypto wallet '{a}' not found in ~/.poaswap/crypto-wallets/.")
    doc = json.loads(p.read_text(encoding="utf-8"))
    if chain:
        want_ch = "evm" if chain.lower() in ("evm", "base", "ethereum") else "solana"
        if doc.get("chain") != want_ch:
            raise ValueError(f"Wallet '{a}' is {doc.get('chain')}, expected {want_ch}.")
    return a, doc


def resolve_crypto_recipient(target: str, *, chain: str, state_dir: Optional[Path] = None) -> Tuple[str, str]:
    """
    Resolve a target address, saved crypto wallet alias/label, or saved contact into
    `(canonical_address, display_label)`.
    """
    t = (target or "").strip()
    ch = "evm" if chain.lower() in ("evm", "base", "ethereum") else "solana"
    # 1. Own crypto wallets (by alias or label)
    idx = load_crypto_index(state_dir)
    for alias, meta in idx.get("wallets", {}).items():
        if meta.get("chain") != ch:
            continue
        if t == alias or t.lower() == str(meta.get("label") or "").lower():
            return str(meta["address"]), f"{meta.get('label') or alias} ({short_id(meta['address'], 6, 4)})"
    # 2. Saved contacts (by alias or label)
    cdata = load_contacts(state_dir).get("contacts", {})
    for calias, cmeta in cdata.items():
        c_ch = "evm" if str(cmeta.get("chain") or "").lower() in ("evm", "base", "ethereum") else str(cmeta.get("chain") or "").lower()
        if c_ch != ch:
            continue
        if t == calias or t.lower() == str(cmeta.get("label") or "").lower():
            addr = evm_checksum_address(cmeta["address"]) if ch == "evm" else str(cmeta["address"])
            return addr, f"{cmeta.get('label') or calias} ({short_id(addr, 6, 4)})"
    # 3. Raw address validation
    if ch == "evm":
        addr = evm_checksum_address(t)
        return addr, short_id(addr, 8, 5)
    b58decode(t, expected_len=32)
    return t, short_id(t, 8, 5)


# ── RPC Helpers (Solana + EVM Base/Ethereum) ─────────────────────────────────


def sol_rpc(method: str, params: List[Any], *, rpc_url: Optional[str] = None) -> Any:
    urls = [rpc_url] if rpc_url else [SOLANA_RPC_URL] + [u for u in SOLANA_RPC_FALLBACKS if u != SOLANA_RPC_URL]
    last_err = ""
    for attempt in range(2):
        for url in urls:
            code, resp, _ = http_request_json(
                "POST",
                url,
                body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                timeout=15.0,
            )
            if code == 200 and isinstance(resp, dict) and "error" not in resp:
                return resp.get("result")
            last_err = f"HTTP {code}: {redact_secrets(str(resp)[:200])}"
            if code in (429, 502, 503, 504) or code == 0:
                continue
            # Non-retryable RPC error (e.g. invalid params / preflight failure)
            raise RuntimeError(f"Solana RPC {method} error ({last_err})")
        if attempt == 0:
            time.sleep(0.5)
    raise RuntimeError(f"Solana RPC {method} error ({last_err})")


def sol_durable_nonce_address(owner_b58: str, slot: int = 0) -> Tuple[str, str]:
    """Return `(seed, deterministic_nonce_account_b58)` for a wallet's durable nonce slot."""
    s = int(slot)
    if s < 0 or s > 9:
        raise ValueError("Durable nonce slot must be 0..9")
    seed = f"poaswap-nonce-{s}"
    return seed, sol_derive_with_seed_address(owner_b58, seed, owner=SOL_SYSTEM_PROGRAM)


def sol_fetch_durable_nonce(owner_b58: str, slot: int = 0) -> Dict[str, Any]:
    """Inspect on-chain Solana durable nonce account state for `(owner_b58, slot)`."""
    seed, nonce_acc = sol_durable_nonce_address(owner_b58, slot)
    info = (sol_rpc("getAccountInfo", [nonce_acc, {"encoding": "base64", "commitment": "confirmed"}]) or {}).get("value")
    if not isinstance(info, dict):
        return {"slot": int(slot), "seed": seed, "nonce_account": nonce_acc, "exists": False, "initialized": False, "nonce_hash": None, "lamports": 0}
    data_field = info.get("data")
    raw_b64 = data_field[0] if isinstance(data_field, list) and data_field else (data_field if isinstance(data_field, str) else "")
    raw = base64.b64decode(raw_b64) if raw_b64 else b""
    parsed = sol_parse_nonce_account(raw) if len(raw) >= SOL_NONCE_ACCOUNT_SPACE else {"initialized": False, "nonce_hash": None, "authority": None}
    return {
        "slot": int(slot),
        "seed": seed,
        "nonce_account": nonce_acc,
        "exists": True,
        "initialized": bool(parsed.get("initialized")) and parsed.get("authority") == owner_b58,
        "authority": parsed.get("authority"),
        "nonce_hash": parsed.get("nonce_hash"),
        "lamports": int(info.get("lamports") or 0),
    }


def sol_sign_durable_transfer(
    doc: Dict[str, Any],
    to_addr: str,
    lamports: int,
    *,
    slot: int = 0,
    allow_recent_blockhash: bool = False,
    compute_unit_limit: Optional[int] = None,
) -> Tuple[bytes, str, Dict[str, Any]]:
    """
    Build & sign a Solana SOL payment WITHOUT broadcasting.
    Uses a Solana durable nonce account by default so the signed tx never expires while waiting
    for a POASwap maker's release receipt (`[AdvanceNonceAccount, SystemProgram::Transfer]`).
    Optional zero-fee `compute_unit_limit` salts the signed message so re-signing after a voided
    take produces a brand-new unique `ref` signature without spending an on-chain AdvanceNonce tx.
    """
    payer = str(doc["address"])
    ix_xfer = sol_ix_transfer(payer, to_addr, int(lamports))
    extra_ixs = [sol_ix_set_compute_unit_limit(compute_unit_limit)] if compute_unit_limit is not None else []
    ninfo = sol_fetch_durable_nonce(payer, slot=slot)
    if ninfo.get("initialized") and ninfo.get("nonce_hash"):
        ix_adv = sol_ix_advance_nonce_account(ninfo["nonce_account"], payer)
        raw_tx, sig_b58, _ = sol_compile_and_sign_v0(
            fee_payer_seed_b58=doc["privkey_b58"],
            recent_blockhash_b58=str(ninfo["nonce_hash"]),
            instructions=[ix_adv, ix_xfer] + extra_ixs,
        )
        return raw_tx, sig_b58, {"durable_nonce": True, "slot": int(slot), "nonce_account": ninfo["nonce_account"], "nonce_hash": ninfo["nonce_hash"], "compute_unit_limit": compute_unit_limit}
    if not allow_recent_blockhash:
        raise RuntimeError(f"NONCE_ACCOUNT_REQUIRED: Durable nonce slot {slot} ({ninfo['nonce_account']}) is not initialized on Solana yet.")
    bh = (sol_rpc("getLatestBlockhash", [{"commitment": "finalized"}]).get("value") or {}).get("blockhash")
    raw_tx, sig_b58, _ = sol_compile_and_sign_v0(
        fee_payer_seed_b58=doc["privkey_b58"],
        recent_blockhash_b58=str(bh),
        instructions=[ix_xfer] + extra_ixs,
    )
    return raw_tx, sig_b58, {"durable_nonce": False, "slot": None, "nonce_account": None, "blockhash": bh, "compute_unit_limit": compute_unit_limit}


def fetch_sol_balances_batch(addresses: List[str]) -> Dict[str, Dict[str, Any]]:
    """Fetch SOL + USDC balances for up to 100 Solana wallets in 2 batch `getMultipleAccounts` RPC calls."""
    out: Dict[str, Dict[str, Any]] = {}
    if not addresses:
        return out
    for i in range(0, len(addresses), 90):
        chunk = addresses[i : i + 90]
        res_sol = (sol_rpc("getMultipleAccounts", [chunk, {"encoding": "base64", "commitment": "confirmed"}]) or {}).get("value") or []
        atas = [sol_associated_token_address(a, SOL_USDC_MINT) for a in chunk]
        try:
            res_usdc = (sol_rpc("getMultipleAccounts", [atas, {"encoding": "base64", "commitment": "confirmed"}]) or {}).get("value") or []
        except Exception:
            res_usdc = [None] * len(chunk)
        for idx_a, addr in enumerate(chunk):
            v_sol = res_sol[idx_a] if idx_a < len(res_sol) else None
            lamports = int(v_sol.get("lamports", 0)) if isinstance(v_sol, dict) else 0
            usdc_ui = 0.0
            v_u = res_usdc[idx_a] if idx_a < len(res_usdc) else None
            if isinstance(v_u, dict):
                df = v_u.get("data")
                b64 = df[0] if isinstance(df, list) and df else (df if isinstance(df, str) else "")
                try:
                    raw_u = base64.b64decode(b64)
                    if len(raw_u) >= 72:
                        amt_raw = int.from_bytes(raw_u[64:72], "little")
                        usdc_ui = amt_raw / 1_000_000.0
                except Exception:
                    usdc_ui = 0.0
            out[addr] = {
                "ok": True,
                "chain": "solana",
                "address": addr,
                "lamports": lamports,
                "sol": str(Decimal(lamports) / Decimal(10**9)),
                "usdc": f"{usdc_ui:.6f}".rstrip("0").rstrip(".") if usdc_ui > 0 else "0",
            }
    return out


def evm_rpc(chain: str, method: str, params: List[Any]) -> Any:
    ch = chain.strip().lower()
    rpc_url = BASE_RPC_URL if ch == "base" else ETH_RPC_URL
    code, resp, _ = http_request_json(
        "POST",
        rpc_url,
        body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        timeout=15.0,
    )
    if code != 200 or not isinstance(resp, dict) or "error" in resp:
        raise RuntimeError(f"EVM ({ch}) RPC {method} error (HTTP {code}): {redact_secrets(str(resp)[:200])}")
    return resp.get("result")


def fetch_sol_balances(address: str) -> Dict[str, Any]:
    lamports = int((sol_rpc("getBalance", [address]) or {}).get("value", 0))
    usdc_ui = 0.0
    try:
        ata = sol_associated_token_address(address, SOL_USDC_MINT)
        tb = sol_rpc("getTokenAccountBalance", [ata])
        val = (tb or {}).get("value") or {}
        usdc_ui = float(val.get("uiAmount") or 0.0)
    except Exception:
        usdc_ui = 0.0
    return {
        "ok": True,
        "chain": "solana",
        "address": address,
        "lamports": lamports,
        "sol": str(Decimal(lamports) / Decimal(10**9)),
        "usdc": f"{usdc_ui:.6f}".rstrip("0").rstrip(".") if usdc_ui > 0 else "0",
    }


def _fetch_erc20_balance(chain: str, contract: str, holder: str, decimals: int = 6) -> str:
    data = "0x70a08231" + ("0" * 24) + evm_checksum_address(holder)[2:].lower()
    raw = evm_rpc(chain, "eth_call", [{"to": evm_checksum_address(contract), "data": data}, "latest"])
    if isinstance(raw, str) and raw.startswith("0x") and len(raw) > 2:
        amt = int(raw, 16)
        if amt == 0:
            return "0"
        return format(Decimal(amt) / (Decimal(10) ** decimals), "f").rstrip("0").rstrip(".")
    return "0"


def fetch_evm_balances(address: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"ok": True, "chain": "evm", "address": address, "networks": {}}
    for ch in ("base", "ethereum"):
        try:
            wei_hex = evm_rpc(ch, "eth_getBalance", [address, "latest"])
            wei = int(wei_hex, 16) if isinstance(wei_hex, str) else 0
            usdc = _fetch_erc20_balance(ch, EVM_CHAINS[ch]["usdc"], address, decimals=6)
            out["networks"][ch] = {
                "wei": wei,
                "eth": str(Decimal(wei) / Decimal(10**18)),
                "usdc": usdc,
            }
        except Exception as e:
            out["networks"][ch] = {"error": redact_secrets(str(e)[:120])}
    return out


def decimal_to_atomic(amount_str: str, decimals: int) -> int:
    d = Decimal(str(amount_str).strip().replace(",", ""))
    if d <= 0:
        raise ValueError("Amount must be > 0")
    scaled = d * (Decimal(10) ** decimals)
    if scaled != int(scaled):
        raise ValueError(f"Amount '{amount_str}' exceeds {decimals} decimal places")
    return int(scaled)


# ── CLI Commands ─────────────────────────────────────────────────────────────


def cmd_init_bundle(args: argparse.Namespace) -> int:
    """Create POASWAP-AGENT's exclusive isolated Solana + EVM wallets if missing (idempotent)."""
    idx = load_crypto_index()
    created = []
    existing = []
    if "sol-main" not in idx["wallets"]:
        m = save_crypto_wallet(
            alias="sol-main",
            chain="solana",
            kp=sol_generate_keypair(),
            label=args.sol_label,
            tag="primary",
            notes="Exclusive POASWAP-AGENT self-custody Solana (SOL/USDC) wallet",
            set_default=True,
        )
        created.append(m)
    else:
        existing.append(idx["wallets"]["sol-main"])

    if "evm-main" not in idx["wallets"]:
        m = save_crypto_wallet(
            alias="evm-main",
            chain="evm",
            kp=evm_generate_keypair(),
            label=args.evm_label,
            tag="primary",
            notes="Exclusive POASWAP-AGENT self-custody EVM (Base/Ethereum) wallet",
            set_default=True,
        )
        created.append(m)
    else:
        existing.append(idx["wallets"]["evm-main"])

    out = {"ok": True, "created": created, "existing": existing, "vault_dir": str(crypto_wallets_dir())}
    print(json.dumps(out, indent=2))
    if args.notify and created:
        lines = ["💳 Exclusive POASWAP-AGENT Crypto Wallets Ready"]
        for c in created:
            icon = "◎" if c["chain"] == "solana" else "Ξ"
            lines.append(f"• {icon} {c['label']} ({c['alias']}): {c['address']}")
        notify_process_completed("Initialized Agent Crypto Wallet", summary=f"{len(created)} wallet(s) created", preset="crypto-wallet")
    return 0


def cmd_create(args: argparse.Namespace) -> int:
    kp = sol_generate_keypair() if args.chain == "solana" else evm_generate_keypair()
    meta = save_crypto_wallet(
        alias=args.alias,
        chain=args.chain,
        kp=kp,
        label=args.label or args.alias,
        tag=args.tag,
        notes=args.notes,
        set_default=args.default,
        overwrite=args.overwrite,
    )
    print(json.dumps({"ok": True, "wallet": meta}, indent=2))
    if args.notify:
        icon = "◎" if args.chain == "solana" else "Ξ"
        notify_process_completed(f"Created {icon} {meta['label']}", summary=short_id(meta["address"], 8, 5), preset="crypto-wallet")
    return 0


def cmd_import(args: argparse.Namespace) -> int:
    if args.secret_file:
        sec = Path(args.secret_file).expanduser().read_text(encoding="utf-8").strip()
    elif args.secret_stdin:
        sec = sys.stdin.read().strip()
    else:
        raise ValueError("Provide --secret-file <path> or --secret-stdin (never pass private key on argv).")
    if args.chain == "solana":
        kp = sol_keypair_from_secret(sec)
    else:
        clean = sec[2:] if sec.startswith(("0x", "0X")) else sec
        kp = evm_generate_keypair(bytes.fromhex(clean))
    meta = save_crypto_wallet(
        alias=args.alias,
        chain=args.chain,
        kp=kp,
        label=args.label or args.alias,
        tag=args.tag,
        notes=args.notes,
        set_default=args.default,
        overwrite=args.overwrite,
    )
    print(json.dumps({"ok": True, "wallet": meta}, indent=2))
    if args.notify:
        notify_process_completed(f"Imported {meta['label']}", summary=short_id(meta["address"], 8, 5), preset="crypto-wallet")
    return 0


def cmd_label(args: argparse.Namespace) -> int:
    alias, doc = load_crypto_wallet(args.alias)
    idx = load_crypto_index()
    if args.label is not None:
        doc["label"] = args.label.strip()
        idx["wallets"][alias]["label"] = doc["label"]
    if args.tag is not None:
        doc["tag"] = args.tag.strip()
        idx["wallets"][alias]["tag"] = doc["tag"]
    if args.notes is not None:
        doc["notes"] = args.notes.strip()
        idx["wallets"][alias]["notes"] = doc["notes"]
    idx["wallets"][alias]["updated_at"] = int(time.time())
    _atomic_write(crypto_wallet_path(alias), doc)
    save_crypto_index(idx)
    print(json.dumps({"ok": True, "wallet": idx["wallets"][alias]}, indent=2))
    return 0


def cmd_rename(args: argparse.Namespace) -> int:
    old_a = validate_alias(args.old)
    new_a = validate_alias(args.new)
    idx = load_crypto_index()
    if old_a not in idx["wallets"]:
        raise FileNotFoundError(f"Crypto wallet '{old_a}' not found.")
    if new_a in idx["wallets"]:
        raise FileExistsError(f"Crypto wallet '{new_a}' already exists.")
    doc = json.loads(crypto_wallet_path(old_a).read_text(encoding="utf-8"))
    doc["alias"] = new_a
    _atomic_write(crypto_wallet_path(new_a), doc)
    crypto_wallet_path(old_a).unlink(missing_ok=True)
    rec = idx["wallets"].pop(old_a)
    rec["alias"] = new_a
    rec["updated_at"] = int(time.time())
    idx["wallets"][new_a] = rec
    for ch, def_a in list(idx.get("defaults", {}).items()):
        if def_a == old_a:
            idx["defaults"][ch] = new_a
    save_crypto_index(idx)
    print(json.dumps({"ok": True, "old": old_a, "new": new_a, "wallet": rec}, indent=2))
    return 0


def cmd_set_default(args: argparse.Namespace) -> int:
    alias, doc = load_crypto_wallet(args.alias)
    idx = load_crypto_index()
    idx["defaults"][doc["chain"]] = alias
    save_crypto_index(idx)
    print(json.dumps({"ok": True, "chain": doc["chain"], "default": alias, "label": doc.get("label"), "address": doc["address"]}, indent=2))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    idx = load_crypto_index()
    rows = []
    for a, meta in sorted(idx["wallets"].items()):
        if args.chain != "all" and meta.get("chain") != args.chain:
            continue
        rows.append({**meta, "is_default": idx.get("defaults", {}).get(meta.get("chain")) == a})
    if args.card:
        lines = [f"💳 Exclusive Agent Crypto Wallets ({len(rows)})"]
        for r in rows:
            icon = "◎" if r["chain"] == "solana" else "Ξ"
            star = " ★" if r["is_default"] else ""
            tag = f" [{r['tag']}]" if r.get("tag") else ""
            lines.append(f"• {icon} {r['label']}{star}{tag} ({r['alias']})")
            lines.append(f"  {r['address']}")
        if not rows:
            lines.append("• No crypto wallets created yet — run init-bundle.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "defaults": idx.get("defaults", {}), "count": len(rows), "wallets": rows}, indent=2))
    return 0


def cmd_balances(args: argparse.Namespace) -> int:
    idx = load_crypto_index()
    targets: List[Dict[str, Any]] = []
    if args.alias:
        a, doc = load_crypto_wallet(args.alias)
        targets.append({"alias": a, "chain": doc["chain"], "label": doc.get("label") or a, "address": doc["address"], "is_default": idx.get("defaults", {}).get(doc["chain"]) == a})
    else:
        for a, meta in sorted(idx["wallets"].items()):
            targets.append({**meta, "is_default": idx.get("defaults", {}).get(meta.get("chain")) == a})

    results: List[Dict[str, Any]] = []
    sol_targets = [t for t in targets if t["chain"] == "solana"]
    evm_targets = [t for t in targets if t["chain"] != "solana"]

    sol_map: Dict[str, Dict[str, Any]] = {}
    if len(sol_targets) > 1:
        try:
            sol_map = fetch_sol_balances_batch([t["address"] for t in sol_targets])
        except Exception:
            sol_map = {}

    with ThreadPoolExecutor(max_workers=min(4, max(1, len(evm_targets) + (0 if sol_map else len(sol_targets))))) as ex:
        futs = []
        for t in targets:
            if t["chain"] == "solana":
                if t["address"] in sol_map:
                    futs.append((t, None))
                else:
                    futs.append((t, ex.submit(fetch_sol_balances, t["address"])))
            else:
                futs.append((t, ex.submit(fetch_evm_balances, t["address"])))
        for t, f in futs:
            if f is None:
                bal = sol_map[t["address"]]
            else:
                try:
                    bal = f.result()
                except Exception as e:
                    bal = {"ok": False, "error": redact_secrets(str(e)[:140])}
            results.append({**t, "balances": bal})

    if args.card:
        # Show defaults and funded wallets first so primary vault is never truncated on mobile!
        def _rank(r: Dict[str, Any]) -> Tuple[int, int, str]:
            b = r.get("balances") or {}
            funded = int(b.get("lamports") or 0) > 0 if r["chain"] == "solana" else any(
                int((nv or {}).get("wei") or 0) > 0 or str((nv or {}).get("usdc") or "0") != "0"
                for nv in (b.get("networks") or {}).values()
            )
            return (0 if r.get("is_default") else 1, 0 if funded else 1, str(r.get("alias") or ""))

        ordered = sorted(results, key=_rank)
        lines = [f"💳 Agent Crypto Wallet Balances ({len(ordered)})"]
        zero_sol_cnt = 0
        for r in ordered:
            star = " ★" if r["is_default"] else ""
            b = r["balances"]
            if r["chain"] == "solana":
                sol_s = format_asset_human(b.get("sol", "0")) if b.get("ok") else "err"
                usdc_s = b.get("usdc", "0") if b.get("ok") else "?"
                if len(ordered) > 8 and not r.get("is_default") and b.get("ok") and int(b.get("lamports") or 0) == 0 and usdc_s == "0":
                    zero_sol_cnt += 1
                    continue
                lines.append(f"• ◎ {r['label']}{star} ({short_id(r['address'], 6, 4)}): {sol_s} SOL · {usdc_s} USDC")
            else:
                nets = b.get("networks") or {}
                b_eth = format_asset_human((nets.get("base") or {}).get("eth", "0"))
                b_usdc = (nets.get("base") or {}).get("usdc", "0")
                e_eth = format_asset_human((nets.get("ethereum") or {}).get("eth", "0"))
                e_usdc = (nets.get("ethereum") or {}).get("usdc", "0")
                lines.append(f"• Ξ {r['label']}{star} ({short_id(r['address'], 6, 4)}):")
                lines.append(f"  Base: {b_eth} ETH · {b_usdc} USDC")
                lines.append(f"  Ethereum: {e_eth} ETH · {e_usdc} USDC")
        if zero_sol_cnt:
            lines.append(f"• (+ {zero_sol_cnt} other SOL wallets at 0 SOL)")
        if not results:
            lines.append("• No crypto wallets yet — tap ➕ New Crypto Wallet.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "wallets": results}, indent=2))
    return 0


def cmd_send_sol(args: argparse.Namespace) -> int:
    alias, doc = load_crypto_wallet(args.from_alias, chain="solana")
    to_addr, to_lbl = resolve_crypto_recipient(args.to, chain="solana")
    lamports = decimal_to_atomic(args.amount, 9)
    sol_dec = Decimal(lamports) / Decimal(10**9)
    large = sol_dec >= SOL_PROBE_THRESHOLD

    binding = canonical_binding(
        op="sol_transfer",
        wallet_alias=alias,
        actor=doc["address"],
        target=to_addr,
        amount_micros=lamports,
        params={"lamports": lamports, "chain": "solana"},
    )

    if args.dry_run or not args.confirm:
        bal = fetch_sol_balances(doc["address"])
        have = int(bal.get("lamports", 0))
        ok_bal = have >= lamports + 5000
        tok = mint_token(binding, summary=f"Send {format_asset_human(sol_dec)} SOL from {doc['label']} to {to_lbl}") if ok_bal else None
        if tok:
            now_s = int(time.time())
            _atomic_write(
                get_state_dir() / "pending_sol_transfer.json",
                {
                    "op": "sol_transfer",
                    "from_alias": alias,
                    "to": to_addr,
                    "to_label": to_lbl,
                    "amount": format_asset_human(sol_dec),
                    "summary": f"Send {format_asset_human(sol_dec)} SOL from {alias} to {to_lbl}",
                    "confirm_token": tok["confirm_token"],
                    "ready": 1,
                    "created_at": now_s,
                    "expires_at": int(tok["expires_at"]),
                },
            )
        out = {
            "ok": ok_bal,
            "dry_run": True,
            "from_alias": alias,
            "from_label": doc.get("label"),
            "from_address": doc["address"],
            "to_address": to_addr,
            "to_label": to_lbl,
            "amount_sol": format_asset_human(sol_dec),
            "lamports": lamports,
            "balance_sol": format_asset_human(bal.get("sol")),
            "est_fee_sol": "0.000005",
            "large_probe_recommended": large,
            "error": None if ok_bal else f"INSUFFICIENT_SOL: need {lamports + 5000} lamports, have {have}",
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not ok_bal:
                notify_process_failed("SOL Send Preflight", error_code="INSUFFICIENT_SOL", reason=out["error"], safety_status="🛡️ 0 SOL spent.")
            else:
                card = (
                    f"◎ Verify SOL Transfer (Dry Run)\n"
                    f"• From: {doc.get('label')} ({short_id(doc['address'], 6, 4)})\n"
                    f"• To: {to_lbl}\n"
                    f"• Amount: {format_asset_human(sol_dec)} SOL (fee ~0.000005 SOL)\n"
                    f"• Balance: {format_asset_human(bal.get('sol'))} SOL\n\n"
                    f"Expires in {tok['ttl_s']}s — tap to approve:"
                )
                send_preset("confirm-large-crypto-tx" if large else "confirm-crypto-tx", text=card)
        return 0 if ok_bal else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_sol_transfer.json").unlink(missing_ok=True)
    except Exception:
        pass

    if args.notify:
        notify_process_started("SOL Transfer", wallet=doc.get("label", alias), details=f"{format_asset_human(sol_dec)} SOL -> {to_lbl}")

    bh = (sol_rpc("getLatestBlockhash", [{"commitment": "finalized"}]).get("value") or {}).get("blockhash")
    ix = sol_ix_transfer(doc["address"], to_addr, lamports)
    raw_tx, sig_b58, _ = sol_compile_and_sign_v0(fee_payer_seed_b58=doc["privkey_b58"], recent_blockhash_b58=bh, instructions=[ix])
    sent_sig = sol_rpc("sendTransaction", [base64.b64encode(raw_tx).decode("ascii"), {"encoding": "base64"}])
    status = "submitted"
    for _ in range(10):
        time.sleep(2)
        st = (sol_rpc("getSignatureStatuses", [[sent_sig], {"searchTransactionHistory": True}]).get("value") or [None])[0]
        if isinstance(st, dict):
            if st.get("err"):
                status = f"error:{st['err']}"
                break
            if st.get("confirmationStatus") in ("confirmed", "finalized"):
                status = str(st["confirmationStatus"])
                break
    out = {"ok": not status.startswith("error:"), "signature": sent_sig, "status": status, "solscan_url": f"https://solscan.io/tx/{sent_sig}"}
    print(json.dumps(out, indent=2))
    if args.notify:
        if out["ok"]:
            notify_process_completed(f"Sent {format_asset_human(sol_dec)} SOL", summary=f"to {to_lbl} ({status})", receipt=out["solscan_url"])
        else:
            notify_process_failed("SOL Transfer", error_code="SOL_TX_ERR", reason=status)
    return 0 if out["ok"] else 2


def cmd_send_spl(args: argparse.Namespace) -> int:
    alias, doc = load_crypto_wallet(args.from_alias, chain="solana")
    to_addr, to_lbl = resolve_crypto_recipient(args.to, chain="solana")
    mint = (args.mint or SOL_USDC_MINT).strip()
    decimals = int(args.decimals)
    atomic = decimal_to_atomic(args.amount, decimals)
    symbol = "USDC" if mint == SOL_USDC_MINT else short_id(mint, 4, 4)

    binding = canonical_binding(
        op="spl_transfer",
        wallet_alias=alias,
        actor=doc["address"],
        target=to_addr,
        amount_micros=atomic,
        params={"mint": mint, "atomic": atomic, "decimals": decimals},
    )
    if args.dry_run or not args.confirm:
        dst_ata = sol_associated_token_address(to_addr, mint)
        info = sol_rpc("getAccountInfo", [dst_ata, {"encoding": "base64"}])
        needs_ata = (info or {}).get("value") is None
        tok = mint_token(binding, summary=f"Send {args.amount} {symbol} (Solana) to {to_lbl}")
        out = {
            "ok": True,
            "dry_run": True,
            "from_label": doc.get("label"),
            "to_label": to_lbl,
            "mint": mint,
            "symbol": symbol,
            "amount": args.amount,
            "creates_recipient_ata": needs_ata,
            "confirm_token": tok["confirm_token"],
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            ata_note = "\n• Auto-creates recipient ATA (~0.00204 SOL rent)" if needs_ata else ""
            send_preset("confirm-crypto-tx", text=f"💵 Verify Solana {symbol} Transfer (Dry Run)\n• From: {doc.get('label')}\n• To: {to_lbl}\n• Amount: {args.amount} {symbol}{ata_note}\n\nTap Approve Crypto Tx:")
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    bh = (sol_rpc("getLatestBlockhash", [{"commitment": "finalized"}]).get("value") or {}).get("blockhash")
    ixs = [
        sol_ix_create_ata_idempotent(doc["address"], to_addr, mint),
        sol_ix_spl_transfer_checked(owner_b58=doc["address"], dest_owner_b58=to_addr, mint_b58=mint, amount_atomic=atomic, decimals=decimals),
    ]
    raw_tx, _, _ = sol_compile_and_sign_v0(fee_payer_seed_b58=doc["privkey_b58"], recent_blockhash_b58=bh, instructions=ixs)
    sent_sig = sol_rpc("sendTransaction", [base64.b64encode(raw_tx).decode("ascii"), {"encoding": "base64"}])
    out = {"ok": True, "signature": sent_sig, "solscan_url": f"https://solscan.io/tx/{sent_sig}"}
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(f"Sent {args.amount} {symbol}", summary=f"to {to_lbl}", receipt=out["solscan_url"])
    return 0


def cmd_send_eth(args: argparse.Namespace) -> int:
    chain = args.chain.strip().lower()
    alias, doc = load_crypto_wallet(args.from_alias, chain="evm")
    to_addr, to_lbl = resolve_crypto_recipient(args.to, chain="evm")
    wei = decimal_to_atomic(args.amount, 18)
    eth_dec = Decimal(wei) / Decimal(10**18)
    large = eth_dec >= ETH_PROBE_THRESHOLD

    binding = canonical_binding(
        op="evm_transfer",
        wallet_alias=alias,
        actor=doc["address"],
        target=to_addr,
        amount_micros=int(eth_dec * Decimal(10**6)),
        params={"chain": chain, "wei": str(wei)},
    )
    if args.dry_run or not args.confirm:
        bal_hex = evm_rpc(chain, "eth_getBalance", [doc["address"], "latest"])
        have_wei = int(bal_hex, 16)
        gas_price = int(evm_rpc(chain, "eth_gasPrice", []), 16)
        max_fee = int(gas_price * 1.25)
        est_cost = wei + 21000 * max_fee
        ok_bal = have_wei >= est_cost
        tok = mint_token(binding, summary=f"Send {format_asset_human(eth_dec)} ETH ({chain}) to {to_lbl}") if ok_bal else None
        out = {
            "ok": ok_bal,
            "dry_run": True,
            "chain": chain,
            "from_label": doc.get("label"),
            "to_label": to_lbl,
            "amount_eth": format_asset_human(eth_dec),
            "balance_eth": format_asset_human(Decimal(have_wei) / Decimal(10**18)),
            "confirm_token": tok["confirm_token"] if tok else None,
            "error": None if ok_bal else "INSUFFICIENT_ETH_FOR_VALUE_PLUS_GAS",
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not ok_bal:
                notify_process_failed(f"ETH ({chain}) Send Preflight", error_code="INSUFFICIENT_ETH", reason=out["error"], safety_status="🛡️ 0 ETH spent.")
            else:
                send_preset(
                    "confirm-large-crypto-tx" if large else "confirm-crypto-tx",
                    text=f"Ξ Verify {chain.title()} ETH Transfer (Dry Run)\n• From: {doc.get('label')} ({short_id(doc['address'], 6, 4)})\n• To: {to_lbl}\n• Amount: {format_asset_human(eth_dec)} ETH\n• Balance: {out['balance_eth']} ETH\n\nTap to approve:",
                )
        return 0 if ok_bal else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    nonce = int(evm_rpc(chain, "eth_getTransactionCount", [doc["address"], "pending"]), 16)
    gas_price = int(evm_rpc(chain, "eth_gasPrice", []), 16)
    prio = min(gas_price, 100_000_000 if chain == "base" else 1_500_000_000)
    max_fee = max(int(gas_price * 1.3), prio + 1)
    raw_tx, tx_hash = evm_sign_eip1559_tx(
        doc["privkey_hex"],
        chain_id=EVM_CHAINS[chain]["chain_id"],
        nonce=nonce,
        max_priority_fee_wei=prio,
        max_fee_wei=max_fee,
        gas_limit=21000,
        to_address=to_addr,
        value_wei=wei,
    )
    sent = evm_rpc(chain, "eth_sendRawTransaction", [raw_tx])
    url = EVM_CHAINS[chain]["explorer"] + str(sent)
    print(json.dumps({"ok": True, "chain": chain, "tx_hash": sent, "explorer_url": url}, indent=2))
    if args.notify:
        notify_process_completed(f"Sent {format_asset_human(eth_dec)} ETH ({chain})", summary=f"to {to_lbl}", receipt=url)
    return 0


def cmd_send_erc20(args: argparse.Namespace) -> int:
    chain = args.chain.strip().lower()
    alias, doc = load_crypto_wallet(args.from_alias, chain="evm")
    to_addr, to_lbl = resolve_crypto_recipient(args.to, chain="evm")
    contract = evm_checksum_address(args.contract or EVM_CHAINS[chain]["usdc"])
    decimals = int(args.decimals)
    atomic = decimal_to_atomic(args.amount, decimals)
    symbol = "USDC" if contract.lower() == EVM_CHAINS[chain]["usdc"].lower() else short_id(contract, 6, 4)

    binding = canonical_binding(
        op="erc20_transfer",
        wallet_alias=alias,
        actor=doc["address"],
        target=to_addr,
        amount_micros=atomic,
        params={"chain": chain, "contract": contract, "atomic": str(atomic)},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Send {args.amount} {symbol} ({chain}) to {to_lbl}")
        print(json.dumps({"ok": True, "dry_run": True, "chain": chain, "from_label": doc.get("label"), "to_label": to_lbl, "symbol": symbol, "amount": args.amount, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-crypto-tx", text=f"💵 Verify {chain.title()} {symbol} Transfer (Dry Run)\n• From: {doc.get('label')}\n• To: {to_lbl}\n• Amount: {args.amount} {symbol}\n\nTap Approve Crypto Tx:")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    calldata = evm_encode_erc20_transfer(to_addr, atomic)
    nonce = int(evm_rpc(chain, "eth_getTransactionCount", [doc["address"], "pending"]), 16)
    gas_price = int(evm_rpc(chain, "eth_gasPrice", []), 16)
    prio = min(gas_price, 100_000_000 if chain == "base" else 1_500_000_000)
    max_fee = max(int(gas_price * 1.3), prio + 1)
    raw_tx, _ = evm_sign_eip1559_tx(
        doc["privkey_hex"],
        chain_id=EVM_CHAINS[chain]["chain_id"],
        nonce=nonce,
        max_priority_fee_wei=prio,
        max_fee_wei=max_fee,
        gas_limit=75000,
        to_address=contract,
        value_wei=0,
        data=calldata,
    )
    sent = evm_rpc(chain, "eth_sendRawTransaction", [raw_tx])
    url = EVM_CHAINS[chain]["explorer"] + str(sent)
    print(json.dumps({"ok": True, "chain": chain, "tx_hash": sent, "explorer_url": url}, indent=2))
    if args.notify:
        notify_process_completed(f"Sent {args.amount} {symbol} ({chain})", summary=f"to {to_lbl}", receipt=url)
    return 0


def cmd_nonce_status(args: argparse.Namespace) -> int:
    """Inspect Solana durable-nonce account readiness for self-custody POASwap buys."""
    alias, doc = load_crypto_wallet(args.alias, chain="solana")
    count = max(1, min(5, int(getattr(args, "slots", 2) or 2)))
    slots = [sol_fetch_durable_nonce(doc["address"], slot=i) for i in range(count)]
    ready = sum(1 for s in slots if s.get("initialized"))
    if args.card:
        lines = [f"🔐 Solana Durable Nonce Slots ({doc.get('label') or alias} · {ready}/{count} ready)"]
        for s in slots:
            st = "✓ ready" if s.get("initialized") else "not set up"
            lines.append(f"• Slot {s['slot']}: {short_id(s['nonce_account'], 6, 4)} [{st}]")
        if ready == 0:
            lines.append("• One-time setup (~0.00054 SOL refundable rent/slot) keeps buy payments valid while sellers sign.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "alias": alias, "address": doc["address"], "ready": ready, "slots": slots}, indent=2))
    return 0


def cmd_nonce_init(args: argparse.Namespace) -> int:
    """
    Create & initialize 1..2 deterministic Solana durable nonce account(s) via CreateAccountWithSeed
    in a single atomic v0 transaction (requires only the SOL vault key; rent is refundable).
    """
    alias, doc = load_crypto_wallet(args.alias, chain="solana")
    start_slot = max(0, min(9, int(getattr(args, "slot", 0) or 0)))
    count = max(1, min(2, int(getattr(args, "slots", 1) or 1)))
    slot_ids = list(range(start_slot, min(10, start_slot + count)))
    existing = [sol_fetch_durable_nonce(doc["address"], slot=s) for s in slot_ids]
    needed = [s for s in existing if not s.get("initialized")]
    if not needed:
        print(json.dumps({"ok": True, "already_ready": True, "alias": alias, "slots": existing}, indent=2))
        return 0

    rent_each = int(sol_rpc("getMinimumBalanceForRentExemption", [SOL_NONCE_ACCOUNT_SPACE]))
    total_lamports = rent_each * len(needed)
    binding = canonical_binding(
        op="sol_nonce_init",
        wallet_alias=alias,
        actor=doc["address"],
        target=",".join(s["nonce_account"] for s in needed),
        amount_micros=total_lamports,
        params={"slots": [s["slot"] for s in needed], "rent_each": rent_each},
    )

    if args.dry_run or not args.confirm:
        bal = fetch_sol_balances(doc["address"])
        have = int(bal.get("lamports") or 0)
        ok_bal = have >= total_lamports + 5000
        tok = mint_token(binding, summary=f"Init {len(needed)} Solana durable nonce slot(s) for {alias}") if ok_bal else None
        if tok:
            _atomic_write(
                get_state_dir() / "pending_nonce_init.json",
                {
                    "op": "sol_nonce_init",
                    "alias": alias,
                    "slot": start_slot,
                    "slots": count,
                    "confirm_token": tok["confirm_token"],
                    "ready": len(needed),
                    "expires_at": int(tok["expires_at"]),
                },
            )
        tot_sol = format_asset_human(Decimal(total_lamports) / Decimal(10**9))
        out = {
            "ok": ok_bal,
            "dry_run": True,
            "alias": alias,
            "slots_to_init": [s["slot"] for s in needed],
            "nonce_accounts": [s["nonce_account"] for s in needed],
            "rent_each_lamports": rent_each,
            "total_rent_sol": tot_sol,
            "balance_sol": format_asset_human(bal.get("sol")),
            "error": None if ok_bal else f"INSUFFICIENT_SOL: need {total_lamports + 5000} lamports, have {have}",
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify and ok_bal:
            send_preset(
                "confirm-crypto-tx",
                text=(
                    f"🔧 One-Time Solana Swap Nonce Setup\n"
                    f"• Wallet: {doc.get('label') or alias} ({format_asset_human(bal.get('sol'))} SOL)\n"
                    f"• Slots: {len(needed)} (allows up to {len(needed)} active POA buys at once)\n"
                    f"• Deposit: ~{tot_sol} SOL refundable rent (+ 0.000005 SOL fee)\n\n"
                    f"Tap ✅ Approve Crypto Tx to initialize:"
                ),
            )
        return 0 if ok_bal else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    try:
        (get_state_dir() / "pending_nonce_init.json").unlink(missing_ok=True)
    except Exception:
        pass
    ixs: List[Dict[str, Any]] = []
    for s in needed:
        ixs.append(sol_ix_create_account_with_seed(doc["address"], s["nonce_account"], doc["address"], s["seed"], rent_each, SOL_NONCE_ACCOUNT_SPACE))
        ixs.append(sol_ix_initialize_nonce_account(s["nonce_account"], doc["address"]))
    bh = (sol_rpc("getLatestBlockhash", [{"commitment": "confirmed"}]).get("value") or {}).get("blockhash")
    raw_tx, sig_b58, _ = sol_compile_and_sign_v0(fee_payer_seed_b58=doc["privkey_b58"], recent_blockhash_b58=str(bh), instructions=ixs)
    sent = sol_rpc("sendTransaction", [base64.b64encode(raw_tx).decode("ascii"), {"encoding": "base64", "skipPreflight": False, "preflightCommitment": "confirmed"}])
    # Wait briefly for confirmation so immediate follow-up sc-swap-take sees initialized nonce account
    confirmed = False
    for _ in range(15):
        time.sleep(2.0)
        st = (sol_rpc("getSignatureStatuses", [[str(sent)], {"searchTransactionHistory": True}]) or {}).get("value") or []
        if st and isinstance(st[0], dict) and st[0].get("confirmationStatus") in ("confirmed", "finalized"):
            confirmed = st[0].get("err") is None
            break
    url = f"https://solscan.io/tx/{sent}"
    print(json.dumps({"ok": True, "signature": sent, "confirmed": confirmed, "slots": [s["slot"] for s in needed], "nonce_accounts": [s["nonce_account"] for s in needed], "explorer_url": url}, indent=2))
    if args.notify:
        notify_process_completed("Solana Nonce Setup Ready", summary=f"{len(needed)} slot(s) initialized on {doc.get('label') or alias}", receipt=url)
    return 0


def cmd_nonce_withdraw(args: argparse.Namespace) -> int:
    """Reclaim rent-exempt SOL from an unused Solana durable nonce account back to the vault."""
    alias, doc = load_crypto_wallet(args.alias, chain="solana")
    slot = max(0, min(9, int(getattr(args, "slot", 0) or 0)))
    ninfo = sol_fetch_durable_nonce(doc["address"], slot=slot)
    if not ninfo.get("exists") or int(ninfo.get("lamports") or 0) <= 0:
        print(json.dumps({"ok": False, "error": f"Durable nonce slot {slot} does not exist or is empty."}, indent=2))
        return 2
    lamports = int(ninfo["lamports"])
    binding = canonical_binding(
        op="sol_nonce_withdraw",
        wallet_alias=alias,
        actor=doc["address"],
        target=ninfo["nonce_account"],
        amount_micros=lamports,
        params={"slot": slot},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Reclaim {format_asset_human(Decimal(lamports)/Decimal(10**9))} SOL from nonce slot {slot}")
        print(json.dumps({"ok": True, "dry_run": True, "slot": slot, "nonce_account": ninfo["nonce_account"], "lamports": lamports, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-crypto-tx", text=f"♻️ Reclaim Solana Nonce Rent (Slot {slot})\n• Returns {format_asset_human(Decimal(lamports)/Decimal(10**9))} SOL -> {doc.get('label') or alias}")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    bh = (sol_rpc("getLatestBlockhash", [{"commitment": "confirmed"}]).get("value") or {}).get("blockhash")
    ix = sol_ix_withdraw_nonce_account(ninfo["nonce_account"], doc["address"], doc["address"], lamports)
    raw_tx, _, _ = sol_compile_and_sign_v0(fee_payer_seed_b58=doc["privkey_b58"], recent_blockhash_b58=str(bh), instructions=[ix])
    sent = sol_rpc("sendTransaction", [base64.b64encode(raw_tx).decode("ascii"), {"encoding": "base64", "skipPreflight": False}])
    print(json.dumps({"ok": True, "signature": sent, "reclaimed_lamports": lamports, "explorer_url": f"https://solscan.io/tx/{sent}"}, indent=2))
    return 0


def cmd_sign_swap_sol(args: argparse.Namespace) -> int:
    """Sign a Solana SOL transfer WITHOUT broadcasting (for coordinated receipt-before-broadcast swap-intent)."""
    alias, doc = load_crypto_wallet(args.from_alias, chain="solana")
    to_addr, to_lbl = resolve_crypto_recipient(args.to, chain="solana")
    lamports = decimal_to_atomic(args.amount, 9)
    binding = canonical_binding(op="sign_swap_sol_nobroadcast", wallet_alias=alias, actor=doc["address"], target=to_addr, amount_micros=lamports)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Sign (no-broadcast) {args.amount} SOL swap leg to {to_lbl}")
        print(json.dumps({"ok": True, "dry_run": True, "broadcast": False, "from_label": doc.get("label"), "to": to_addr, "lamports": lamports, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-swap", text=f"🔐 Sign Coordinated SOL Swap Leg (No Broadcast)\n• From: {doc.get('label')}\n• To: {to_lbl}\n• Amount: {args.amount} SOL\n• Broadcast: FALSE (held for receipt-before-broadcast swap-intent)")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    bh = (sol_rpc("getLatestBlockhash", [{"commitment": "finalized"}]).get("value") or {}).get("blockhash")
    ix = sol_ix_transfer(doc["address"], to_addr, lamports)
    raw_tx, sig_b58, _ = sol_compile_and_sign_v0(fee_payer_seed_b58=doc["privkey_b58"], recent_blockhash_b58=bh, instructions=[ix])
    print(json.dumps({"ok": True, "broadcast": False, "ref": sig_b58, "signed_tx_b64": base64.b64encode(raw_tx).decode("ascii"), "from": doc["address"], "to": to_addr, "lamports": lamports}, indent=2))
    return 0


def cmd_sign_poa_owns(args: argparse.Namespace) -> int:
    """Sign exact `poa-owns:<poa1_address>` ownership proof for minepoa.com `chains-update`."""
    alias, doc = load_crypto_wallet(args.alias)
    poa_addr = validate_poa_address(args.poa)
    msg_str = f"poa-owns:{poa_addr}"
    binding = canonical_binding(op="sign_poa_owns", wallet_alias=alias, actor=doc["address"], target=poa_addr, params={"chain": doc["chain"]})
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Sign poa-owns proof linking {doc['label']} -> {short_id(poa_addr)}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "chain": doc["chain"], "address": doc["address"], "message": msg_str, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"🔗 Sign PoA Chain Proof (Dry Run)\n• Wallet: {doc.get('label')} ({doc['chain']})\n• Proves ownership for: {short_id(poa_addr, 8, 5)}")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    if doc["chain"] == "solana":
        sig = b58encode(sol_sign_bytes(doc["privkey_b58"], msg_str.encode("utf-8")))
        proof_key = "solana"
    else:
        sig = evm_personal_sign(doc["privkey_hex"], msg_str)
        proof_key = "ethereum"
    print(json.dumps({"ok": True, "chain_key": proof_key, "address": doc["address"], "message": msg_str, "signature": sig}, indent=2))
    return 0


def cmd_contacts(args: argparse.Namespace) -> int:
    data = load_contacts()
    if args.cmd == "contacts-add":
        a = validate_alias(args.alias)
        ch = args.chain.strip().lower()
        addr = args.address.strip()
        if ch in ("evm", "base", "ethereum"):
            addr = evm_checksum_address(addr)
        elif ch == "solana":
            b58decode(addr, expected_len=32)
        elif ch == "poa":
            addr = validate_poa_address(addr)
        data["contacts"][a] = {"alias": a, "chain": ch, "address": addr, "label": (args.label or a).strip(), "updated_at": int(time.time())}
        save_contacts(data)
        print(json.dumps({"ok": True, "contact": data["contacts"][a]}, indent=2))
        return 0
    if args.cmd == "contacts-remove":
        a = validate_alias(args.alias)
        removed = data["contacts"].pop(a, None) is not None
        save_contacts(data)
        print(json.dumps({"ok": removed, "removed": a}, indent=2))
        return 0 if removed else 2
    rows = sorted(data["contacts"].values(), key=lambda x: (x.get("chain", ""), x.get("alias", "")))
    if args.card:
        lines = [f"📒 Saved Address Book ({len(rows)})"]
        for r in rows:
            lines.append(f"• {r['label']} ({r['alias']} · {r['chain']}): {short_id(r['address'], 8, 5)}")
        if not rows:
            lines.append("• No contacts saved yet.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "count": len(rows), "contacts": rows}, indent=2))
    return 0


def cmd_delete(args: argparse.Namespace) -> int:
    alias, doc = load_crypto_wallet(args.alias)
    binding = canonical_binding(op="delete_crypto_wallet", wallet_alias=alias, actor=doc["address"], target=alias)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"DELETE crypto wallet {alias}")
        print(json.dumps({"ok": True, "dry_run": True, "alias": alias, "label": doc.get("label"), "address": doc["address"], "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-key", text=f"⚠️ DELETE Crypto Wallet '{doc.get('label')}' ({alias})\nBack up its secret key first!")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    crypto_wallet_path(alias).unlink(missing_ok=True)
    idx = load_crypto_index()
    idx["wallets"].pop(alias, None)
    for ch, def_a in list(idx.get("defaults", {}).items()):
        if def_a == alias:
            idx["defaults"][ch] = next((k for k, v in idx["wallets"].items() if v.get("chain") == ch), None)
    save_crypto_index(idx)
    print(json.dumps({"ok": True, "deleted": alias}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Exclusive Multi-Chain Crypto Wallet (Solana + Base/Ethereum)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ib = sub.add_parser("init-bundle", help="Initialize exclusive POASWAP-AGENT sol-main + evm-main wallets")
    p_ib.add_argument("--sol-label", default="POASwap SOL Vault")
    p_ib.add_argument("--evm-label", default="POASwap Base/ETH Vault")
    p_ib.add_argument("--notify", action="store_true")

    p_cr = sub.add_parser("create", help="Generate a new exclusive Solana or EVM wallet")
    p_cr.add_argument("--chain", choices=["solana", "evm"], required=True)
    p_cr.add_argument("--alias", required=True)
    p_cr.add_argument("--label", default="")
    p_cr.add_argument("--tag", default="")
    p_cr.add_argument("--notes", default="")
    p_cr.add_argument("--default", action="store_true")
    p_cr.add_argument("--overwrite", action="store_true")
    p_cr.add_argument("--notify", action="store_true")

    p_im = sub.add_parser("import", help="Import Solana or EVM key via 0600 file or stdin (never argv)")
    p_im.add_argument("--chain", choices=["solana", "evm"], required=True)
    p_im.add_argument("--alias", required=True)
    p_im.add_argument("--label", default="")
    p_im.add_argument("--tag", default="imported")
    p_im.add_argument("--notes", default="")
    p_im.add_argument("--secret-file", default=None)
    p_im.add_argument("--secret-stdin", action="store_true")
    p_im.add_argument("--default", action="store_true")
    p_im.add_argument("--overwrite", action="store_true")
    p_im.add_argument("--notify", action="store_true")

    p_lb = sub.add_parser("label", help="Update human label, tag, or notes on a wallet")
    p_lb.add_argument("--alias", required=True)
    p_lb.add_argument("--label", default=None)
    p_lb.add_argument("--tag", default=None)
    p_lb.add_argument("--notes", default=None)

    p_rn = sub.add_parser("rename", help="Rename wallet alias slug")
    p_rn.add_argument("--old", required=True)
    p_rn.add_argument("--new", required=True)

    p_df = sub.add_parser("set-default", help="Set default wallet for its chain")
    p_df.add_argument("--alias", required=True)

    p_ls = sub.add_parser("list", help="List exclusive agent crypto wallets")
    p_ls.add_argument("--chain", choices=["all", "solana", "evm"], default="all")
    p_ls.add_argument("--card", action="store_true")

    p_bl = sub.add_parser("balances", help="Live SOL/USDC & Base/Ethereum ETH/USDC balances")
    p_bl.add_argument("--alias", default=None)
    p_bl.add_argument("--all", action="store_true")
    p_bl.add_argument("--card", action="store_true")

    p_ss = sub.add_parser("send-sol", help="Send native SOL (dry-run -> button confirm)")
    p_ss.add_argument("--from", dest="from_alias", default=None)
    p_ss.add_argument("--to", required=True)
    p_ss.add_argument("--amount", required=True)
    p_ss.add_argument("--dry-run", action="store_true")
    p_ss.add_argument("--confirm", default=None)
    p_ss.add_argument("--notify", action="store_true")

    p_sp = sub.add_parser("send-spl", help="Send Solana SPL token (default USDC; auto-ATA create)")
    p_sp.add_argument("--from", dest="from_alias", default=None)
    p_sp.add_argument("--to", required=True)
    p_sp.add_argument("--amount", required=True)
    p_sp.add_argument("--mint", default=SOL_USDC_MINT)
    p_sp.add_argument("--decimals", type=int, default=6)
    p_sp.add_argument("--dry-run", action="store_true")
    p_sp.add_argument("--confirm", default=None)
    p_sp.add_argument("--notify", action="store_true")

    p_se = sub.add_parser("send-eth", help="Send native ETH on Base or Ethereum")
    p_se.add_argument("--chain", choices=["base", "ethereum"], default="base")
    p_se.add_argument("--from", dest="from_alias", default=None)
    p_se.add_argument("--to", required=True)
    p_se.add_argument("--amount", required=True)
    p_se.add_argument("--dry-run", action="store_true")
    p_se.add_argument("--confirm", default=None)
    p_se.add_argument("--notify", action="store_true")

    p_er = sub.add_parser("send-erc20", help="Send ERC-20 token on Base or Ethereum (default USDC)")
    p_er.add_argument("--chain", choices=["base", "ethereum"], default="base")
    p_er.add_argument("--from", dest="from_alias", default=None)
    p_er.add_argument("--to", required=True)
    p_er.add_argument("--amount", required=True)
    p_er.add_argument("--contract", default=None)
    p_er.add_argument("--decimals", type=int, default=6)
    p_er.add_argument("--dry-run", action="store_true")
    p_er.add_argument("--confirm", default=None)
    p_er.add_argument("--notify", action="store_true")

    p_sw = sub.add_parser("sign-swap-sol", help="Sign Solana SOL swap leg WITHOUT broadcasting (for receipt-before-broadcast)")
    p_sw.add_argument("--from", dest="from_alias", default=None)
    p_sw.add_argument("--to", required=True)
    p_sw.add_argument("--amount", required=True)
    p_sw.add_argument("--dry-run", action="store_true")
    p_sw.add_argument("--confirm", default=None)
    p_sw.add_argument("--notify", action="store_true")

    p_ns = sub.add_parser("nonce-status", help="Inspect Solana durable nonce slots for self-custody POA buys")
    p_ns.add_argument("--alias", default=None)
    p_ns.add_argument("--slots", type=int, default=2)
    p_ns.add_argument("--card", action="store_true")

    p_ni = sub.add_parser("nonce-init", help="One-time setup of 1..2 Solana durable nonce slots (refundable rent)")
    p_ni.add_argument("--alias", default=None)
    p_ni.add_argument("--slot", type=int, default=0)
    p_ni.add_argument("--slots", type=int, default=2)
    p_ni.add_argument("--dry-run", action="store_true")
    p_ni.add_argument("--confirm", default=None)
    p_ni.add_argument("--notify", action="store_true")

    p_nw = sub.add_parser("nonce-withdraw", help="Reclaim refundable SOL rent from a durable nonce slot")
    p_nw.add_argument("--alias", default=None)
    p_nw.add_argument("--slot", type=int, default=0)
    p_nw.add_argument("--dry-run", action="store_true")
    p_nw.add_argument("--confirm", default=None)
    p_nw.add_argument("--notify", action="store_true")

    p_po = sub.add_parser("sign-poa-owns", help="Sign poa-owns:<poa1> proof for minepoa chains-update")
    p_po.add_argument("--alias", required=True)
    p_po.add_argument("--poa", required=True)
    p_po.add_argument("--dry-run", action="store_true")
    p_po.add_argument("--confirm", default=None)
    p_po.add_argument("--notify", action="store_true")

    p_ca = sub.add_parser("contacts-add", help="Save a labeled recipient address in Address Book")
    p_ca.add_argument("--alias", required=True)
    p_ca.add_argument("--chain", choices=["solana", "base", "ethereum", "evm", "poa"], required=True)
    p_ca.add_argument("--address", required=True)
    p_ca.add_argument("--label", default="")

    p_cl = sub.add_parser("contacts-list", help="List saved labeled contacts")
    p_cl.add_argument("--card", action="store_true")

    p_cr2 = sub.add_parser("contacts-remove", help="Remove a saved contact")
    p_cr2.add_argument("--alias", required=True)

    p_dl = sub.add_parser("delete", help="Delete exclusive crypto wallet (double-gated)")
    p_dl.add_argument("--alias", required=True)
    p_dl.add_argument("--dry-run", action="store_true")
    p_dl.add_argument("--confirm", default=None)
    p_dl.add_argument("--notify", action="store_true")

    args = parser.parse_args()
    dispatch = {
        "init-bundle": cmd_init_bundle,
        "create": cmd_create,
        "import": cmd_import,
        "label": cmd_label,
        "rename": cmd_rename,
        "set-default": cmd_set_default,
        "list": cmd_list,
        "balances": cmd_balances,
        "send-sol": cmd_send_sol,
        "send-spl": cmd_send_spl,
        "send-eth": cmd_send_eth,
        "send-erc20": cmd_send_erc20,
        "sign-swap-sol": cmd_sign_swap_sol,
        "nonce-status": cmd_nonce_status,
        "nonce-init": cmd_nonce_init,
        "nonce-withdraw": cmd_nonce_withdraw,
        "sign-poa-owns": cmd_sign_poa_owns,
        "contacts-add": cmd_contacts,
        "contacts-list": cmd_contacts,
        "contacts-remove": cmd_contacts,
        "delete": cmd_delete,
    }
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
