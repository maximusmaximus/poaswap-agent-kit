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
    SOL_USDC_MINT,
    evm_address_from_privkey,
    evm_checksum_address,
    evm_encode_erc20_transfer,
    evm_generate_keypair,
    evm_personal_sign,
    evm_sign_eip1559_tx,
    sol_associated_token_address,
    sol_compile_and_sign_v0,
    sol_generate_keypair,
    sol_ix_create_ata_idempotent,
    sol_ix_spl_transfer_checked,
    sol_ix_transfer,
    sol_keypair_from_secret,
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


def sol_rpc(method: str, params: List[Any], *, rpc_url: str = SOLANA_RPC_URL) -> Any:
    code, resp, _ = http_request_json(
        "POST",
        rpc_url,
        body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        timeout=15.0,
    )
    if code != 200 or not isinstance(resp, dict) or "error" in resp:
        raise RuntimeError(f"Solana RPC {method} error (HTTP {code}): {redact_secrets(str(resp)[:200])}")
    return resp.get("result")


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
    with ThreadPoolExecutor(max_workers=min(6, max(1, len(targets)))) as ex:
        futs = [
            (t, ex.submit(fetch_sol_balances if t["chain"] == "solana" else fetch_evm_balances, t["address"]))
            for t in targets
        ]
        for t, f in futs:
            try:
                bal = f.result()
            except Exception as e:
                bal = {"ok": False, "error": redact_secrets(str(e)[:140])}
            results.append({**t, "balances": bal})

    if args.card:
        lines = [f"💳 Agent Crypto Wallet Balances ({len(results)})"]
        for r in results:
            star = " ★" if r["is_default"] else ""
            b = r["balances"]
            if r["chain"] == "solana":
                sol_s = format_asset_human(b.get("sol", "0")) if b.get("ok") else "err"
                usdc_s = b.get("usdc", "0") if b.get("ok") else "?"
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
