#!/usr/bin/env python3
"""
poaswap_batch.py — Seamless Multi-Chain Batch Transfer Engine (Solana Atomic + POA Split/Sweep + EVM).

Features:
1. `sol-batch`: Packs up to 12 Solana recipients into ONE SINGLE ATOMIC v0 transaction
   (1 signature, ~0.000005 SOL fee, all-or-nothing), automatically chunking larger lists into
   atomic waves with rolling ETA Telegram progress updates.
2. `poa-split`: Fast in-process POA multi-send with monotonic in-memory nonce allocation
   (zero stale-nonce 400s!), durable pre-I/O journaling, and background watcher enrollment.
3. `poa-sweep`: Consolidates spendable POA from multiple labeled wallets into one target wallet.
4. `evm-batch`: Sequential monotonic-nonce EIP-1559 Base/Ethereum batch ETH sends.
5. Mandatory hard spend caps (--max-sol / --max-poa / --max-eth), single-use HMAC confirm
   tokens (psw1_...), and Telegram `confirm-batch` approval buttons on every batch.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
import time
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_chain_crypto import EVM_CHAINS, evm_sign_eip1559_tx, sol_compile_and_sign_v0, sol_ix_transfer
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import format_micros_to_poa, parse_poa_to_micros, redact_secrets, sign_native_transfer
from poa_http import format_asset_human, format_eta, format_poa_human, short_id
from poa_tx_guard import STATE_BROADCAST_UNKNOWN, STATE_INCLUDED_OPEN_WINDOW, enqueue_tx_watch
from poaswap_keys import (
    fetch_address_state,
    fetch_shared_chain_tip,
    load_wallet,
    resolve_address_or_alias,
    resolve_tx_params,
    sign_and_submit_with_nonce_heal,
    submit_ledger_tx,
)
from poaswap_notify import (
    notify_process_completed,
    notify_process_failed,
    notify_process_progress,
    notify_process_started,
    send_preset,
)
from poaswap_wallet import decimal_to_atomic, evm_rpc, fetch_sol_balances, load_crypto_wallet, resolve_crypto_recipient, sol_rpc

SOL_MAX_IX_PER_TX = 12


def _batch_state_path() -> Path:
    return get_state_dir() / "batch_status.json"


def _save_batch_status(doc: Dict[str, Any]) -> None:
    p = _batch_state_path()
    tmp = p.parent / f".bstat_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass


def _load_targets(targets_file: Optional[str], targets_json: Optional[str]) -> List[Dict[str, Any]]:
    if targets_file:
        p = Path(targets_file).expanduser()
        txt = p.read_text(encoding="utf-8").strip()
        if txt.startswith("["):
            raw = json.loads(txt)
        else:
            # Also support simple CSV lines: `to,amount[,memo]` (optional header row)
            raw = []
            for idx, line in enumerate(txt.splitlines()):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = [c.strip() for c in s.split(",")]
                if idx == 0 and parts[0].lower() in ("to", "address", "recipient"):
                    continue
                if len(parts) < 2:
                    raise ValueError(f"Invalid CSV line {idx + 1}: expected 'to,amount[,memo]'")
                item: Dict[str, Any] = {"to": parts[0], "amount": parts[1]}
                if len(parts) >= 3 and parts[2]:
                    item["memo"] = parts[2]
                raw.append(item)
    elif targets_json:
        raw = json.loads(targets_json)
    else:
        raise ValueError("Provide --targets-file <path.json|csv> or --targets-json '[{\"to\":\"...\",\"amount\":\"...\"}]'")
    if not isinstance(raw, list) or not raw:
        raise ValueError("Targets must be a non-empty list of {to, amount, [memo]} objects.")
    return raw


load_targets = _load_targets


def cmd_sol_batch(args: argparse.Namespace) -> int:
    alias, doc = load_crypto_wallet(args.from_alias, chain="solana")
    raw_targets = _load_targets(args.targets_file, args.targets_json)
    cap_lamports = decimal_to_atomic(args.max_sol, 9)
    wave_size = max(1, min(SOL_MAX_IX_PER_TX, int(args.wave_size)))

    resolved: List[Dict[str, Any]] = []
    total_lamports = 0
    for row in raw_targets:
        to_addr, to_lbl = resolve_crypto_recipient(str(row["to"]), chain="solana")
        lam = decimal_to_atomic(str(row["amount"]), 9)
        total_lamports += lam
        resolved.append({"to": to_addr, "label": to_lbl, "lamports": lam, "sol": format_asset_human(Decimal(lam) / Decimal(10**9))})

    if total_lamports > cap_lamports:
        raise ValueError(
            f"BATCH_CAP_EXCEEDED: Total {format_asset_human(Decimal(total_lamports)/Decimal(10**9))} SOL exceeds --max-sol {args.max_sol} SOL."
        )

    waves = [resolved[i : i + wave_size] for i in range(0, len(resolved), wave_size)]
    binding = canonical_binding(
        op="sol_batch_transfer",
        wallet_alias=alias,
        actor=doc["address"],
        target=f"{len(resolved)}recipients",
        amount_micros=total_lamports,
        params={"targets": [{"to": r["to"], "lamports": r["lamports"]} for r in resolved], "wave_size": wave_size},
    )

    if args.dry_run or not args.confirm:
        bal = fetch_sol_balances(doc["address"])
        have = int(bal.get("lamports", 0))
        fee_est = 5000 * len(waves)
        ok_bal = have >= total_lamports + fee_est
        tok = mint_token(binding, ttl_s=300, summary=f"Atomic SOL batch: {len(resolved)} recipients ({format_asset_human(Decimal(total_lamports)/Decimal(10**9))} SOL)")
        out = {
            "ok": ok_bal,
            "dry_run": True,
            "from_label": doc.get("label"),
            "recipient_count": len(resolved),
            "atomic_waves": len(waves),
            "total_sol": format_asset_human(Decimal(total_lamports) / Decimal(10**9)),
            "balance_sol": format_asset_human(bal.get("sol")),
            "est_fee_sol": format_asset_human(Decimal(fee_est) / Decimal(10**9)),
            "recipients": resolved,
            "error": None if ok_bal else f"INSUFFICIENT_SOL: need {total_lamports + fee_est} lamports, have {have}",
            "confirm_token": tok["confirm_token"] if ok_bal else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not ok_bal:
                notify_process_failed("SOL Batch Preflight", error_code="INSUFFICIENT_SOL", reason=out["error"], safety_status="🛡️ 0 SOL spent.")
            else:
                preview = "\n".join(f"• {r['label']}: {r['sol']} SOL" for r in resolved[:8])
                if len(resolved) > 8:
                    preview += f"\n• …and {len(resolved) - 8} more"
                card = (
                    f"📦 Verify Atomic SOL Batch (Dry Run)\n"
                    f"• From: {doc.get('label')} ({short_id(doc['address'], 6, 4)})\n"
                    f"• Total: {out['total_sol']} SOL across {len(resolved)} recipient(s) ({len(waves)} atomic tx)\n"
                    f"• Balance: {out['balance_sol']} SOL · Est Fee: {out['est_fee_sol']} SOL\n\n"
                    f"{preview}\n\nTap Approve Batch to execute:"
                )
                send_preset("confirm-batch", text=card)
        return 0 if ok_bal else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    batch_id = f"solb_{secrets.token_hex(4)}"
    t0 = time.time()
    if args.notify:
        notify_process_started("Atomic SOL Batch", wallet=doc.get("label", alias), details=f"{len(resolved)} recipients in {len(waves)} atomic tx(s)")

    tx_results = []
    for idx_w, chunk in enumerate(waves, start=1):
        bh = (sol_rpc("getLatestBlockhash", [{"commitment": "finalized"}]).get("value") or {}).get("blockhash")
        ixs = [sol_ix_transfer(doc["address"], r["to"], r["lamports"]) for r in chunk]
        raw_tx, _, _ = sol_compile_and_sign_v0(fee_payer_seed_b58=doc["privkey_b58"], recent_blockhash_b58=bh, instructions=ixs)
        sig = sol_rpc("sendTransaction", [base64.b64encode(raw_tx).decode("ascii"), {"encoding": "base64"}])
        tx_results.append({"wave": idx_w, "recipients": len(chunk), "signature": sig, "solscan_url": f"https://solscan.io/tx/{sig}"})
        elapsed = time.time() - t0
        eta = format_eta((elapsed / idx_w) * (len(waves) - idx_w)) if idx_w < len(waves) else "finishing"
        _save_batch_status({"batch_id": batch_id, "kind": "sol-batch", "done": idx_w, "total": len(waves), "eta": eta, "updated_at": int(time.time())})
        if args.notify and len(waves) > 1:
            notify_process_progress("Atomic SOL Batch", done=idx_w, total=len(waves), eta=eta)

    out = {"ok": True, "batch_id": batch_id, "recipients": len(resolved), "waves": tx_results}
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(
            "Atomic SOL Batch Complete",
            summary=f"{len(resolved)} recipients · {format_asset_human(Decimal(total_lamports)/Decimal(10**9))} SOL",
            receipt=tx_results[0]["solscan_url"] if len(tx_results) == 1 else f"{len(tx_results)} txs",
        )
    return 0


def cmd_poa_split(args: argparse.Namespace) -> int:
    alias, wallet = load_wallet(args.from_alias)
    raw_targets = _load_targets(args.targets_file, args.targets_json)
    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=False)

    resolved: List[Dict[str, Any]] = []
    total_micros = 0
    for row in raw_targets:
        to_addr = resolve_address_or_alias(str(row["to"]))
        m = parse_poa_to_micros(str(row["amount"]), allow_zero=False)
        total_micros += m
        resolved.append({"to": to_addr, "raw_to": str(row["to"]), "micros": m, "poa": format_micros_to_poa(m), "memo": str(row.get("memo") or "")})

    if total_micros > cap_micros:
        raise ValueError(f"BATCH_CAP_EXCEEDED: Total {format_micros_to_poa(total_micros)} POA > cap {format_micros_to_poa(cap_micros)} POA.")

    binding = canonical_binding(
        op="poa_batch_split",
        wallet_alias=alias,
        actor=wallet["address"],
        target=f"{len(resolved)}recipients",
        amount_micros=total_micros,
        params={"targets": [{"to": r["to"], "poa": r["poa"], "memo": r["memo"]} for r in resolved]},
    )

    if args.dry_run or not args.confirm:
        bal = fetch_address_state(wallet["address"], include_checkpoint_health=True)
        have_m = int(bal.get("effective_spendable_micros") or 0)
        ok_bal = have_m >= total_micros
        tok = mint_token(binding, ttl_s=300, summary=f"POA Split: {format_poa_human(format_micros_to_poa(total_micros))} POA to {len(resolved)} wallets") if ok_bal else None
        out = {
            "ok": ok_bal,
            "dry_run": True,
            "from_alias": alias,
            "recipient_count": len(resolved),
            "total_poa": format_micros_to_poa(total_micros),
            "effective_spendable_poa": bal.get("effective_spendable_poa"),
            "recipients": resolved,
            "error": None if ok_bal else f"INSUFFICIENT_POA: spendable {bal.get('effective_spendable_poa')}, need {format_micros_to_poa(total_micros)}",
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not ok_bal:
                notify_process_failed("POA Split Preflight", error_code="INSUFFICIENT_POA", reason=out["error"])
            else:
                preview = "\n".join(f"• {r['raw_to']}: {format_poa_human(r['poa'])} POA" for r in resolved[:8])
                if len(resolved) > 8:
                    preview += f"\n• …and {len(resolved) - 8} more"
                send_preset(
                    "confirm-batch",
                    text=f"📦 Verify POA Batch Split (Dry Run)\n• From: {alias}\n• Total: {format_poa_human(out['total_poa'])} POA -> {len(resolved)} recipient(s)\n• Spendable: {format_poa_human(out['effective_spendable_poa'])} POA\n\n{preview}\n\nTap Approve Batch:",
                )
        return 0 if ok_bal else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    batch_id = f"poab_{secrets.token_hex(4)}"
    nonce, base_ts, parents = resolve_tx_params(wallet["address"])
    t0 = time.time()
    if args.notify:
        notify_process_started("POA Batch Split", wallet=alias, details=f"{len(resolved)} transfers · monotonic nonces")

    sent_rows = []
    ok_cnt = 0
    for idx_i, r in enumerate(resolved, start=1):
        ts_i = max(int(time.time()), base_ts + idx_i - 1)
        res, signed, txid, used_nonce = sign_and_submit_with_nonce_heal(
            lambda n, t, ps, _r=r: sign_native_transfer(
                wallet["privkey"],
                to_address=_r["to"],
                amount_poa=_r["poa"],
                nonce=n,
                ts=t,
                parents=ps,
                memo=_r["memo"],
            ),
            from_address=wallet["address"],
            wallet_alias=alias,
            initial_nonce=nonce,
            initial_ts=ts_i,
            parents=parents,
            dedupe_memo=r["memo"],
            dedupe_to=r["to"],
            dedupe_amount_poa=r["poa"],
        )
        if res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN):
            enqueue_tx_watch(
                txid=txid,
                from_addr=wallet["address"],
                to_addr=r["to"],
                amount_poa=r["poa"],
                memo=r["memo"],
                wallet_alias=alias,
                nonce=used_nonce,
                initial_state=res["state"],
                quiet_watch=True,
            )
            parents = [txid] + parents[:1]
            nonce = used_nonce + 1
            ok_cnt += 1
        sent_rows.append({"to": r["raw_to"], "poa": r["poa"], "txid": txid, "nonce": used_nonce, "state": res.get("state"), "ok": bool(res.get("ok") or res.get("in_flight"))})
        elapsed = time.time() - t0
        eta = format_eta((elapsed / idx_i) * (len(resolved) - idx_i)) if idx_i < len(resolved) else "finishing"
        _save_batch_status({"batch_id": batch_id, "kind": "poa-split", "done": idx_i, "total": len(resolved), "ok_count": ok_cnt, "eta": eta, "updated_at": int(time.time())})
        if args.notify and (idx_i % max(1, int(args.report_every)) == 0) and idx_i < len(resolved):
            notify_process_progress("POA Batch Split", done=idx_i, total=len(resolved), eta=eta)

    out = {"ok": ok_cnt == len(resolved), "batch_id": batch_id, "submitted": ok_cnt, "total": len(resolved), "results": sent_rows}
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed("POA Batch Split", summary=f"{ok_cnt}/{len(resolved)} submitted · {format_poa_human(format_micros_to_poa(total_micros))} POA")
    return 0 if ok_cnt > 0 else 2


def cmd_poa_sweep(args: argparse.Namespace) -> int:
    """Consolidate spendable POA from multiple source wallets into one target wallet."""
    sources = [x.strip() for x in args.from_wallets.split(",") if x.strip()]
    if not sources:
        raise ValueError("Provide --from-wallets 'w1,w2,...'")
    to_addr = resolve_address_or_alias(args.to)
    leave_m = parse_poa_to_micros(args.leave_poa, allow_zero=True)
    cap_m = parse_poa_to_micros(args.max_poa, allow_zero=False)

    plan_rows = []
    total_m = 0
    for src_a in sources:
        a, w = load_wallet(src_a)
        if w["address"] == to_addr:
            continue
        bal = fetch_address_state(w["address"], include_checkpoint_health=False)
        avail = int(bal.get("effective_spendable_micros") or 0)
        send_m = max(0, avail - leave_m)
        if send_m > 0:
            total_m += send_m
            plan_rows.append({"alias": a, "from": w["address"], "micros": send_m, "poa": format_micros_to_poa(send_m)})

    if not plan_rows:
        print(json.dumps({"ok": False, "error": "No source wallets have spendable POA above --leave-poa."}, indent=2))
        return 2
    if total_m > cap_m:
        raise ValueError(f"SWEEP_CAP_EXCEEDED: {format_micros_to_poa(total_m)} POA > cap {format_micros_to_poa(cap_m)} POA.")

    binding = canonical_binding(
        op="poa_batch_sweep",
        wallet_alias=f"{len(plan_rows)}wallets",
        actor=to_addr,
        target=to_addr,
        amount_micros=total_m,
        params={"rows": [{"alias": r["alias"], "poa": r["poa"]} for r in plan_rows]},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, ttl_s=300, summary=f"Sweep {format_poa_human(format_micros_to_poa(total_m))} POA into {args.to}")
        out = {"ok": True, "dry_run": True, "to": args.to, "to_address": to_addr, "wallet_count": len(plan_rows), "total_poa": format_micros_to_poa(total_m), "rows": plan_rows, "confirm_token": tok["confirm_token"]}
        print(json.dumps(out, indent=2))
        if args.notify:
            send_preset("confirm-batch", text=f"🧹 Verify POA Multi-Wallet Sweep (Dry Run)\n• Sources: {len(plan_rows)} wallet(s)\n• Destination: {args.to} ({short_id(to_addr, 6, 4)})\n• Total: {format_poa_human(out['total_poa'])} POA\n\nTap Approve Batch:")
        return 0

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    shared_tip = fetch_shared_chain_tip()
    results = []
    ok_cnt = 0
    for r in plan_rows:
        _, w = load_wallet(r["alias"])
        nonce, ts, parents = resolve_tx_params(w["address"], tip_override=shared_tip)
        res, signed, txid, used_nonce = sign_and_submit_with_nonce_heal(
            lambda n, t, ps, _w=w, _r=r: sign_native_transfer(
                _w["privkey"],
                to_address=to_addr,
                amount_poa=_r["poa"],
                nonce=n,
                ts=t,
                parents=ps,
                memo="poaswap-sweep",
            ),
            from_address=w["address"],
            wallet_alias=r["alias"],
            initial_nonce=nonce,
            initial_ts=ts,
            parents=parents,
            dedupe_memo="poaswap-sweep",
            dedupe_to=to_addr,
            dedupe_amount_poa=r["poa"],
        )
        if res.get("state") in (STATE_INCLUDED_OPEN_WINDOW, STATE_BROADCAST_UNKNOWN):
            enqueue_tx_watch(txid=txid, from_addr=w["address"], to_addr=to_addr, amount_poa=r["poa"], memo="poaswap-sweep", wallet_alias=r["alias"], nonce=used_nonce, initial_state=res["state"], quiet_watch=True)
            ok_cnt += 1
        results.append({"alias": r["alias"], "poa": r["poa"], "txid": txid, "nonce": used_nonce, "state": res.get("state")})
    print(json.dumps({"ok": ok_cnt == len(plan_rows), "submitted": ok_cnt, "total": len(plan_rows), "results": results}, indent=2))
    if args.notify:
        notify_process_completed("POA Sweep Submitted", summary=f"{ok_cnt}/{len(plan_rows)} wallets -> {args.to} ({format_poa_human(format_micros_to_poa(total_m))} POA)")
    return 0 if ok_cnt > 0 else 2


def cmd_evm_batch(args: argparse.Namespace) -> int:
    chain = args.chain.strip().lower()
    alias, doc = load_crypto_wallet(args.from_alias, chain="evm")
    raw_targets = _load_targets(args.targets_file, args.targets_json)
    cap_wei = decimal_to_atomic(args.max_eth, 18)

    resolved = []
    total_wei = 0
    for row in raw_targets:
        to_addr, to_lbl = resolve_crypto_recipient(str(row["to"]), chain="evm")
        w_amt = decimal_to_atomic(str(row["amount"]), 18)
        total_wei += w_amt
        resolved.append({"to": to_addr, "label": to_lbl, "wei": w_amt, "eth": format_asset_human(Decimal(w_amt) / Decimal(10**18))})

    if total_wei > cap_wei:
        raise ValueError(f"BATCH_CAP_EXCEEDED: Total ETH exceeds --max-eth {args.max_eth}.")

    binding = canonical_binding(
        op="evm_batch_transfer",
        wallet_alias=alias,
        actor=doc["address"],
        target=f"{chain}:{len(resolved)}",
        amount_micros=int((Decimal(total_wei) / Decimal(10**12))),
        params={"chain": chain, "targets": [{"to": r["to"], "wei": str(r["wei"])} for r in resolved]},
    )
    if args.dry_run or not args.confirm:
        have_wei = int(evm_rpc(chain, "eth_getBalance", [doc["address"], "latest"]), 16)
        gas_price = int(evm_rpc(chain, "eth_gasPrice", []), 16)
        ok_bal = have_wei >= total_wei + len(resolved) * 21000 * int(gas_price * 1.25)
        tok = mint_token(binding, ttl_s=300, summary=f"EVM ({chain}) batch to {len(resolved)} recipients")
        out = {
            "ok": ok_bal,
            "dry_run": True,
            "chain": chain,
            "from_label": doc.get("label"),
            "recipient_count": len(resolved),
            "total_eth": format_asset_human(Decimal(total_wei) / Decimal(10**18)),
            "recipients": resolved,
            "error": None if ok_bal else "INSUFFICIENT_ETH_FOR_BATCH",
            "confirm_token": tok["confirm_token"] if ok_bal else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify and ok_bal:
            send_preset("confirm-batch", text=f"📦 Verify {chain.title()} ETH Batch (Dry Run)\n• From: {doc.get('label')}\n• Total: {out['total_eth']} ETH -> {len(resolved)} recipient(s)\n\nTap Approve Batch:")
        return 0 if ok_bal else 2

    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    nonce = int(evm_rpc(chain, "eth_getTransactionCount", [doc["address"], "pending"]), 16)
    gas_price = int(evm_rpc(chain, "eth_gasPrice", []), 16)
    prio = min(gas_price, 100_000_000 if chain == "base" else 1_500_000_000)
    max_fee = max(int(gas_price * 1.3), prio + 1)
    sent = []
    for r in resolved:
        raw_tx, _ = evm_sign_eip1559_tx(
            doc["privkey_hex"],
            chain_id=EVM_CHAINS[chain]["chain_id"],
            nonce=nonce,
            max_priority_fee_wei=prio,
            max_fee_wei=max_fee,
            gas_limit=21000,
            to_address=r["to"],
            value_wei=r["wei"],
        )
        txh = evm_rpc(chain, "eth_sendRawTransaction", [raw_tx])
        sent.append({"to": r["label"], "eth": r["eth"], "tx_hash": txh, "explorer_url": EVM_CHAINS[chain]["explorer"] + str(txh)})
        nonce += 1
    print(json.dumps({"ok": True, "chain": chain, "count": len(sent), "txs": sent}, indent=2))
    if args.notify:
        notify_process_completed(f"{chain.title()} ETH Batch Complete", summary=f"{len(sent)} tx(s) submitted")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    p = _batch_state_path()
    if not p.exists():
        if args.card:
            print("📦 Batch Engine: idle (no active batch jobs)")
        else:
            print(json.dumps({"ok": True, "idle": True}, indent=2))
        return 0
    d = json.loads(p.read_text(encoding="utf-8"))
    if args.card:
        print(f"⏳ Batch ({d.get('kind')}): {d.get('done')}/{d.get('total')} · {d.get('eta') or 'done'}")
        return 0
    print(json.dumps({"ok": True, "status": d}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Seamless Multi-Chain Batch Transfer Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sb = sub.add_parser("sol-batch", help="Atomic Solana batch SOL transfer (up to 12 recipients per single v0 tx)")
    p_sb.add_argument("--from", dest="from_alias", default=None)
    p_sb.add_argument("--targets-file", default=None)
    p_sb.add_argument("--targets-json", default=None)
    p_sb.add_argument("--max-sol", required=True)
    p_sb.add_argument("--wave-size", type=int, default=12)
    p_sb.add_argument("--dry-run", action="store_true")
    p_sb.add_argument("--confirm", default=None)
    p_sb.add_argument("--notify", action="store_true")

    p_ps = sub.add_parser("poa-split", help="Monotonic-nonce POA batch split transfer")
    p_ps.add_argument("--from", dest="from_alias", default=None)
    p_ps.add_argument("--targets-file", default=None)
    p_ps.add_argument("--targets-json", default=None)
    p_ps.add_argument("--max-poa", required=True)
    p_ps.add_argument("--report-every", type=int, default=5)
    p_ps.add_argument("--dry-run", action="store_true")
    p_ps.add_argument("--confirm", default=None)
    p_ps.add_argument("--notify", action="store_true")

    p_pw = sub.add_parser("poa-sweep", help="Sweep spendable POA from multiple wallets into one target")
    p_pw.add_argument("--from-wallets", required=True)
    p_pw.add_argument("--to", required=True)
    p_pw.add_argument("--leave-poa", default="0")
    p_pw.add_argument("--max-poa", required=True)
    p_pw.add_argument("--dry-run", action="store_true")
    p_pw.add_argument("--confirm", default=None)
    p_pw.add_argument("--notify", action="store_true")

    p_eb = sub.add_parser("evm-batch", help="Monotonic-nonce Base/Ethereum batch ETH transfer")
    p_eb.add_argument("--chain", choices=["base", "ethereum"], default="base")
    p_eb.add_argument("--from", dest="from_alias", default=None)
    p_eb.add_argument("--targets-file", default=None)
    p_eb.add_argument("--targets-json", default=None)
    p_eb.add_argument("--max-eth", required=True)
    p_eb.add_argument("--dry-run", action="store_true")
    p_eb.add_argument("--confirm", default=None)
    p_eb.add_argument("--notify", action="store_true")

    p_st = sub.add_parser("status", help="Show latest batch job progress & ETA")
    p_st.add_argument("--card", action="store_true")

    args = parser.parse_args()
    dispatch = {"sol-batch": cmd_sol_batch, "poa-split": cmd_poa_split, "poa-sweep": cmd_poa_sweep, "evm-batch": cmd_evm_batch, "status": cmd_status}
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
