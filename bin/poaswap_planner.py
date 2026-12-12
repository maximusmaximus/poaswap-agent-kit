#!/usr/bin/env python3
"""
poaswap_planner.py — Multi-Model Uncensored Venice Strategy, Book Scanner & E2EE Audit Engine.

Strict Task-to-Model Routing (100% Uncensored Venice Allowlist — Zero Censored Models):
- `build` (Complex Swap, Ladder & Rebalance DAGs): `abliteration-abliterated-model-large-v2` (planner M-tier key)
- `scan`  (Fast Book, Spread & RFQ Intent Digest): `glm-5-3-flash-uncensored` (main M-tier key, ZDR fast/cheap)
- `audit` (Confidential Portfolio & Risk Audit):   `e2ee-deepseek-v4-1-flash-1017-abliterated` (planner M-tier key, Hardware TEE E2EE)

Safety Guarantees:
- Private keys (`privkey`, `pk_...`) NEVER enter LLM prompts — public book, quotes, and addresses ONLY.
- Every planned POA step is independently summed in integer micros and verified <= `--max-poa`.
- Plans persist to `~/.poaswap/plans/<plan_id>.json` (0600) with a single-use HMAC `confirm_token`.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import canonical_binding, get_state_dir, mint_token
from poa_crypto import format_micros_to_poa, parse_poa_to_micros, redact_secrets
from poa_http import format_poa_human, http_request_json
from poa_venice_keys import (
    VENICE_BASE_URL,
    assert_uncensored_model,
    resolve_venice_key,
)
from poaswap_cli import rest_get
from poaswap_keys import _load_hosted_index, _load_index, fetch_address_state, load_wallet
from poaswap_notify import notify_process_failed, notify_process_started, send_preset

MODEL_PLANNER = "abliteration-abliterated-model-large-v2"
MODEL_SCANNER = "glm-5-3-flash-uncensored"
MODEL_AUDIT_E2EE = "e2ee-deepseek-v4-1-flash-1017-abliterated"


def plans_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "plans"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def call_venice(
    *,
    model: str,
    slot: str,
    system_prompt: str,
    user_payload: Dict[str, Any],
    json_mode: bool = True,
    max_tokens: int = 3072,
    temperature: float = 0.2,
) -> Any:
    assert_uncensored_model(model)
    api_key = resolve_venice_key(slot)
    req_body: Dict[str, Any] = {
        "model": model,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
        ],
    }
    # Note: e2ee-* variants do not support response_format json_object; instruct strict JSON via prompt
    if json_mode and not model.startswith("e2ee-"):
        req_body["response_format"] = {"type": "json_object"}
    code, data, _ = http_request_json(
        "POST",
        f"{VENICE_BASE_URL}/chat/completions",
        body=req_body,
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=90.0,
    )
    if code != 200 or not isinstance(data, dict) or "choices" not in data:
        raise RuntimeError(f"Venice {model} error (HTTP {code}): {redact_secrets(str(data)[:260])}")
    content = (data["choices"][0].get("message") or {}).get("content", "").strip()
    if not json_mode:
        return content
    cleaned = content
    if cleaned.startswith("```"):
        cleaned = cleaned.split("\n", 1)[1].rsplit("```", 1)[0].strip()
    return json.loads(cleaned)


def validate_swap_plan_caps(plan: Dict[str, Any], max_poa_micros: int, max_usd: Optional[float] = None) -> Dict[str, Any]:
    steps = plan.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("PLAN_INVALID: Planner produced zero steps.")
    total_micros = 0
    total_usd = 0.0
    normalized_steps = []
    for i, st in enumerate(steps, start=1):
        if not isinstance(st, dict):
            raise ValueError(f"PLAN_INVALID: Step {i} is not an object")
        amt_str = str(st.get("estimated_poa", "0.000000"))
        micros = parse_poa_to_micros(amt_str, allow_zero=True)
        usd_v = float(st.get("estimated_usd") or 0.0)
        if usd_v < 0:
            raise ValueError(f"PLAN_INVALID: Step {i} has negative USD")
        total_micros += micros
        total_usd += usd_v
        normalized_steps.append(
            {
                "step": i,
                "kind": str(st.get("kind", "unknown")),
                "pair": str(st.get("pair", "")),
                "target": str(st.get("target", "")),
                "estimated_poa": format_micros_to_poa(micros),
                "estimated_micros": micros,
                "estimated_usd": round(usd_v, 4),
                "depends_on": st.get("depends_on") or [],
                "command_hint": str(st.get("command_hint", "")),
                "rationale": str(st.get("rationale", "")),
                "status": "pending",
            }
        )
    if total_micros > max_poa_micros:
        raise ValueError(
            f"PLAN_CAP_EXCEEDED: Plan requires {format_micros_to_poa(total_micros)} POA, "
            f"exceeding approved cap {format_micros_to_poa(max_poa_micros)} POA."
        )
    if max_usd is not None and total_usd > float(max_usd) + 1e-6:
        raise ValueError(
            f"PLAN_USD_CAP_EXCEEDED: Plan requires ${total_usd:.2f} USD, exceeding approved cap ${float(max_usd):.2f} USD."
        )
    return {
        "title": str(plan.get("title") or "POASwap Strategy Plan"),
        "summary": str(plan.get("summary") or ""),
        "risks": plan.get("risks") if isinstance(plan.get("risks"), list) else [],
        "total_poa": format_micros_to_poa(total_micros),
        "total_micros": total_micros,
        "max_cap_poa": format_micros_to_poa(max_poa_micros),
        "max_cap_micros": max_poa_micros,
        "total_usd": round(total_usd, 2),
        "max_cap_usd": round(float(max_usd), 2) if max_usd is not None else None,
        "steps": normalized_steps,
    }


PLANNER_SYSTEM_PROMPT = """You are the POASwap Strategy & Execution Planner for poaswap.io and minepoa.com (poa-mainnet-1).
Given the user's goal, live POASwap status, order book, open RFQ buy intents, reference rates, and public wallet balances, output STRICT JSON ONLY with this schema:
{
  "title": "short strategy title",
  "summary": "2-sentence plain summary of route/ladder economics, 1% swap fee, and safety constraints",
  "risks": ["concise operational risk or thin-book constraint"],
  "steps": [
    {
      "kind": "payout_check | offer_create | offer_ladder | offer_cancel | swap_take | intent_post | native_transfer | relay_quote | emblem_withdraw_sol",
      "pair": "SOL-solana | USDC-solana | ETH-base | ETH-ethereum | POA",
      "target": "offer_id, rung description, or poa1 address",
      "estimated_poa": "100000.000000",
      "estimated_usd": 0.0,
      "depends_on": [],
      "command_hint": "exact CLI action summary (never include private keys)",
      "rationale": "why this step is ordered here"
    }
  ]
}
Protocol rules you MUST obey:
- POASwap offers fill WHOLE ONLY (no partial fills); large sells should be split into stepped ladder rungs.
- 1% settlement fee is deducted from POA released on completed fills; cancels and expired offers refund 100% of POA.
- NEVER pay first! Every buy MUST use receipt-before-broadcast (swap-take or coordinated swap-intent -> receipt_ready -> swap-broadcast -> swap-fill).
- Only verified payout addresses (`payout.state == verified`) may be routed. Held offers (`held: true`) are NOT takeable.
- SOL takes park ~0.00106 SOL durable-nonce rent until closed; keep ~0.005 SOL extra for fees.
- Never exceed `max_poa_cap` or `max_usd_cap`. If the goal exceeds caps, trim scope and note it in `risks`.
- Never include private keys, pk_ keys, or fake confirm tokens.
"""

SCANNER_SYSTEM_PROMPT = """You are POASWAP-AGENT's ultra-terse market scanner (Telegram mobile).
Summarize the live POASwap order book, best asks, spreads, maker reliability, and open RFQ buy intents in <= 10 short bullet lines.
Rules: plain bullet lines (NO backtick wallet blobs, NO prose essays, NO .000000 trailing zeros). Flag thin liquidity, expiring offers, or held offers concisely."""

AUDIT_E2EE_SYSTEM_PROMPT = """You are POASWAP-AGENT's confidential Hardware TEE E2EE risk auditor.
Analyze the user's public wallet distribution, open swap exposure, vesting locks, and operational security posture.
Output <= 10 concise bullet points covering concentration risk, vault-balance hygiene (keep Emblem vault balances low), expired-locked offers, and concrete next steps. Never ask for private keys."""


def cmd_build(args: argparse.Namespace) -> int:
    model = assert_uncensored_model(args.model or MODEL_PLANNER)
    cap_micros = parse_poa_to_micros(args.max_poa, allow_zero=True)
    max_usd = float(args.max_usd) if args.max_usd is not None else None
    plan_id = f"splan_{secrets.token_hex(6)}"

    wallet_alias = args.wallet or "portfolio"
    wallet_addr = ""
    bal_summary: Dict[str, Any] = {}
    if args.wallet:
        wallet_alias, w = load_wallet(args.wallet)
        wallet_addr = w["address"]

    if args.notify:
        notify_process_started("Swap Strategy Planner", process_id=plan_id, wallet=wallet_alias, details=f"Model {model} · Cap {format_poa_human(format_micros_to_poa(cap_micros))} POA")

    try:
        with ThreadPoolExecutor(max_workers=4) as ex:
            f_st = ex.submit(rest_get, "/swaps/status")
            f_bk = ex.submit(rest_get, "/book")
            f_in = ex.submit(rest_get, "/intents")
            f_bal = ex.submit(fetch_address_state, wallet_addr, include_checkpoint_health=True) if wallet_addr else None
            _, sw_st = f_st.result()
            _, book = f_bk.result()
            _, intents = f_in.result()
            if f_bal is not None:
                bal_summary = f_bal.result()
                bal_summary.pop("raw_txs", None)

        context = {
            "goal": args.goal,
            "wallet_alias": wallet_alias,
            "wallet_address": wallet_addr,
            "wallet_balance": bal_summary,
            "max_poa_cap": format_micros_to_poa(cap_micros),
            "max_usd_cap": max_usd,
            "swaps_status": {
                "available": (sw_st or {}).get("available"),
                "open_offer_count": (sw_st or {}).get("open_offer_count"),
                "best_ask": ((sw_st or {}).get("market") or {}).get("best_ask"),
                "usd_ref_rates": ((sw_st or {}).get("market") or {}).get("usd_ref_rates"),
            },
            "order_book_pairs": [
                {
                    "key": p.get("key"),
                    "asset": p.get("asset"),
                    "chain": p.get("chain"),
                    "asks": (p.get("asks") or [])[:10],
                }
                for p in ((book or {}).get("pairs") or [])
            ],
            "open_intents": ((intents or {}).get("intents") or [])[:10],
        }
        raw_plan = call_venice(model=model, slot="planner", system_prompt=PLANNER_SYSTEM_PROMPT, user_payload=context, json_mode=True)
        validated = validate_swap_plan_caps(raw_plan, cap_micros, max_usd=max_usd)
        plan_doc = {
            "plan_id": plan_id,
            "created_at": int(time.time()),
            "model": model,
            "goal": args.goal,
            "wallet_alias": wallet_alias,
            "wallet_address": wallet_addr,
            "status": "awaiting_approval",
            **validated,
        }
        pfile = plans_dir() / f"{plan_id}.json"
        pfile.write_text(json.dumps(plan_doc, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(pfile, 0o600)
        except Exception:
            pass

        binding = canonical_binding(
            op="execute_swap_plan",
            wallet_alias=wallet_alias,
            actor=wallet_addr or wallet_alias,
            target=plan_id,
            amount_micros=validated["total_micros"],
            params={"plan_id": plan_id, "steps": validated["steps"]},
        )
        tok = mint_token(binding, ttl_s=300, summary=f"Execute {plan_id} ({validated['total_poa']} POA cap)")
        print(json.dumps({"ok": True, "plan": plan_doc, "plan_file": str(pfile), "confirm_token": tok["confirm_token"], "expires_at": tok["expires_at"]}, indent=2))
        if args.notify:
            step_lines = [f"{s['step']}. [{s['kind']}] {s['target']} — {format_poa_human(s['estimated_poa'])} POA" for s in validated["steps"][:8]]
            card = (
                f"🛒 Swap Plan Ready: {validated['title']}\n"
                f"• Model: {model}\n"
                f"• Cap Check: {format_poa_human(validated['total_poa'])} / {format_poa_human(validated['max_cap_poa'])} POA\n\n"
                + "\n".join(step_lines)
                + f"\n\nExpires in {tok['ttl_s']}s — tap to proceed:"
            )
            send_preset("confirm-plan", text=card)
        return 0
    except Exception as e:
        if args.notify:
            notify_process_failed("Swap Strategy Planner", process_id=plan_id, error_code="PLAN_FAILED", reason=str(e))
        print(json.dumps({"ok": False, "plan_id": plan_id, "error": redact_secrets(str(e))}, indent=2))
        return 2


def cmd_scan(args: argparse.Namespace) -> int:
    model = assert_uncensored_model(args.model or MODEL_SCANNER)
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_st = ex.submit(rest_get, "/swaps/status")
        f_bk = ex.submit(rest_get, "/book")
        f_in = ex.submit(rest_get, "/intents")
        _, sw_st = f_st.result()
        _, book = f_bk.result()
        _, intents = f_in.result()
    payload = {
        "focus": args.focus or "all pairs, best asks, spreads, expiring offers, and open RFQ buy intents",
        "status": sw_st,
        "book": book,
        "intents": intents,
    }
    brief = call_venice(model=model, slot="main", system_prompt=SCANNER_SYSTEM_PROMPT, user_payload=payload, json_mode=False, max_tokens=800, temperature=0.2)
    if args.card:
        print(f"🔎 POASwap Market Brief ({model})\n{brief}")
        return 0
    print(json.dumps({"ok": True, "model": model, "brief": brief}, indent=2))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    model = assert_uncensored_model(args.model or MODEL_AUDIT_E2EE)
    idx = _load_index()
    hidx = _load_hosted_index()
    payload = {
        "note": args.note or "Audit POA wallet distribution, swap exposure, and vault hygiene",
        "self_custody_count": len(idx.get("wallets", {})),
        "hosted_count": len(hidx.get("accounts", {})),
        "self_custody_addresses": [{"alias": a, "address": v.get("address"), "tag": v.get("tag")} for a, v in list(idx.get("wallets", {}).items())[:25]],
        "hosted_accounts": [{"alias": a, "address": v.get("address"), "chains": v.get("chains")} for a, v in list(hidx.get("accounts", {}).items())[:10]],
    }
    report = call_venice(model=model, slot="planner", system_prompt=AUDIT_E2EE_SYSTEM_PROMPT, user_payload=payload, json_mode=False, max_tokens=900, temperature=0.2)
    if args.card:
        print(f"🔐 E2EE Portfolio & Risk Audit ({model})\n{report}")
        return 0
    print(json.dumps({"ok": True, "model": model, "audit": report}, indent=2))
    return 0


def cmd_list_plans(args: argparse.Namespace) -> int:
    rows = []
    for f in sorted(plans_dir().glob("splan_*.json"), reverse=True)[:20]:
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
            rows.append({"plan_id": d.get("plan_id"), "title": d.get("title"), "status": d.get("status"), "total_poa": d.get("total_poa"), "steps": len(d.get("steps", [])), "model": d.get("model")})
        except Exception:
            pass
    print(json.dumps({"ok": True, "count": len(rows), "plans": rows}, indent=2))
    return 0


def cmd_show_plan(args: argparse.Namespace) -> int:
    f = plans_dir() / f"{args.plan_id}.json"
    if not f.exists():
        raise FileNotFoundError(f"Plan '{args.plan_id}' not found.")
    print(f.read_text(encoding="utf-8"))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Multi-Model Uncensored Venice Planner & Scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("build", help="Synthesize a cap-checked multi-step swap/ladder plan (abliteration-large-v2)")
    p_b.add_argument("--goal", required=True)
    p_b.add_argument("--wallet", default=None)
    p_b.add_argument("--max-poa", required=True)
    p_b.add_argument("--max-usd", default=None)
    p_b.add_argument("--model", default=MODEL_PLANNER)
    p_b.add_argument("--notify", action="store_true")

    p_s = sub.add_parser("scan", help="Fast order-book & RFQ intent market brief (glm-5-3-flash-uncensored)")
    p_s.add_argument("--focus", default="")
    p_s.add_argument("--model", default=MODEL_SCANNER)
    p_s.add_argument("--card", action="store_true")

    p_a = sub.add_parser("audit", help="Confidential Hardware TEE E2EE risk audit (e2ee-deepseek-v4-1-flash-1017-abliterated)")
    p_a.add_argument("--note", default="")
    p_a.add_argument("--model", default=MODEL_AUDIT_E2EE)
    p_a.add_argument("--card", action="store_true")

    sub.add_parser("list", help="List saved swap plans")
    p_sh = sub.add_parser("show", help="Show saved swap plan JSON")
    p_sh.add_argument("--plan-id", required=True)

    args = parser.parse_args()
    dispatch = {"build": cmd_build, "scan": cmd_scan, "audit": cmd_audit, "list": cmd_list_plans, "show": cmd_show_plan}
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
