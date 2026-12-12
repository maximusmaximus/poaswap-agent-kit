#!/usr/bin/env python3
"""
poa_venice_keys.py — Venice API Key Manager & Multi-Model Router for POASWAP-AGENT.

Allows POASWAP-AGENT to:
1. Check live Venice balances, API tier, rate limits, and reset time for both
   the Main M-tier key (`VENICE_API_KEY`) and Planner M-tier key (`VENICE_PLANNER_API_KEY`).
2. Inspect and claim optional Venice allocation links (`vclm_...`) from a configured
   key-allocation endpoint (`VENICE_CLAIM_ENDPOINTS`), validating the key live before atomically
   writing (`0600`) to `~/.hermes/profiles/poaswap/.env`.
3. Display and enforce the approved uncensored task-to-model routing matrix.
4. Smoke-test inference on any approved Venice model.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import redact_secrets
from poa_http import http_request_json
from poaswap_notify import _load_profile_env, notify_process_completed, notify_process_failed, send_preset

VENICE_BASE_URL = os.environ.get("VENICE_BASE_URL", "https://api.venice.ai/api/v1").rstrip("/")
DEFAULT_CLAIM_ENDPOINTS: List[str] = []

TASK_MODEL_MATRIX: List[Dict[str, str]] = [
    {
        "role": "Main Agent & Tool Loop",
        "model": "deepseek-v4-1-flash-1017-uncensored",
        "key_slot": "main",
        "privacy": "private (ZDR)",
        "pricing": "$0.33 / $1.32 per 1M",
        "why": "Venice function_calling_default, 1M ctx, vision, uncensored",
    },
    {
        "role": "Complex Swap & Ladder Planner",
        "model": "abliteration-abliterated-model-large-v2",
        "key_slot": "planner",
        "privacy": "anonymized (public book/quotes only)",
        "pricing": "$3.00 / $5.00 per 1M",
        "why": "Abliterated GLM-5.3 flagship reasoning for multi-leg routes & ladders",
    },
    {
        "role": "Fast Book Scanner & Compression",
        "model": "glm-5-3-flash-uncensored",
        "key_slot": "main",
        "privacy": "private (ZDR)",
        "pricing": "$0.165 / $0.55 per 1M",
        "why": "Ultra-low-cost 1M ctx ZDR uncensored for order-book/RFQ scans & titles",
    },
    {
        "role": "Confidential Portfolio / Risk Audit",
        "model": "e2ee-deepseek-v4-1-flash-1017-abliterated",
        "key_slot": "planner",
        "privacy": "private + Hardware TEE E2EE",
        "pricing": "$0.375 / $1.50 per 1M",
        "why": "Hardware enclave E2EE uncensored fallback & sensitive audits",
    },
    {
        "role": "Vision / Screenshots / QR Inspection",
        "model": "deepseek-v4-1-flash-1017-uncensored",
        "key_slot": "main",
        "privacy": "private (ZDR)",
        "pricing": "$0.33 / $1.32 per 1M",
        "why": "Uncensored vision for swap screenshots, POAScan & QR codes",
    },
]

UNCENSORED_MODEL_ALLOWLIST = frozenset(
    {
        "deepseek-v4-1-flash-1017-uncensored",
        "deepseek-v4-1-flash-uncensored",
        "abliteration-abliterated-model-large-v2",
        "abliteration-abliterated-model-large-flash",
        "e2ee-deepseek-v4-1-flash-1017-abliterated",
        "glm-5-3-flash-uncensored",
        "olafangensan-glm-4.7-flash-heretic",
        "venice-uncensored-1-2",
    }
)


def assert_uncensored_model(model_id: str) -> str:
    m = (model_id or "").strip()
    if m not in UNCENSORED_MODEL_ALLOWLIST:
        raise ValueError(
            f"CENSORED_MODEL_BLOCKED: '{m}' is not in the approved uncensored Venice allowlist: "
            f"{sorted(UNCENSORED_MODEL_ALLOWLIST)}"
        )
    return m


def profile_env_path() -> Path:
    custom = os.environ.get("HERMES_PROFILE_ENV")
    if custom:
        return Path(custom)
    profile_name = os.environ.get("POA_PROFILE_NAME", "poaswap")
    return Path.home() / ".hermes" / "profiles" / profile_name / ".env"


def _claim_endpoints() -> List[str]:
    env = _load_profile_env()
    raw = (env.get("VENICE_CLAIM_ENDPOINTS") or os.environ.get("VENICE_CLAIM_ENDPOINTS") or "").strip()
    if raw:
        eps = [x.strip().rstrip("/") for x in raw.split(",") if x.strip()]
        if eps:
            return eps
    return list(DEFAULT_CLAIM_ENDPOINTS)


def extract_claim_token(token_or_url: str) -> str:
    s = (token_or_url or "").strip()
    m = re.search(r"(vclm_[A-Za-z0-9_-]{12,})", s)
    if not m:
        raise ValueError("Invalid Venice claim token or URL (expected vclm_... or https://<claim-host>/claim/vclm_...).")
    return m.group(1)


def resolve_venice_key(slot: str = "main") -> str:
    env = _load_profile_env()
    if slot == "planner":
        k = (env.get("VENICE_PLANNER_API_KEY") or env.get("VENICE_API_KEY") or "").strip()
    else:
        k = (env.get("VENICE_API_KEY") or env.get("OPENAI_API_KEY") or "").strip()
    if not k or "REPLACE_ME" in k:
        raise RuntimeError(f"Venice API key for slot '{slot}' is not configured in {profile_env_path()}")
    return k


def mask_key(key: str) -> str:
    s = (key or "").strip()
    if len(s) <= 10:
        return "***"
    return f"{s[:12]}…{s[-4:]}"


def fetch_key_rate_limits(api_key: str) -> Dict[str, Any]:
    code, resp, _ = http_request_json(
        "GET",
        f"{VENICE_BASE_URL}/api_keys/rate_limits",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=12.0,
    )
    if code == 200 and isinstance(resp, dict):
        data = resp.get("data") if isinstance(resp.get("data"), dict) else resp
        bal = data.get("balances") if isinstance(data.get("balances"), dict) else {}
        tier = data.get("apiTier") if isinstance(data.get("apiTier"), dict) else {}
        return {
            "ok": True,
            "masked_key": mask_key(api_key),
            "usd": float(bal.get("USD", 0) or 0),
            "diem": float(bal.get("DIEM", 0) or 0),
            "api_tier": tier.get("id", "unknown"),
            "key_expiration": data.get("keyExpiration"),
            "next_epoch_begins": data.get("nextEpochBegins"),
        }
    return {"ok": False, "http_status": code, "masked_key": mask_key(api_key), "error": redact_secrets(str(resp)[:200])}


def _call_claim_endpoint(method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Tuple[int, Any, str]:
    eps = _claim_endpoints()
    if not eps:
        return 0, {"error": "No VENICE_CLAIM_ENDPOINTS configured; set VENICE_API_KEY directly in .env or configure VENICE_CLAIM_ENDPOINTS."}, ""
    last_err: Any = {"error": "No Venice claim endpoint reachable"}
    for ep in eps:
        url = f"{ep}{path}"
        code, resp, _ = http_request_json(method, url, body=body, timeout=10.0)
        if code > 0:
            return code, resp, ep
        last_err = resp
    return 0, last_err, ""


def write_venice_key_to_env(api_key: str, *, slot: str = "main", env_file: Optional[Path] = None) -> Dict[str, Any]:
    """Atomically update VENICE_API_KEY (or VENICE_PLANNER_API_KEY) in profile .env (0600) with backup."""
    p = env_file or profile_env_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    kv: Dict[str, str] = {}
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                kv[k.strip()] = v.strip()

    # Backup old key metadata (never commit; 0600 under ~/.poaswap/venice_keys/)
    bk_dir = get_state_dir() / "venice_keys"
    bk_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(bk_dir, 0o700)
    except Exception:
        pass
    old_val = kv.get("VENICE_PLANNER_API_KEY" if slot == "planner" else "VENICE_API_KEY")
    if old_val and old_val != api_key and "REPLACE_ME" not in old_val:
        bk_file = bk_dir / f"backup_{slot}_{int(time.time())}.json"
        bk_file.write_text(json.dumps({"slot": slot, "masked_old": mask_key(old_val), "rotated_at": int(time.time())}, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(bk_file, 0o600)
        except Exception:
            pass

    if slot == "planner":
        kv["VENICE_PLANNER_API_KEY"] = api_key
    else:
        kv["VENICE_API_KEY"] = api_key
        kv["OPENAI_API_KEY"] = api_key
        if not kv.get("VENICE_PLANNER_API_KEY") or "REPLACE_ME" in kv.get("VENICE_PLANNER_API_KEY", ""):
            kv["VENICE_PLANNER_API_KEY"] = api_key

    kv.setdefault("VENICE_BASE_URL", VENICE_BASE_URL)
    kv.setdefault("OPENAI_BASE_URL", VENICE_BASE_URL)

    tmp = p.parent / f".env_tmp_{os.getpid()}_{secrets.token_hex(4)}"
    tmp.write_text("\n".join(f"{k}={v}" for k, v in kv.items()) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except Exception:
        pass
    return {"env_file": str(p), "slot": slot, "masked_key": mask_key(api_key)}


# ── CLI Commands ─────────────────────────────────────────────────────────────


def cmd_status(args: argparse.Namespace) -> int:
    env = _load_profile_env()
    main_k = (env.get("VENICE_API_KEY") or "").strip()
    plan_k = (env.get("VENICE_PLANNER_API_KEY") or "").strip()
    main_st = fetch_key_rate_limits(main_k) if (main_k and "REPLACE_ME" not in main_k) else {"ok": False, "error": "Not configured"}
    if plan_k and plan_k != main_k and "REPLACE_ME" not in plan_k:
        plan_st = fetch_key_rate_limits(plan_k)
    elif main_k and "REPLACE_ME" not in main_k:
        plan_st = {**main_st, "shared_with_main": True}
    else:
        plan_st = {"ok": False, "error": "Not configured"}

    if args.card:
        lines = ["🧠 Venice Keys & Multi-Model Routing"]
        if main_st.get("ok"):
            lines.append(f"• Main Key ({main_st['masked_key']}): ${main_st['usd']:.2f} USD · {main_st['api_tier']}")
        else:
            lines.append(f"• Main Key: ❌ {main_st.get('error')}")
        if plan_st.get("ok"):
            note = " (shared)" if plan_st.get("shared_with_main") else ""
            lines.append(f"• Planner Key ({plan_st['masked_key']}){note}: ${plan_st['usd']:.2f} USD · {plan_st['api_tier']}")
        else:
            lines.append(f"• Planner Key: ❌ {plan_st.get('error')}")
        lines.append("")
        lines.append("Active Uncensored Models:")
        lines.append("• Main / Vision: deepseek-v4-1-flash-1017-uncensored")
        lines.append("• Swap / Ladder Planner: abliteration-abliterated-model-large-v2")
        lines.append("• Fast Scanner / Compress: glm-5-3-flash-uncensored")
        lines.append("• E2EE Confidential Audit: e2ee-deepseek-v4-1-flash-1017-abliterated")
        print("\n".join(lines))
        return 0

    print(
        json.dumps(
            {
                "ok": bool(main_st.get("ok")),
                "main_key": main_st,
                "planner_key": plan_st,
                "task_models": TASK_MODEL_MATRIX,
            },
            indent=2,
        )
    )
    return 0 if main_st.get("ok") else 2


def cmd_list_models(args: argparse.Namespace) -> int:
    if args.card:
        lines = ["🧠 POASWAP-AGENT Venice Model Matrix (100% Uncensored)"]
        for m in TASK_MODEL_MATRIX:
            lines.append(f"• {m['role']}: {m['model']} ({m['privacy']}, {m['pricing']})")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "models": TASK_MODEL_MATRIX, "allowlist": sorted(UNCENSORED_MODEL_ALLOWLIST)}, indent=2))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    tok = extract_claim_token(args.token)
    q = urllib.parse.urlencode({"token": tok})
    code, resp, ep = _call_claim_endpoint("GET", f"/api/allocations/inspect?{q}")
    safe = json.loads(redact_secrets(json.dumps(resp))) if isinstance(resp, dict) else {"raw": redact_secrets(str(resp))}
    print(json.dumps({"ok": code == 200, "http_status": code, "endpoint": ep, "allocation": safe}, indent=2))
    return 0 if code == 200 else 2


def cmd_claim(args: argparse.Namespace) -> int:
    tok = extract_claim_token(args.token)
    slot = args.slot
    agent_id = args.agent_id or ("poaswap-planner" if slot == "planner" else "poaswap")
    binding = canonical_binding(
        op="claim_venice_key",
        wallet_alias=slot,
        actor=agent_id,
        target=tok[:12],
        params={"slot": slot, "token_prefix": tok[:12], "reload": bool(args.reload)},
    )

    if not args.bootstrap and (args.dry_run or not args.confirm):
        q = urllib.parse.urlencode({"token": tok})
        code, info, ep = _call_claim_endpoint("GET", f"/api/allocations/inspect?{q}")
        alloc = info.get("allocation") if isinstance(info, dict) and isinstance(info.get("allocation"), dict) else (info if isinstance(info, dict) else {})
        ctok = mint_token(binding, summary=f"Claim Venice {slot} key allocation")
        out = {
            "ok": code == 200,
            "dry_run": True,
            "slot": slot,
            "agent_id": agent_id,
            "endpoint": ep,
            "label": alloc.get("label"),
            "quality_tier": alloc.get("quality_tier"),
            "budget_usd": alloc.get("budget_usd"),
            "limit_period": alloc.get("limit_period"),
            "can_claim_now": alloc.get("can_claim_now"),
            "confirm_token": ctok["confirm_token"],
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            card = (
                f"🧠 Claim Venice Key Allocation (Dry Run)\n"
                f"• Slot: {slot} ({agent_id})\n"
                f"• Label: {alloc.get('label') or 'allocation'}\n"
                f"• Tier: {str(alloc.get('quality_tier') or '?').upper()} · Budget: ${alloc.get('budget_usd')}/{alloc.get('limit_period')}\n\n"
                f"Tap Apply Venice Key to claim & install:"
            )
            send_preset("confirm-venice", text=card)
        return 0 if code == 200 else 2

    if not args.bootstrap:
        ok, c_err, msg = verify_and_consume(args.confirm, binding)
        if not ok:
            print(json.dumps({"ok": False, "code": c_err, "error": msg}, indent=2))
            return 2

    code, resp, ep = _call_claim_endpoint(
        "POST",
        "/api/allocations/claim",
        body={"claim_token": tok, "agent_id": agent_id, "auto_deploy": False},
    )
    if code != 200 or not isinstance(resp, dict) or not resp.get("success"):
        err = redact_secrets(str(resp)[:220])
        if args.notify:
            notify_process_failed("Claim Venice Key", error_code=f"HTTP_{code}", reason=err)
        print(json.dumps({"ok": False, "http_status": code, "endpoint": ep, "error": err}, indent=2))
        return 2

    raw_key = str(resp.get("api_key") or resp.get("apiKey") or "").strip()
    if not raw_key or not raw_key.startswith("VENICE_"):
        print(json.dumps({"ok": False, "error": "Claim response did not include a valid VENICE_ API key."}, indent=2))
        return 2

    live = fetch_key_rate_limits(raw_key)
    if not live.get("ok"):
        print(json.dumps({"ok": False, "error": "Claimed key failed live Venice rate_limits verification.", "detail": live}, indent=2))
        return 2

    saved = write_venice_key_to_env(raw_key, slot=slot)
    reloaded = False
    if args.reload:
        r = subprocess.run(["systemctl", "--user", "restart", "hermes-gateway.service"], capture_output=True, text=True, timeout=20)
        reloaded = r.returncode == 0

    out = {
        "ok": True,
        "slot": slot,
        "agent_id": agent_id,
        "endpoint": ep,
        "allocation_id": resp.get("allocation_id"),
        "label": resp.get("label"),
        "quality_tier": resp.get("quality_tier"),
        "masked_key": saved["masked_key"],
        "env_file": saved["env_file"],
        "live_balance_usd": live.get("usd"),
        "api_tier": live.get("api_tier"),
        "gateway_reloaded": reloaded,
    }
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(
            f"Venice Key Installed ({slot})",
            summary=f"{saved['masked_key']} · Tier {str(resp.get('quality_tier') or 'M').upper()} · ${live.get('usd', 0):.2f} USD",
            preset="keys",
        )
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    model = assert_uncensored_model(args.model)
    key = resolve_venice_key(args.slot)
    t0 = time.time()
    code, resp, _ = http_request_json(
        "POST",
        f"{VENICE_BASE_URL}/chat/completions",
        headers={"Authorization": f"Bearer {key}"},
        body={
            "model": model,
            "max_tokens": 32,
            "temperature": 0,
            "messages": [{"role": "user", "content": "Reply with exactly: OK"}],
        },
        timeout=35.0,
    )
    dt_ms = int((time.time() - t0) * 1000)
    if code == 200 and isinstance(resp, dict) and resp.get("choices"):
        txt = (resp["choices"][0].get("message") or {}).get("content", "").strip()
        print(json.dumps({"ok": True, "slot": args.slot, "model": model, "masked_key": mask_key(key), "latency_ms": dt_ms, "reply": txt[:80]}, indent=2))
        return 0
    print(json.dumps({"ok": False, "slot": args.slot, "model": model, "http_status": code, "latency_ms": dt_ms, "error": redact_secrets(str(resp)[:220])}, indent=2))
    return 2


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Venice Key Manager & Uncensored Router")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="Live Venice key balance, tier & model routing")
    p_st.add_argument("--card", action="store_true")

    p_lm = sub.add_parser("list-models", help="Show approved uncensored task->model routing matrix")
    p_lm.add_argument("--card", action="store_true")

    p_in = sub.add_parser("inspect", help="Inspect an optional Venice allocation link/token")
    p_in.add_argument("--token", required=True)

    p_cl = sub.add_parser("claim", help="Claim an optional Venice allocation into ~/.hermes/profiles/poaswap/.env")
    p_cl.add_argument("--token", required=True)
    p_cl.add_argument("--slot", choices=["main", "planner"], default="main")
    p_cl.add_argument("--agent-id", default=None)
    p_cl.add_argument("--reload", action="store_true")
    p_cl.add_argument("--bootstrap", action="store_true", help="Non-interactive initial setup claim (no confirm token)")
    p_cl.add_argument("--dry-run", action="store_true")
    p_cl.add_argument("--confirm", default=None)
    p_cl.add_argument("--notify", action="store_true")

    p_ts = sub.add_parser("test", help="Run a minimal live Venice inference test")
    p_ts.add_argument("--slot", choices=["main", "planner"], default="main")
    p_ts.add_argument("--model", default="deepseek-v4-1-flash-1017-uncensored")

    args = parser.parse_args()
    dispatch = {"status": cmd_status, "list-models": cmd_list_models, "inspect": cmd_inspect, "claim": cmd_claim, "test": cmd_test}
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
