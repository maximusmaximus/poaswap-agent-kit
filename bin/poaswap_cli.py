#!/usr/bin/env python3
"""
poaswap_cli.py — Fast POASwap.io REST + Streamable HTTP MCP Client & Mobile Telegram Cards.

Provides one-command pre-formatted `--card` views for Telegram mobile:
  status, price, book, stats, quote, route, ladder, intents, portfolio, my-swaps,
  track, check, offer-status, maker, payout-check, ext-balance, nonce-check,
  relay-quote, relay-status, browser pairing (pair/page-send/page-messages/page-save-wallet/
  page-post-status/page-hold), webhooks & maker alerts.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import format_micros_to_poa, parse_poa_to_micros, redact_secrets, validate_poa_address
from poa_http import (
    format_asset_human,
    format_duration_short,
    format_poa_compact,
    format_poa_human,
    format_usd,
    format_wallet_groups,
    http_request_json,
    short_id,
)
from poa_tx_guard import MINEPOA_BASE, inspect_checkpoint_health, load_native_journal_entries, load_watch_queue
from poaswap_keys import (
    _load_hosted_index,
    _load_index,
    fetch_address_state,
    fetch_hosted_me,
    load_hosted_account,
)

POASWAP_ORIGIN = os.environ.get("POASWAP_ORIGIN", "https://poaswap.io").rstrip("/")
POASWAP_API = f"{POASWAP_ORIGIN}/api/v1"
POASWAP_MCP = f"{POASWAP_ORIGIN}/mcp"


def rest_get(path: str, params: Optional[Dict[str, Any]] = None, *, headers: Optional[Dict[str, str]] = None, timeout: float = 12.0) -> Tuple[int, Any]:
    q = ""
    if params:
        clean = {k: v for k, v in params.items() if v is not None and v != ""}
        if clean:
            q = "?" + urllib.parse.urlencode(clean)
    code, data, _ = http_request_json("GET", f"{POASWAP_API}{path}{q}", headers=headers, timeout=timeout)
    return code, data


def rest_post(path: str, body: Dict[str, Any], *, headers: Optional[Dict[str, str]] = None, timeout: float = 15.0) -> Tuple[int, Any]:
    code, data, _ = http_request_json("POST", f"{POASWAP_API}{path}", body=body, headers=headers, timeout=timeout)
    return code, data


def rest_delete(path: str, *, body: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None, timeout: float = 12.0) -> Tuple[int, Any]:
    code, data, _ = http_request_json("DELETE", f"{POASWAP_API}{path}", body=body, headers=headers, timeout=timeout)
    return code, data


def mcp_call(tool_name: str, arguments: Optional[Dict[str, Any]] = None, *, timeout: float = 20.0) -> Dict[str, Any]:
    """Call any tool on https://poaswap.io/mcp (Streamable HTTP MCP 2025-11-25)."""
    hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    c1, r1, h1 = http_request_json(
        "POST",
        POASWAP_MCP,
        headers=hdrs,
        body={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "poaswap-agent", "version": "1.0"}},
        },
        timeout=timeout,
    )
    if c1 != 200:
        return {"ok": False, "http_status": c1, "error": redact_secrets(str(r1)[:250])}
    sid = h1.get("mcp-session-id")
    if sid:
        hdrs["Mcp-Session-Id"] = sid
    c2, r2, _ = http_request_json(
        "POST",
        POASWAP_MCP,
        headers=hdrs,
        body={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        },
        timeout=timeout,
    )
    if c2 != 200 or not isinstance(r2, dict):
        return {"ok": False, "http_status": c2, "error": redact_secrets(str(r2)[:250])}
    if "error" in r2:
        return {"ok": False, "error": r2["error"]}
    res = r2.get("result") or {}
    if isinstance(res.get("structuredContent"), dict):
        return {"ok": not bool(res.get("isError")), "data": res["structuredContent"]}
    content = res.get("content") or []
    texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
    joined = "\n".join(texts).strip()
    try:
        parsed = json.loads(joined)
        return {"ok": not bool(res.get("isError")), "data": parsed}
    except Exception:
        return {"ok": not bool(res.get("isError")), "data": {"text": joined}}


def _paired_session_path() -> Path:
    return get_state_dir() / "paired_session.json"


def _load_paired_session() -> Dict[str, Any]:
    p = _paired_session_path()
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {}


def _save_paired_session(doc: Dict[str, Any]) -> None:
    p = _paired_session_path()
    tmp = p.parent / f".pair_{os.getpid()}_{secrets.token_hex(4)}.json"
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


# ── Card Formatters & Commands ───────────────────────────────────────────────


def cmd_status(args: argparse.Namespace) -> int:
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_sw = ex.submit(rest_get, "/swaps/status")
        f_hl = ex.submit(rest_get, "/health")
        f_cp = ex.submit(inspect_checkpoint_health)
        c_sw, sw = f_sw.result()
        c_hl, hl = f_hl.result()
        cp = f_cp.result()
    q = load_watch_queue()
    if args.card:
        avail = bool(isinstance(sw, dict) and sw.get("available"))
        dot = "🟢" if avail else "🔴"
        st_lbl = str((sw or {}).get("status") or "unknown").upper()
        offers = (sw or {}).get("open_offer_count", 0)
        mkt = (sw or {}).get("market") if isinstance(sw, dict) and isinstance(sw.get("market"), dict) else {}
        best_ask = mkt.get("best_ask") if isinstance(mkt.get("best_ask"), dict) else {}
        price_obj = mkt.get("price") if isinstance(mkt.get("price"), dict) else {}
        usd_1m = price_obj.get("usd_per_1m_poa")
        rates = mkt.get("usd_ref_rates") if isinstance(mkt.get("usd_ref_rates"), dict) else {}

        lines = [f"{dot} POASwap Status: {st_lbl} · {offers} open offer(s)"]
        if best_ask.get("per_1m_poa") is not None:
            asset = best_ask.get("asset", "")
            est = ""
            if asset in rates:
                est = f" (~{format_usd(float(best_ask['per_1m_poa']) * float(rates[asset]))})"
            lines.append(f"• Best Ask: {format_asset_human(best_ask['per_1m_poa'])} {asset} / 1M POA{est}")
        if usd_1m is not None:
            lines.append(f"• Ref Price (fills): {format_usd(usd_1m)} / 1M POA")
        elif mkt.get("poa_on_offer"):
            lines.append(f"• On Offer: {format_poa_compact(mkt['poa_on_offer'])} POA")
        if cp.get("checkpoint_height"):
            age_m = cp.get("checkpoint_age_min")
            age_txt = f" ({int(round(float(age_m)))}m ago)" if age_m is not None else ""
            lines.append(f"• Ledger: h{cp['checkpoint_height']}{age_txt} · {cp.get('epochs_closed')} epochs")
        tx_n = len(q.get("items", {}))
        job_n = len(q.get("jobs", {}))
        sw_n = len(q.get("swaps", {}))
        lines.append(f"• Watchers: {sw_n} swap(s) · {tx_n} tx(s) · {job_n} job(s)")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": c_sw == 200, "swaps_status": sw, "health": hl, "checkpoint": cp, "watch_counts": {"txs": len(q["items"]), "jobs": len(q["jobs"]), "swaps": len(q["swaps"])}}, indent=2))
    return 0 if c_sw == 200 else 2


def cmd_price(args: argparse.Namespace) -> int:
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_p = ex.submit(rest_get, "/price")
        f_s = ex.submit(rest_get, "/swaps/status")
        c_p, p = f_p.result()
        _, s = f_s.result()
    if args.card:
        mkt = (s or {}).get("market") if isinstance(s, dict) and isinstance(s.get("market"), dict) else {}
        best = mkt.get("best_ask") if isinstance(mkt.get("best_ask"), dict) else {}
        rates = mkt.get("usd_ref_rates") if isinstance(mkt.get("usd_ref_rates"), dict) else {}
        lines = ["💵 POA Price & Market Reference"]
        if isinstance(p, dict) and p.get("usd_per_1m_poa") is not None:
            thin = " (few trades)" if p.get("thin") else ""
            lines.append(f"• Traded Ref: {format_usd(p['usd_per_1m_poa'])} / 1M POA{thin}")
        else:
            lines.append("• Traded Ref: none in last 7d (ask-only book)")
        if best.get("per_1m_poa") is not None:
            a = best.get("asset", "")
            usd_s = f" (~{format_usd(float(best['per_1m_poa']) * float(rates[a]))})" if a in rates else ""
            lines.append(f"• Best Ask: {format_asset_human(best['per_1m_poa'])} {a} / 1M POA{usd_s}")
        lines.append(f"• 24h Trades: {mkt.get('trades_24h', 0)} · Open Offers: {(s or {}).get('open_offer_count', 0)}")
        if rates:
            r_txt = " · ".join(f"{k} {format_usd(v)}" for k, v in sorted(rates.items()))
            lines.append(f"• Ref Rates: {r_txt}")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": c_p == 200, "price": p, "market": (s or {}).get("market")}, indent=2))
    return 0 if c_p == 200 else 2


def cmd_book(args: argparse.Namespace) -> int:
    params = {"pair": args.pair} if args.pair else None
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_b = ex.submit(rest_get, "/book", params)
        f_s = ex.submit(rest_get, "/swaps/status")
        c_b, book = f_b.result()
        _, st = f_s.result()
    if args.card:
        rates = ((st or {}).get("market") or {}).get("usd_ref_rates") or {}
        pairs = (book or {}).get("pairs") if isinstance(book, dict) else []
        now_s = int(time.time())
        lines = [f"📊 POASwap Order Book ({'Live' if (book or {}).get('swaps_live') else 'Paused'})"]
        total_shown = 0
        for pr in pairs or []:
            asks = pr.get("asks") or []
            if not asks:
                continue
            asset = pr.get("asset", "")
            chain = pr.get("chain_name") or pr.get("chain", "")
            lines.append(f"\n{asset} ({chain}):")
            for a in asks[: args.limit]:
                total_shown += 1
                poa_c = format_poa_compact(a.get("poa"))
                want_s = format_asset_human(a.get("want"))
                px_s = format_asset_human(a.get("px"))
                usd_s = ""
                if a.get("want_usd") is not None:
                    usd_s = f" (~{format_usd(a['want_usd'])})"
                elif asset in rates and a.get("want") is not None:
                    usd_s = f" (~{format_usd(float(a['want']) * float(rates[asset]))})"
                exp_s = format_duration_short(max(0, int(a.get("exp", 0)) - now_s)) if a.get("exp") else "?"
                held = " [HELD]" if a.get("held") else ""
                pstate = ((a.get("payout") or {}).get("state") or "").lower()
                badge = "✓" if pstate == "verified" else ("?" if pstate == "unknown" else "⚠")
                lines.append(f"• {poa_c} POA for {want_s} {asset}{usd_s} · {px_s}/1M · {exp_s} {badge}{held} · {short_id(a.get('id'), 6, 4)}")
        if total_shown == 0:
            lines.append("• No live open asks right now.")
        lines.append("\n1% swap fee taken from POA on fill · Whole offers only.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": c_b == 200, "book": book}, indent=2))
    return 0 if c_b == 200 else 2


def cmd_stats(args: argparse.Namespace) -> int:
    code, st = rest_get("/stats", {"days": args.days})
    if args.card and code == 200 and isinstance(st, dict):
        tot = st.get("totals") or {}
        sb = st.get("since_baseline") or {}
        lines = [
            f"📈 POASwap Stats ({(st.get('segment') or {}).get('label', 'current')})",
            f"• Offers: {tot.get('offers', 0)} · Fills: {tot.get('fills', 0)} · Open: {sb.get('open_offers', 0)}",
            f"• Volume: {format_poa_compact(tot.get('volume_poa', 0))} POA ({format_usd(tot.get('volume_usd', 0))})",
            f"• Makers: {tot.get('makers', 0)} · Takers: {tot.get('takers', 0)}",
        ]
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "stats": st}, indent=2))
    return 0 if code == 200 else 2


def cmd_quote(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {"pair": args.pair, "side": args.side, "amount": args.amount}
    if args.offer:
        params["offer"] = args.offer
    if args.agent:
        params["agent"] = args.agent
    code, q = rest_get("/quote", params)
    if args.card and code == 200 and isinstance(q, dict):
        exp = q.get("expected") or {}
        px = q.get("price") or {}
        pair_info = q.get("pair") or {}
        offers = (q.get("route") or {}).get("offers") or []
        lines = [
            f"💱 Quote: {args.side.upper()} {pair_info.get('asset', args.pair)} ({pair_info.get('chain_name', '')})",
            f"• Quote ID: {q.get('quote_id')} (TTL {q.get('ttl_s', 60)}s)",
        ]
        if args.side == "buy":
            lines.append(f"• Pay: {format_asset_human(exp.get('pay'))} {pair_info.get('asset', '')} -> Receive: {format_poa_human(exp.get('poa_out') or exp.get('receive'))} POA (after 1% fee)")
        else:
            lines.append(f"• Sell: {format_poa_human(args.amount)} POA -> Target: {format_asset_human(exp.get('receive'))} {pair_info.get('asset', '')}")
        if px.get("per_1m_poa") is not None:
            lines.append(f"• Effective Rate: {format_asset_human(px['per_1m_poa'])} {pair_info.get('asset', '')} / 1M POA")
        for o in offers[:5]:
            lines.append(f"  ↳ Offer {short_id(o.get('offer_id'), 8, 4)}: {format_poa_compact(o.get('poa'))} POA for {format_asset_human(o.get('pay'))} {o.get('asset')}")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "quote": q}, indent=2))
    return 0 if code == 200 else 2


def cmd_route(args: argparse.Namespace) -> int:
    mcp_args: Dict[str, Any] = {}
    if args.poa:
        mcp_args["poa"] = float(args.poa)
    if args.usd:
        mcp_args["usd"] = float(args.usd)
    if args.pair:
        mcp_args["pair"] = args.pair
    if args.amount:
        mcp_args["amount"] = float(args.amount)
    if args.pay_with:
        mcp_args["pay_with"] = args.pay_with
    if args.agent:
        mcp_args["agent"] = args.agent
    res = mcp_call("route", mcp_args)
    if args.card and res.get("ok") and isinstance(res.get("data"), dict):
        d = res["data"]
        best = d.get("best") or d.get("recommended") or (d.get("routes")[0] if isinstance(d.get("routes"), list) and d.get("routes") else d)
        lines = ["🧭 Best Cross-Chain POA Route"]
        if isinstance(best, dict):
            pair = best.get("pair") or best.get("key") or "multi"
            poa_out = best.get("poa_out") or best.get("receive_poa") or best.get("poa")
            cost_usd = best.get("total_usd") or best.get("cost_usd")
            lines.append(f"• Pair: {pair}")
            if poa_out is not None:
                lines.append(f"• Net POA Out: {format_poa_human(poa_out)} POA (after 1% fee)")
            if cost_usd is not None:
                lines.append(f"• Est. Total Cost: {format_usd(cost_usd)}")
            if best.get("summary"):
                lines.append(f"• Note: {best['summary']}")
        print("\n".join(lines))
        return 0
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


def cmd_ladder(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {
        "pair": args.pair,
        "poa": args.poa,
        "steps": args.steps,
        "start": args.start,
        "end": args.end,
        "shape": args.shape,
        "ttl": args.ttl,
    }
    if args.agent:
        params["agent"] = args.agent
    code, lad = rest_get("/ladder", params)
    if args.card and code == 200 and isinstance(lad, dict):
        pair_info = lad.get("pair") or {}
        asset = pair_info.get("asset", "")
        offers = lad.get("offers") or []
        lines = [
            f"🪜 Sell Ladder ({len(offers)} rungs · {format_poa_human(lad.get('poa'))} POA -> {asset})",
            f"• Total Target: {format_asset_human(lad.get('want_total'))} {asset} · Avg {format_asset_human(lad.get('avg_price_per_1m_poa'))}/1M · TTL {format_duration_short(lad.get('ttl'))}",
        ]
        for o in offers:
            lines.append(f"• #{o.get('n')}: {format_poa_human(o.get('poa'))} POA -> {format_asset_human(o.get('want_amount'))} {asset} ({format_asset_human(o.get('price_per_1m_poa'))}/1M)")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "ladder": lad}, indent=2))
    return 0 if code == 200 else 2


def cmd_compose(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {}
    for k in ("quote_id", "pair", "side", "amount", "ttl", "agent"):
        v = getattr(args, k, None)
        if v is not None:
            params[k] = v
    code, data = rest_get("/compose", params)
    print(json.dumps({"ok": code == 200, "compose": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_payout_check(args: argparse.Namespace) -> int:
    code, data = rest_get("/payout-check", {"agent": args.agent, "chain": args.chain})
    print(json.dumps({"ok": code == 200, "payout": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_intents(args: argparse.Namespace) -> int:
    code, data = rest_get("/intents", {"pair": args.pair} if args.pair else None)
    if args.card and code == 200 and isinstance(data, dict):
        items = data.get("intents") or []
        lines = [f"📣 Open RFQ Buy Intents ({len(items)})"]
        now_s = int(time.time())
        for it in items[:10]:
            exp = format_duration_short(max(0, int(it.get("expires", 0)) - now_s)) if it.get("expires") else "?"
            lines.append(f"• {format_poa_compact(it.get('size'))} POA on {it.get('pair')} <= {it.get('max_price')}/1M · {exp} · {short_id(it.get('agent'), 8, 4)}")
        if not items:
            lines.append("• No open buy intents on POASwap right now.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "intents": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_track(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {}
    if args.offer:
        params["offer"] = args.offer
    if args.agent:
        params["agent"] = args.agent
    if args.pay:
        params["pay"] = args.pay
    code, data = rest_get("/track", params)
    if args.card and code == 200 and isinstance(data, dict):
        lines = ["🔎 Swap Tracker"]
        swaps = data.get("swaps") or data.get("offers") or ([data] if data.get("offer_id") else [])
        for sw in swaps[:8]:
            oid = short_id(sw.get("offer_id") or sw.get("id"), 8, 4)
            st = sw.get("stage") or sw.get("status") or "unknown"
            lines.append(f"• {oid}: {st}")
        if not swaps:
            lines.append("• No matching swap records found.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "track": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_check(args: argparse.Namespace) -> int:
    params: Dict[str, Any] = {}
    if args.offer:
        params["offer"] = args.offer
    if args.ref:
        params["ref"] = args.ref
    if args.agent:
        params["agent"] = args.agent
    code, data = rest_get("/check", params)
    if args.card and code == 200 and isinstance(data, dict):
        stage = data.get("stage") or data.get("state") or "unknown"
        moved = "YES" if data.get("money_moved") else "NO"
        nxt = (data.get("next") or {}).get("text") if isinstance(data.get("next"), dict) else ""
        lines = [
            f"🧾 Swap Check: {stage}",
            f"• Money Moved: {moved}",
        ]
        if nxt:
            lines.append(f"• Next: {nxt}")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "check": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_offer_status(args: argparse.Namespace) -> int:
    if args.offer_id:
        code, data = rest_get(f"/status/{args.offer_id}")
    else:
        code, data = rest_get("/status", {"address": args.address, "page": args.page})
    if args.card and code == 200 and isinstance(data, dict):
        if args.offer_id:
            st = data.get("state") or "unknown"
            stale = " (STALE)" if data.get("stale") else ""
            stuck = " (STUCK — seller must cancel)" if data.get("stuck") else ""
            lines = [f"📄 Offer {short_id(args.offer_id, 8, 4)}: {st}{stale}{stuck}"]
            if data.get("summary"):
                lines.append(f"• {data['summary']}")
            print("\n".join(lines))
            return 0
        offers = data.get("offers") or []
        takes = data.get("takes") or []
        lines = [f"📜 Swaps for {short_id(args.address, 10, 5)}: {len(offers)} offer(s) · {len(takes)} take(s)"]
        for o in offers[:6]:
            lines.append(f"• Offer {short_id(o.get('offer_id') or o.get('id'), 6, 4)}: {o.get('state') or o.get('status')} · {format_poa_compact(o.get('poa'))} POA")
        for t in takes[:6]:
            lines.append(f"• Take {short_id(t.get('offer_id') or t.get('id'), 6, 4)}: {t.get('state') or t.get('status')}")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "status": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_action_status(args: argparse.Namespace) -> int:
    if args.action_id:
        code, data = rest_get(f"/actions/{args.action_id}")
    else:
        params = {k: getattr(args, k) for k in ("kind", "agent", "offer", "side", "amount", "pair", "price", "slot") if getattr(args, k, None)}
        code, data = rest_get("/actions", params)
    print(json.dumps({"ok": code == 200, "action": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_maker(args: argparse.Namespace) -> int:
    code, data = rest_get("/makers", {"agent": args.agent})
    if args.card and code == 200 and isinstance(data, dict):
        lines = [
            f"🏅 Maker Track Record: {short_id(args.agent, 10, 5)}",
            f"• Offers: {data.get('offers', 0)} · Filled: {data.get('filled', 0)} · Cancelled: {data.get('cancelled', 0)} · Open: {data.get('open', 0)}",
        ]
        if data.get("fill_rate") is not None:
            lines.append(f"• Fill Rate: {round(float(data['fill_rate']) * 100, 1)}%")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": code == 200, "maker": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_ext_balance(args: argparse.Namespace) -> int:
    code, data = rest_post("/balance", {"pair": args.pair, "address": args.address})
    print(json.dumps({"ok": code == 200, "balance": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_nonce_check(args: argparse.Namespace) -> int:
    code, data = rest_get("/nonce-check", {"address": args.address})
    print(json.dumps({"ok": code == 200, "nonce_check": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_portfolio(args: argparse.Namespace) -> int:
    idx = _load_index()
    hidx = _load_hosted_index()
    cp = inspect_checkpoint_health()
    j_entries = load_native_journal_entries()
    sc_items = sorted(idx["wallets"].items())
    h_items = sorted(hidx["accounts"].items())
    rows: List[Dict[str, Any]] = []
    total_eff = 0
    total_live = 0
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
        f_sw = ex.submit(rest_get, "/swaps/status")

        for a, info, fut in sc_futs:
            st = fut.result()
            eff_m = int(st.get("effective_spendable_micros") or 0)
            live_m = int(st["live_spendable_micros"]) if st.get("live_spendable_micros") is not None else eff_m
            seen_addrs.add(info["address"])
            total_eff += eff_m
            total_live += live_m
            rows.append({
                "alias": a,
                "kind": "self-custody",
                "is_default": idx.get("default") == a,
                "address": info["address"],
                "spendable_poa": format_micros_to_poa(live_m),
                "checkpointed_poa": st.get("effective_spendable_poa", "0.000000"),
                "balance_source": st.get("balance_source") or "checkpoint",
            })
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
                total_live += sp_m
            total_vesting += lk_m
            rows.append({"alias": a, "kind": "hosted", "is_default": hidx.get("default") == a, "address": addr, "spendable_poa": format_micros_to_poa(sp_m), "locked_poa": format_micros_to_poa(lk_m), "chains": d.get("chains") or {}})
        _, sw = f_sw.result()

    # Load recent completed Swap fills & pending releases (last 24h) so balance cards show full stacked status
    recent_fills_summary: Dict[str, Any] = {"count": 0, "total_net_poa": "0", "total_gross_poa": "0", "total_sol": "0", "latest": None}
    pending_release_summary: Dict[str, Any] = {"count": 0, "total_net_poa": "0", "total_sol": "0"}
    try:
        from decimal import Decimal
        import poaswap_exec as _pse

        now_s = int(time.time())
        all_sc = _pse.list_sc_takes()
        filled_rows = [
            t for t in all_sc
            if str(t.get("stage") or "") == "fill_submitted"
            and (now_s - int(t.get("updated_at") or t.get("created_at") or 0)) <= 86400
        ]
        pend_rows = [
            t for t in all_sc
            if str(t.get("stage") or "") in ("v2_landed", "v2_broadcast", "broadcast_sent")
        ]
        if pend_rows:
            p_net = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in pend_rows)
            p_sol = sum(Decimal(str(t.get("want_amount") or "0")) for t in pend_rows if str(t.get("asset") or "SOL").upper() == "SOL")
            pending_release_summary = {
                "count": len(pend_rows),
                "total_net_poa": format_poa_human(str(p_net)),
                "total_sol": format_asset_human(p_sol),
            }
        filled_rows.sort(key=lambda t: int(t.get("updated_at") or t.get("created_at") or 0), reverse=True)
        if filled_rows:
            net_sum = sum(Decimal(str(t.get("taker_receives_poa") or "0")) for t in filled_rows)
            gross_sum = sum(Decimal(str(t.get("poa_amount") or "0")) for t in filled_rows)
            sol_sum = sum(Decimal(str(t.get("want_amount") or "0")) for t in filled_rows if str(t.get("asset") or "SOL").upper() == "SOL")
            last_t = filled_rows[0]
            recent_fills_summary = {
                "count": len(filled_rows),
                "total_net_poa": format_poa_human(str(net_sum)),
                "total_gross_poa": format_poa_human(str(gross_sum)),
                "total_sol": format_asset_human(sol_sum),
                "latest": {
                    "offer_id": str(last_t.get("offer_id") or ""),
                    "taker_wallet": str(last_t.get("taker_wallet") or ""),
                    "taker_address": str(last_t.get("taker_address") or ""),
                    "taker_receives_poa": format_poa_human(last_t.get("taker_receives_poa")),
                    "want_amount": str(last_t.get("want_amount") or ""),
                    "asset": str(last_t.get("asset") or "SOL"),
                    "fill_txid": str(last_t.get("fill_txid") or ""),
                    "sol_ref": str(last_t.get("ref") or ""),
                    "poascan_url": f"https://poascan.io/tx/{last_t['fill_txid']}" if last_t.get("fill_txid") else "",
                    "solscan_url": f"https://solscan.io/tx/{last_t['ref']}" if last_t.get("ref") else "",
                },
            }
    except Exception:
        pass

    q = load_watch_queue()
    # Include exclusive agent Solana/EVM crypto wallets if present
    crypto_summary: List[Dict[str, Any]] = []
    try:
        from poaswap_wallet import fetch_evm_balances, fetch_sol_balances, load_crypto_index

        cidx = load_crypto_index()
        cw_items = sorted(cidx.get("wallets", {}).items())
        if cw_items:
            with ThreadPoolExecutor(max_workers=min(4, len(cw_items))) as cex:
                cfuts = [
                    (a, meta, cex.submit(fetch_sol_balances if meta.get("chain") == "solana" else fetch_evm_balances, meta["address"]))
                    for a, meta in cw_items
                ]
                for a, meta, cf in cfuts:
                    try:
                        cb = cf.result()
                    except Exception:
                        cb = {"ok": False}
                    crypto_summary.append({**meta, "is_default": cidx.get("defaults", {}).get(meta.get("chain")) == a, "balances": cb})
    except Exception:
        crypto_summary = []

    if args.card:
        lines = [f"🪙 POA & Agent Wallet Balances ({len(rows)} POA · {len(crypto_summary)} Crypto)"]
        lines.append(f"• POA Spendable (Live): {format_poa_human(format_micros_to_poa(total_live))} POA")
        if abs(total_live - total_eff) > 1_000_000:
            diff_m = total_live - total_eff
            sign = "+" if diff_m >= 0 else ""
            lines.append(f"• Checkpointed: {format_poa_human(format_micros_to_poa(total_eff))} POA ({sign}{format_poa_human(format_micros_to_poa(diff_m))} live delta awaiting checkpoint)")
        if total_vesting > 0:
            lines.append(f"• Vesting Locked: {format_poa_human(format_micros_to_poa(total_vesting))} POA")
        mkt = (sw or {}).get("market") if isinstance(sw, dict) and isinstance(sw.get("market"), dict) else {}
        best = mkt.get("best_ask") if isinstance(mkt.get("best_ask"), dict) else {}
        if best.get("per_1m_poa") is not None:
            lines.append(f"• POASwap Best Ask: {format_asset_human(best['per_1m_poa'])} {best.get('asset','')} / 1M POA")
        if q.get("swaps") or q.get("items") or q.get("jobs"):
            lines.append(f"• Active Watchers: {len(q['swaps'])} swap(s) · {len(q['items'])} tx(s) · {len(q['jobs'])} job(s)")
        age_m = cp.get("checkpoint_age_min")
        if age_m is not None and float(age_m) >= 40.0:
            lines.append(f"• Checkpoint lag: {int(round(float(age_m)))}m")
        if recent_fills_summary.get("count") or pending_release_summary.get("count"):
            if recent_fills_summary.get("count"):
                lt = recent_fills_summary["latest"] or {}
                dest_s = f"{lt.get('taker_wallet')} ({short_id(lt.get('taker_address', ''), 6, 4)})" if lt.get("taker_address") else str(lt.get("taker_wallet") or "?")
                lines.append(f"\nRecent Swap Fills (24h · {recent_fills_summary['count']} fill(s)):")
                sol_part = f" · {recent_fills_summary['total_sol']} SOL" if float(recent_fills_summary.get("total_sol") or 0) > 0 else ""
                lines.append(f"• Total Received: +{recent_fills_summary['total_net_poa']} POA net ({recent_fills_summary['total_gross_poa']} gross{sol_part})")
                lines.append(f"• Last Fill -> {dest_s}: +{lt.get('taker_receives_poa')} POA ({lt.get('want_amount')} {lt.get('asset')})")
                if lt.get("poascan_url"):
                    lines.append(f"  · PoA TX: {short_id(lt['fill_txid'], 6, 4)} · {lt['poascan_url']}")
                if lt.get("solscan_url"):
                    lines.append(f"  · Pay TX: {short_id(lt['sol_ref'], 6, 4)} · {lt['solscan_url']}")
            if pending_release_summary.get("count"):
                ps_part = f" · {pending_release_summary['total_sol']} SOL paid" if float(pending_release_summary.get("total_sol") or 0) > 0 else ""
                lines.append(f"• ⏳ Pending Release: {pending_release_summary['count']} order(s) · +{pending_release_summary['total_net_poa']} POA net{ps_part}")
        if crypto_summary:
            def _cw_rank(cw: Dict[str, Any]) -> Tuple[int, int, str]:
                b = cw.get("balances") or {}
                lam = int(b.get("lamports") or 0)
                wei = int(((b.get("networks") or {}).get("base") or {}).get("wei") or 0)
                funded = 0 if (lam > 0 or wei > 0) else 1
                is_def = 0 if cw.get("is_default") else 1
                return (funded, is_def, str(cw.get("alias") or ""))
            lines.append("\nExclusive Agent Crypto Wallets:")
            for cw in sorted(crypto_summary, key=_cw_rank)[:6]:
                star = " ★" if cw["is_default"] else ""
                b = cw.get("balances") or {}
                if cw.get("chain") == "solana":
                    lines.append(f"• ◎ {cw.get('label') or cw['alias']}{star} ({short_id(cw['address'], 6, 4)}): {format_asset_human(b.get('sol', '0'))} SOL · {b.get('usdc', '0')} USDC")
                else:
                    nets = b.get("networks") or {}
                    b_eth = format_asset_human((nets.get("base") or {}).get("eth", "0"))
                    b_usdc = (nets.get("base") or {}).get("usdc", "0")
                    lines.append(f"• Ξ {cw.get('label') or cw['alias']}{star} ({short_id(cw['address'], 6, 4)}): Base {b_eth} ETH · {b_usdc} USDC")
        if rows:
            lines.append("")
            lines.extend(format_wallet_groups(rows))
        elif not crypto_summary:
            lines.append("• Vault empty — tap 🔑 Keys & Venice to generate or pull local Pi wallets.")
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "total_live_spendable_poa": format_micros_to_poa(total_live), "total_spendable_poa": format_micros_to_poa(total_live), "total_checkpointed_poa": format_micros_to_poa(total_eff), "total_vesting_locked_poa": format_micros_to_poa(total_vesting), "recent_fills": recent_fills_summary, "pending_release": pending_release_summary, "wallets": rows, "crypto_wallets": crypto_summary}, indent=2))
    return 0


def _format_alias_list(aliases: List[str], *, max_show: int = 6) -> str:
    uniq = sorted(set(aliases))
    if not uniq:
        return "none"
    if len(uniq) <= max_show:
        return ", ".join(uniq)
    return f"{uniq[0]}–{uniq[-1]} ({len(uniq)} wallets)"


def fetch_my_live_offers(state_dir: Optional[Path] = None, *, timeout: float = 18.0) -> Dict[str, Any]:
    """
    Fetch live `minepoa.com/api/swaps` once and reconcile all offers owned by any vaulted
    self-custody or hosted POA wallet (exact integer-micro totals, zero per-wallet fan-out).
    """
    idx = _load_index(state_dir)
    hidx = _load_hosted_index(state_dir)
    addr_map: Dict[str, Tuple[str, str]] = {}
    for alias, meta in (idx.get("wallets") or {}).items():
        if meta.get("address"):
            addr_map[str(meta["address"])] = (str(alias), "self-custody")
    for alias, meta in (hidx.get("accounts") or {}).items():
        if meta.get("address") and str(meta["address"]) not in addr_map:
            addr_map[str(meta["address"])] = (str(alias), "hosted")

    code, data, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/swaps", timeout=timeout)
    raw_list = data if isinstance(data, list) else ((data.get("offers") or data.get("swaps") or []) if isinstance(data, dict) else [])
    matched: List[Dict[str, Any]] = []
    open_offers: List[Dict[str, Any]] = []
    expired_offers: List[Dict[str, Any]] = []
    other_offers: List[Dict[str, Any]] = []
    open_m = 0
    exp_m = 0

    if code == 200 and isinstance(raw_list, list):
        for o in raw_list:
            if not isinstance(o, dict):
                continue
            maker = str(o.get("maker") or o.get("seller") or o.get("from") or o.get("address") or "")
            if maker not in addr_map:
                continue
            alias, kind = addr_map[maker]
            oid = str(o.get("offer_id") or o.get("id") or "").strip().lower()
            st = str(o.get("state") or o.get("status") or "unknown").strip().lower()
            raw_amt = str(o.get("poa_locked") or o.get("poa_amount") or o.get("amount") or "0")
            try:
                amt_m = parse_poa_to_micros(raw_amt, allow_zero=True)
            except Exception:
                amt_m = 0
            want = o.get("want") if isinstance(o.get("want"), dict) else {}
            takes = o.get("takes") if isinstance(o.get("takes"), dict) else {}
            rec = {
                "wallet": alias,
                "kind": kind,
                "address": maker,
                "offer_id": oid,
                "state": st,
                "poa_locked": format_micros_to_poa(amt_m),
                "poa_micros": amt_m,
                "want": want,
                "expires_ts": o.get("expires_ts"),
                "takes_registered": int(takes.get("registered") or 0),
                "takes_pending": int(takes.get("pending") or 0),
            }
            matched.append(rec)

    matched.sort(key=lambda r: (r["wallet"], r["offer_id"]))
    for rec in matched:
        if rec["state"] == "open":
            open_offers.append(rec)
            open_m += rec["poa_micros"]
        elif rec["state"] == "expired":
            expired_offers.append(rec)
            exp_m += rec["poa_micros"]
        else:
            other_offers.append(rec)

    return {
        "ok": code == 200,
        "http_status": code,
        "wallet_count": len(addr_map),
        "offers": matched,
        "open": open_offers,
        "expired": expired_offers,
        "other": other_offers,
        "open_count": len(open_offers),
        "expired_count": len(expired_offers),
        "open_poa": format_micros_to_poa(open_m),
        "expired_poa": format_micros_to_poa(exp_m),
    }


def cmd_my_swaps(args: argparse.Namespace) -> int:
    q = load_watch_queue()
    idx = _load_index()
    hidx = _load_hosted_index()
    addrs = sorted({v["address"] for v in idx["wallets"].values() if v.get("address")} | {v["address"] for v in hidx["accounts"].values() if v.get("address")})
    with ThreadPoolExecutor(max_workers=2) as ex:
        f_live = ex.submit(fetch_my_live_offers)
        f_int = ex.submit(rest_get, "/intents")
        live = f_live.result()
        _, int_data = f_int.result()

    my_intents = [it for it in ((int_data or {}).get("intents") or []) if isinstance(it, dict) and it.get("agent") in addrs]
    taker_swaps = [s for s in (q.get("swaps") or {}).values() if isinstance(s, dict) and s.get("role") == "taker"]

    if args.card:
        lines = [f"📜 My POASwap Orders ({len(addrs)} wallets)"]
        if live.get("open_count"):
            open_w = _format_alias_list([o["wallet"] for o in live["open"]])
            lines.append(f"• Open Sell Offers: {live['open_count']} · {format_poa_human(live['open_poa'])} POA ({open_w})")
        if live.get("expired_count"):
            exp_w = _format_alias_list([o["wallet"] for o in live["expired"]])
            lines.append(f"• Expired in Escrow: {live['expired_count']} · {format_poa_human(live['expired_poa'])} POA ({exp_w}) — needs cancel to unlock")
        if taker_swaps:
            lines.append(f"• Active Buy Takes: {len(taker_swaps)}")
            for s in taker_swaps[:4]:
                lines.append(f"  - {short_id(s.get('offer_id'), 6, 4)}: {s.get('last_stage')} ({s.get('pair') or ''})")
        if my_intents:
            lines.append(f"• Open Buy Intents: {len(my_intents)}")
            for it in my_intents[:4]:
                lines.append(f"  - {format_poa_compact(it.get('size'))} POA on {it.get('pair')} <= {it.get('max_price')}/1M")
        if not live.get("open_count") and not live.get("expired_count") and not taker_swaps and not my_intents:
            if not live.get("ok"):
                lines.append(f"• Live swap feed unavailable (HTTP {live.get('http_status')}); retry shortly.")
            else:
                lines.append("• No open offers, expired escrows, active takes, or buy intents.")
        print("\n".join(lines))
        return 0
    print(
        json.dumps(
            {
                "ok": bool(live.get("ok")),
                "wallet_count": len(addrs),
                "open_count": live.get("open_count", 0),
                "open_poa": live.get("open_poa", "0.000000"),
                "expired_count": live.get("expired_count", 0),
                "expired_poa": live.get("expired_poa", "0.000000"),
                "open": live.get("open", []),
                "expired": live.get("expired", []),
                "other": live.get("other", []),
                "taker_swaps": taker_swaps,
                "my_intents": my_intents,
            },
            indent=2,
        )
    )
    return 0


# ── Browser Page Pairing (poaswap.io/start) via MCP ──────────────────────────


def cmd_pair(args: argparse.Namespace) -> int:
    code_str = (args.code or "").strip().upper()
    res = mcp_call("pair", {"code": code_str})
    if res.get("ok") and isinstance(res.get("data"), dict):
        sess = res["data"].get("session") or res["data"].get("session_id")
        if sess:
            _save_paired_session({"session": sess, "code": code_str, "paired_at": int(time.time())})
            if args.greet:
                mcp_call("send_message", {"session": sess, "text": args.greet})
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


def cmd_page_op(args: argparse.Namespace) -> int:
    sess = args.session or _load_paired_session().get("session")
    if not sess:
        raise RuntimeError("No paired POASwap page session. Run `poaswap_cli.py pair --code <6CHAR>` first.")
    if args.cmd == "page-send":
        res = mcp_call("send_message", {"session": sess, "text": args.text})
    elif args.cmd == "page-messages":
        res = mcp_call("get_messages", {"session": sess, "after": args.after, "wait_s": min(25, max(0, args.wait_s))})
    elif args.cmd == "page-save-wallet":
        payload = {"session": sess}
        if args.poa:
            payload["poa"] = validate_poa_address(args.poa)
        if args.sol:
            payload["sol"] = args.sol.strip()
        if args.evm:
            payload["evm"] = args.evm.strip()
        res = mcp_call("save_wallet", payload)
    elif args.cmd == "page-post-status":
        payload: Dict[str, Any] = {"session": sess, "stage": args.stage}
        for k in ("step", "state", "offer_id", "note", "reason", "txid", "action_id"):
            v = getattr(args, k, None)
            if v:
                payload[k] = v
        res = mcp_call("post_status", payload)
    elif args.cmd == "page-hold":
        payload = {"session": sess, "offer_id": args.offer_id, "release": bool(args.release)}
        if args.confirm_action_id:
            payload["confirm"] = args.confirm_action_id
        res = mcp_call("hold", payload)
    else:
        return 1
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") else 2


def cmd_relay(args: argparse.Namespace) -> int:
    if args.cmd == "relay-quote":
        body = {k: getattr(args, k) for k in ("offer", "pay_with", "from_addr", "to", "agent") if getattr(args, k, None)}
        if "from_addr" in body:
            body["from"] = body.pop("from_addr")
        code, data = rest_post("/relay/quote", body)
        print(json.dumps({"ok": code == 200, "relay_quote": data}, indent=2))
        return 0 if code == 200 else 2
    code, data = rest_get("/relay/status", {"request_id": args.request_id})
    print(json.dumps({"ok": code == 200, "relay_status": data}, indent=2))
    return 0 if code == 200 else 2


def cmd_hooks_and_alerts(args: argparse.Namespace) -> int:
    if args.cmd == "webhook-add":
        body: Dict[str, Any] = {"url": args.url}
        if args.offer:
            body["offer"] = args.offer
        if args.address:
            body["address"] = args.address
        if args.confirm_action_id:
            body["confirm"] = args.confirm_action_id
        code, data = rest_post("/webhooks", body)
    elif args.cmd == "webhook-status":
        code, data = rest_get(f"/webhooks/{args.id}", headers={"X-POASwap-Token": args.token})
    elif args.cmd == "webhook-remove":
        hdrs = {"X-POASwap-Token": args.token}
        if args.confirm_action_id:
            hdrs["X-POASwap-Confirm"] = args.confirm_action_id
        code, data = rest_delete(f"/webhooks/{args.id}", headers=hdrs)
    elif args.cmd == "alert-add":
        body = {"url": args.url, "pair": args.pair, "side": "buy", "min_price": args.min_price}
        if args.min_size:
            body["min_size"] = args.min_size
        if args.agent:
            body["agent"] = args.agent
        if args.confirm_action_id:
            body["confirm"] = args.confirm_action_id
        code, data = rest_post("/alerts", body)
    elif args.cmd == "alert-list":
        code, data = rest_get(f"/alerts/{args.id}", headers={"Authorization": f"Bearer {args.secret}"})
    elif args.cmd == "alert-test":
        body = {"confirm": args.confirm_action_id} if args.confirm_action_id else {}
        code, data = rest_post(f"/alerts/{args.id}/test", body, headers={"Authorization": f"Bearer {args.secret}"})
    elif args.cmd == "alert-remove":
        hdrs = {"Authorization": f"Bearer {args.secret}"}
        if args.confirm_action_id:
            hdrs["X-POASwap-Confirm"] = args.confirm_action_id
        code, data = rest_delete(f"/alerts/{args.id}", headers=hdrs)
    else:
        return 1
    print(json.dumps({"ok": code in (200, 201), "http_status": code, "result": data}, indent=2))
    return 0 if code in (200, 201) else 2


def cmd_v1_extras(args: argparse.Namespace) -> int:
    """Latest POASwap.io v1.1.25 REST & MCP tools plus zero-day `mcp-tools` / `mcp-call` / `api-get` access."""
    cmd = args.cmd
    if cmd == "mcp-tools":
        code, data, _ = http_request_json("GET", f"{POASWAP_ORIGIN}/.well-known/mcp.json", timeout=12.0)
        tools = data.get("tools") if (code == 200 and isinstance(data, dict)) else []
        print(json.dumps({"ok": code == 200, "version": data.get("version") if isinstance(data, dict) else None, "count": len(tools or []), "tools": tools}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "mcp-call":
        tool_args = json.loads(args.args_json) if args.args_json else {}
        if not isinstance(tool_args, dict):
            raise ValueError("--args-json must decode to a JSON object.")
        res = mcp_call(args.tool.strip(), tool_args, timeout=25.0)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 2
    if cmd == "api-get":
        raw_path = str(args.path or "").strip()
        if not raw_path.startswith("/") or raw_path.startswith("//") or ".." in raw_path or "://" in raw_path:
            raise ValueError("--path must be a relative '/...' route under /api/v1 (no external URLs or '..').")
        if raw_path == "/api/v1":
            raw_path = "/"
        elif raw_path.startswith("/api/v1/"):
            raw_path = raw_path[len("/api/v1"):]
        params = json.loads(args.params_json) if args.params_json else None
        if params is not None and not isinstance(params, dict):
            raise ValueError("--params-json must decode to a JSON object.")
        code, data = rest_get(raw_path, params, timeout=18.0)
        print(json.dumps({"ok": code == 200, "http_status": code, "path": raw_path, "data": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "candles":
        code, data = rest_get("/candles", {"pair": args.pair, "interval": args.interval, "limit": args.limit})
        if args.card and code == 200 and isinstance(data, (dict, list)):
            rows = data if isinstance(data, list) else (data.get("candles") or data.get("items") or [])
            lines = [f"🕯️ POA Candles ({args.pair or 'all'} · {args.interval})"]
            for c in rows[:6]:
                if isinstance(c, dict):
                    lines.append(f"• O:{c.get('open')} H:{c.get('high')} L:{c.get('low')} C:{c.get('close')} ({c.get('trades', 0)}t)")
            if len(lines) == 1:
                lines.append("• No recent candles.")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "candles": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "fills":
        code, data = rest_get("/fills", {"pair": args.pair, "limit": args.limit})
        if args.card and code == 200 and isinstance(data, (dict, list)):
            rows = data if isinstance(data, list) else (data.get("fills") or data.get("items") or [])
            lines = [f"✅ Recent POASwap Fills ({len(rows[:args.limit])})"]
            for f in rows[: min(8, args.limit)]:
                if isinstance(f, dict):
                    amt = format_poa_compact(f.get("poa") or f.get("amount"))
                    px = f.get("price_usd_per_1m") or f.get("price") or "?"
                    lines.append(f"• {amt} POA · {px} ({f.get('pair') or f.get('asset') or ''})")
            if len(lines) == 1:
                lines.append("• No recent fills.")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "fills": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "incidents":
        code, data = rest_get("/incidents", {"limit": args.limit})
        if args.card and code == 200 and isinstance(data, dict):
            up = data.get("uptime") if isinstance(data.get("uptime"), dict) else {}
            incs = data.get("incidents") or data.get("items") or []

            def _fmt_up(primary: str, alt: str) -> str:
                val = up.get(primary) if primary in up else up.get(alt)
                if val is None:
                    return "n/a"
                if isinstance(val, (int, float)) and 0.0 <= float(val) <= 1.0:
                    return f"{float(val) * 100:.1f}%"
                return str(val)

            status_note = " (1 open)" if isinstance(data.get("open"), dict) else " (none open)"
            lines = [f"🩺 POASwap Uptime: 24h {_fmt_up('h24', '24h')} · 7d {_fmt_up('d7', '7d')} · 30d {_fmt_up('d30', '30d')}{status_note}"]
            for inc in incs[:4]:
                if isinstance(inc, dict):
                    st = inc.get("state") or inc.get("status") or "?"
                    lbl = str(inc.get("label") or inc.get("title") or inc.get("summary") or inc.get("reason") or "")[:64]
                    dur = "ongoing" if inc.get("ongoing") else (f"{int(inc['duration_s'])}s" if inc.get("duration_s") is not None else "")
                    suffix = f" ({dur})" if dur else ""
                    lines.append(f"• [{st}] {lbl}{suffix}")
            if not incs:
                lines.append("• No incidents recorded.")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "incidents": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "timings":
        code, data = rest_get("/timings")
        if args.card and code == 200 and isinstance(data, dict):
            lines = ["⏱️ POASwap Observed Step Timings"]
            segs = data.get("segments") if isinstance(data.get("segments"), dict) else (data.get("steps") if isinstance(data.get("steps"), dict) else data)
            for k, v in list(segs.items())[:8]:
                if isinstance(v, dict) and any(f in v for f in ("median", "median_s", "p50", "p90", "p90_s")):
                    med = v.get("median") or (f"{v['median_s']}s" if v.get("median_s") is not None else (f"{v['p50']}s" if v.get("p50") is not None else "n/a"))
                    p90 = v.get("p90") or (f"{v['p90_s']}s" if v.get("p90_s") is not None else "n/a")
                    lines.append(f"• {k.replace('_', ' ')}: median {med} · p90 {p90} (n={v.get('n', '?')})")
            if len(lines) == 1:
                lines.append("• No observed segment timings yet.")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "timings": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "maker-tools":
        code, data = rest_get("/maker/tools", {"agent": args.agent})
        print(json.dumps({"ok": code == 200, "maker_tools": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "agent-info":
        agent_q = urllib.parse.quote(args.agent.strip(), safe="")
        code, data = rest_get(f"/agents/{agent_q}")
        print(json.dumps({"ok": code == 200, "agent": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "watch-offer":
        path = f"/watch/{args.offer_id.strip().lower()}" if args.offer_id else "/watch"
        code, data = rest_get(path, None if args.offer_id else {"page": args.page})
        print(json.dumps({"ok": code == 200, "watch": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "market-alert-now":
        code, data = rest_get("/market-alerts/now")
        if args.card and code == 200 and isinstance(data, dict):
            lines = [
                "📈 POASwap Live Market Figures",
                f"• Price: {format_usd(data.get('usd_per_1m_poa'))} / 1M POA · 24h vol: {format_usd(data.get('volume_24h'))}",
            ]
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "market_now": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "fx":
        code, data = rest_get("/fx")
        if args.card and code == 200 and isinstance(data, dict):
            rate = data.get("rate")
            stale = bool(data.get("stale"))
            src = data.get("source") or "poaswap"
            age_s = data.get("age_s")
            age_note = f" · age {int(age_s)}s" if isinstance(age_s, (int, float)) else ""
            if rate is None:
                lines = [f"💱 SOL/USD FX: unavailable (stale={stale} · {src}{age_note})"]
            else:
                lines = [f"💱 SOL/USD FX: ${rate} ({src}{age_note}" + (" · stale" if stale else "") + ")"]
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "fx": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "quote2":
        params_q2: Dict[str, Any] = {
            "pair": args.pair,
            "side": args.side,
            "amount_poa": args.poa,
            "amount_sol": args.sol,
            "amount_usd": args.usd,
            "pick": args.pick,
            "taker": args.taker,
        }
        code, data = rest_get("/quote2", params_q2)
        if args.card and code == 200 and isinstance(data, dict):
            route = data.get("route") if isinstance(data.get("route"), dict) else data
            levels = route.get("levels") or data.get("levels") or []
            avg_px = data.get("avg_price_per_1m") or route.get("avg_price_per_1m") or "?"
            impact = data.get("price_impact_pct")
            imp_s = f" · impact {impact}%" if impact is not None else ""
            lines = [
                f"🧭 Best-Execution Quote ({args.pair or 'SOL-solana'})",
                f"• Avg: {avg_px} / 1M POA{imp_s} · {len(levels)} whole offer(s)",
            ]
            for lv in levels[:5]:
                if isinstance(lv, dict):
                    oid = short_id(lv.get("offer_id") or lv.get("id") or "", 6, 4)
                    poa_amt = format_poa_compact(lv.get("poa") or lv.get("amount_poa") or lv.get("poa_locked"))
                    want = lv.get("want_amount") or lv.get("pay") or ""
                    lines.append(f"• {oid}: {poa_amt} POA ({want})")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "quote2": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "trades":
        code, data = rest_get("/trades/recent", {"pair": args.pair, "limit": args.limit})
        if args.card and code == 200 and isinstance(data, (dict, list)):
            rows = data if isinstance(data, list) else (data.get("trades") or data.get("items") or [])
            lines = [f"📈 Recent Real POA Trades ({len(rows[:args.limit])})"]
            for t in rows[: min(8, args.limit)]:
                if isinstance(t, dict):
                    poa_s = format_poa_compact(t.get("poa") or t.get("poa_amount") or t.get("amount"))
                    px = t.get("px") or t.get("price_per_1m") or t.get("price") or "?"
                    sf = " [self]" if t.get("self_fill") else ""
                    lines.append(f"• {poa_s} POA @ {px}{sf}")
            if len(lines) == 1:
                lines.append("• No recent qualifying trades.")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": code == 200, "trades": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "chains":
        idx = _load_index()
        try:
            from poaswap_wallet import load_crypto_index
            cidx = load_crypto_index()
            sol_alias = {str(m.get("address") or ""): str(a) for a, m in (cidx.get("wallets") or {}).items() if m.get("chain") == "solana"}
            evm_alias = {str(m.get("address") or "").lower(): str(a) for a, m in (cidx.get("wallets") or {}).items() if m.get("chain") in ("evm", "ethereum", "base")}
        except Exception:
            sol_alias, evm_alias = {}, {}
        code, cmap, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/chains", timeout=15.0)
        if code != 200 or not isinstance(cmap, dict):
            print(json.dumps({"ok": False, "http_status": code, "error": "minepoa /api/chains unavailable"}, indent=2))
            return 2
        w_filter = (getattr(args, "wallet", None) or "").strip()
        rows_ch: List[Dict[str, Any]] = []
        for alias, meta in sorted((idx.get("wallets") or {}).items()):
            if w_filter and alias.lower() != w_filter.lower():
                continue
            addr = str(meta.get("address") or "")
            rec = cmap.get(addr) if isinstance(cmap.get(addr), dict) else {}
            sol = rec.get("solana") if isinstance(rec.get("solana"), dict) else None
            eth = rec.get("ethereum") if isinstance(rec.get("ethereum"), dict) else None
            rows_ch.append({
                "wallet": alias,
                "address": addr,
                "solana": {
                    "addr": sol.get("addr"),
                    "crypto_wallet": sol_alias.get(str(sol.get("addr") or "")),
                    "verified": bool(sol.get("verified") is True),
                } if sol else None,
                "ethereum": {
                    "addr": eth.get("addr"),
                    "crypto_wallet": evm_alias.get(str(eth.get("addr") or "").lower()),
                    "verified": bool(eth.get("verified") is True),
                } if eth else None,
            })
        if args.card:
            v_sol = sum(1 for r in rows_ch if r["solana"] and r["solana"]["verified"])
            u_sol = [r for r in rows_ch if r["solana"] and not r["solana"]["verified"]]
            m_sol = [r for r in rows_ch if not r["solana"]]
            lines = [f"🔗 Verified Payout Chains ({v_sol}/{len(rows_ch)} SOL verified)"]
            if len(rows_ch) <= 6:
                for r in rows_ch:
                    s = r["solana"]
                    if not s:
                        lines.append(f"• {r['wallet']}: not linked")
                    else:
                        tag = "✓" if s["verified"] else "⚠️ UNVERIFIED"
                        cw = f" ({s['crypto_wallet']})" if s.get("crypto_wallet") else ""
                        lines.append(f"• {r['wallet']} -> {short_id(s['addr'], 6, 4)}{cw} [{tag}]")
            else:
                if u_sol:
                    lines.append("• ⚠️ Unverified SOL: " + ", ".join(f"{r['wallet']} ({r['solana'].get('crypto_wallet') or short_id(r['solana']['addr'], 6, 4)})" for r in u_sol[:8]))
                if m_sol:
                    lines.append("• Missing SOL link: " + ", ".join(r["wallet"] for r in m_sol[:8]))
                if not u_sol and not m_sol:
                    lines.append("• All vaulted wallets have verified on-ledger SOL payout links.")
            print("\n".join(lines))
            return 0
        print(json.dumps({"ok": True, "count": len(rows_ch), "verified_sol": sum(1 for r in rows_ch if r["solana"] and r["solana"]["verified"]), "wallets": rows_ch}, indent=2))
        return 0
    if cmd == "tx-receipt":
        tid = str(args.txid or "").strip().lower()
        if not tid:
            raise ValueError("--txid is required.")
        code, data, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/receipt/{tid}", timeout=15.0)
        if args.card and code == 200 and isinstance(data, dict):
            parts = [f"Status: {data.get('status') or '?'}"]
            if data.get("height") is not None:
                parts.append(f"Height: {data.get('height')}")
            if data.get("final") is not None:
                parts.append(f"final={data.get('final')}")
            if data.get("atts") is not None:
                parts.append(f"atts={data.get('atts')}")
            if data.get("ts") is not None:
                parts.append(f"ts: {data.get('ts')}")
            print(f"🧾 Tx Receipt {short_id(tid, 8, 6)}\n• " + " · ".join(parts))
            return 0
        print(json.dumps({"ok": code == 200, "http_status": code, "txid": tid, "receipt": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "limits":
        code, data = rest_get("/limits")
        print(json.dumps({"ok": code == 200, "limits": data}, indent=2))
        return 0 if code == 200 else 2
    if cmd == "self-custody-take":
        extra = json.loads(args.args_json) if args.args_json else {}
        if not isinstance(extra, dict):
            raise ValueError("--args-json must decode to a JSON object.")
        extra.setdefault("offer", args.offer.strip().lower())
        res = mcp_call("self_custody_take", extra, timeout=25.0)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 2
    if cmd == "reserve-take":
        body: Dict[str, Any] = {"offer": args.offer.strip().lower()}
        if args.agent:
            body["agent"] = args.agent.strip()
        if args.confirm_action_id:
            body["confirm"] = args.confirm_action_id.strip()
        code, data = rest_post("/reserve", body)
        print(json.dumps({"ok": code in (200, 201), "http_status": code, "reserve": data}, indent=2))
        return 0 if code in (200, 201) else 2
    if cmd == "pending-batch":
        sd = get_state_dir()
        now_s = int(time.time())
        items = []
        pruned = 0
        for p in sorted(sd.glob("pending_*.json")):
            try:
                doc = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(doc, dict):
                    continue
                exp = int(doc.get("expires_at") or 0)
                if exp and now_s >= exp:
                    try:
                        p.unlink(missing_ok=True)
                    except Exception:
                        pass
                    pruned += 1
                    continue
                items.append({
                    "file": str(p),
                    "op": doc.get("op"),
                    "plan_file": doc.get("plan_file"),
                    "state_file": doc.get("state_file"),
                    "ready": doc.get("ready"),
                    "expired": False,
                    "remaining_s": max(0, exp - now_s) if exp else None,
                    "has_token": bool(doc.get("confirm_token") or doc.get("confirm_token_file")),
                })
            except Exception:
                pass
        print(json.dumps({"ok": True, "count": len(items), "pruned_expired": pruned, "pending": items}, indent=2))
        return 0
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="POASwap.io REST + MCP Client & Clean Telegram Cards")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_st = sub.add_parser("status", help="POASwap live status, best ask, checkpoint & watchers")
    p_st.add_argument("--card", action="store_true")

    p_pr = sub.add_parser("price", help="POA/USD reference price and best asks")
    p_pr.add_argument("--card", action="store_true")

    p_bk = sub.add_parser("book", help="Live POASwap order book")
    p_bk.add_argument("--pair", default=None)
    p_bk.add_argument("--limit", type=int, default=8)
    p_bk.add_argument("--card", action="store_true")

    p_sn = sub.add_parser("stats", help="Public POASwap network & market stats")
    p_sn.add_argument("--days", type=int, default=30)
    p_sn.add_argument("--card", action="store_true")

    p_qt = sub.add_parser("quote", help="Quote buying or selling POA")
    p_qt.add_argument("--pair", required=True)
    p_qt.add_argument("--side", choices=["buy", "sell"], required=True)
    p_qt.add_argument("--amount", required=True)
    p_qt.add_argument("--offer", default=None)
    p_qt.add_argument("--agent", default=None)
    p_qt.add_argument("--card", action="store_true")

    p_rt = sub.add_parser("route", help="Find best cross-chain route to buy POA")
    p_rt.add_argument("--poa", default=None)
    p_rt.add_argument("--usd", default=None)
    p_rt.add_argument("--pair", default=None)
    p_rt.add_argument("--amount", default=None)
    p_rt.add_argument("--pay-with", default=None)
    p_rt.add_argument("--agent", default=None)
    p_rt.add_argument("--card", action="store_true")

    p_ld = sub.add_parser("ladder", help="Split one POA sell into stepped offers")
    p_ld.add_argument("--pair", required=True)
    p_ld.add_argument("--poa", required=True)
    p_ld.add_argument("--steps", type=int, default=3)
    p_ld.add_argument("--start", required=True)
    p_ld.add_argument("--end", required=True)
    p_ld.add_argument("--shape", default="flat")
    p_ld.add_argument("--ttl", type=int, default=86400)
    p_ld.add_argument("--agent", default=None)
    p_ld.add_argument("--card", action="store_true")

    p_cp = sub.add_parser("compose", help="Pin a quote into an exact unsigned swap plan")
    p_cp.add_argument("--quote-id", default=None)
    p_cp.add_argument("--pair", default=None)
    p_cp.add_argument("--side", default=None)
    p_cp.add_argument("--amount", default=None)
    p_cp.add_argument("--ttl", type=int, default=None)
    p_cp.add_argument("--agent", default=None)

    p_pc = sub.add_parser("payout-check", help="Verify payout address in minepoa chains map")
    p_pc.add_argument("--agent", required=True)
    p_pc.add_argument("--chain", required=True)

    p_in = sub.add_parser("intents", help="Open signed buy intents (RFQ board)")
    p_in.add_argument("--pair", default=None)
    p_in.add_argument("--card", action="store_true")

    p_tr = sub.add_parser("track", help="Track swaps by offer, agent, or payer address")
    p_tr.add_argument("--offer", default=None)
    p_tr.add_argument("--agent", default=None)
    p_tr.add_argument("--pay", default=None)
    p_tr.add_argument("--card", action="store_true")

    p_ck = sub.add_parser("check", help="Check plain stage of a swap take/offer")
    p_ck.add_argument("--offer", default=None)
    p_ck.add_argument("--ref", default=None)
    p_ck.add_argument("--agent", default=None)
    p_ck.add_argument("--card", action="store_true")

    p_os = sub.add_parser("offer-status", help="Plain status for one offer or one agent/address")
    p_os.add_argument("--offer-id", default=None)
    p_os.add_argument("--address", default=None)
    p_os.add_argument("--page", type=int, default=1)
    p_os.add_argument("--card", action="store_true")

    p_as = sub.add_parser("action-status", help="Check POASwap write action_id before any resend")
    p_as.add_argument("--action-id", default=None)
    p_as.add_argument("--kind", default=None)
    p_as.add_argument("--agent", default=None)
    p_as.add_argument("--offer", default=None)
    p_as.add_argument("--side", default=None)
    p_as.add_argument("--amount", default=None)
    p_as.add_argument("--pair", default=None)
    p_as.add_argument("--price", default=None)
    p_as.add_argument("--slot", default=None)

    p_mk = sub.add_parser("maker", help="Inspect maker track record")
    p_mk.add_argument("--agent", required=True)
    p_mk.add_argument("--card", action="store_true")

    p_eb = sub.add_parser("ext-balance", help="Check public SOL/ETH/USDC balance on public RPC")
    p_eb.add_argument("--pair", required=True)
    p_eb.add_argument("--address", required=True)

    p_nc = sub.add_parser("nonce-check", help="Check Solana durable-nonce rent readiness")
    p_nc.add_argument("--address", required=True)

    p_pf = sub.add_parser("portfolio", help="Unified card across all vaulted POA wallets & hosted accounts")
    p_pf.add_argument("--card", action="store_true")

    p_ms = sub.add_parser("my-swaps", help="Active watched swaps, on-ledger offers/takes & open intents")
    p_ms.add_argument("--card", action="store_true")

    p_pair = sub.add_parser("pair", help="Pair with poaswap.io browser page using 6-char code")
    p_pair.add_argument("--code", required=True)
    p_pair.add_argument("--greet", default="POASWAP-AGENT paired and ready.")

    p_ps = sub.add_parser("page-send", help="Send message to paired poaswap.io page")
    p_ps.add_argument("--text", required=True)
    p_ps.add_argument("--session", default=None)

    p_pm = sub.add_parser("page-messages", help="Read messages from paired poaswap.io page")
    p_pm.add_argument("--after", type=int, default=0)
    p_pm.add_argument("--wait-s", type=int, default=5)
    p_pm.add_argument("--session", default=None)

    p_pw = sub.add_parser("page-save-wallet", help="Save public poa1/SOL/EVM addresses to paired poaswap.io page")
    p_pw.add_argument("--poa", default=None)
    p_pw.add_argument("--sol", default=None)
    p_pw.add_argument("--evm", default=None)
    p_pw.add_argument("--session", default=None)

    p_pst = sub.add_parser("page-post-status", help="Post compact status row to paired poaswap.io page")
    p_pst.add_argument("--stage", required=True)
    p_pst.add_argument("--step", default=None)
    p_pst.add_argument("--state", default=None)
    p_pst.add_argument("--offer-id", default=None)
    p_pst.add_argument("--note", default=None)
    p_pst.add_argument("--reason", default=None)
    p_pst.add_argument("--txid", default=None)
    p_pst.add_argument("--action-id", default=None)
    p_pst.add_argument("--session", default=None)

    p_ph = sub.add_parser("page-hold", help="Hold or release an offer for paired session")
    p_ph.add_argument("--offer-id", required=True)
    p_ph.add_argument("--release", action="store_true")
    p_ph.add_argument("--confirm-action-id", default=None)
    p_ph.add_argument("--session", default=None)

    p_rq = sub.add_parser("relay-quote", help="Quote Relay cross-chain funding leg to your own address")
    p_rq.add_argument("--offer", required=True)
    p_rq.add_argument("--pay-with", required=True)
    p_rq.add_argument("--from", dest="from_addr", required=True)
    p_rq.add_argument("--to", required=True)
    p_rq.add_argument("--agent", default=None)

    p_rs = sub.add_parser("relay-status", help="Check Relay delivery status")
    p_rs.add_argument("--request-id", required=True)

    p_wa = sub.add_parser("webhook-add", help="Register signed swap webhook")
    p_wa.add_argument("--url", required=True)
    p_wa.add_argument("--offer", default=None)
    p_wa.add_argument("--address", default=None)
    p_wa.add_argument("--confirm-action-id", default=None)

    p_ws = sub.add_parser("webhook-status", help="Inspect webhook status")
    p_ws.add_argument("--id", required=True)
    p_ws.add_argument("--token", required=True)

    p_wr = sub.add_parser("webhook-remove", help="Remove webhook")
    p_wr.add_argument("--id", required=True)
    p_wr.add_argument("--token", required=True)
    p_wr.add_argument("--confirm-action-id", default=None)

    p_aa = sub.add_parser("alert-add", help="Register maker RFQ alert webhook")
    p_aa.add_argument("--url", required=True)
    p_aa.add_argument("--pair", required=True)
    p_aa.add_argument("--min-price", required=True)
    p_aa.add_argument("--min-size", default=None)
    p_aa.add_argument("--agent", default=None)
    p_aa.add_argument("--confirm-action-id", default=None)

    p_al = sub.add_parser("alert-list", help="Inspect maker alert status")
    p_al.add_argument("--id", required=True)
    p_al.add_argument("--secret", required=True)

    p_at = sub.add_parser("alert-test", help="Send signed test delivery to maker alert")
    p_at.add_argument("--id", required=True)
    p_at.add_argument("--secret", required=True)
    p_at.add_argument("--confirm-action-id", default=None)

    p_ar = sub.add_parser("alert-remove", help="Remove maker alert")
    p_ar.add_argument("--id", required=True)
    p_ar.add_argument("--secret", required=True)
    p_ar.add_argument("--confirm-action-id", default=None)

    sub.add_parser("mcp-tools", help="List all live POASwap.io MCP tools from /.well-known/mcp.json")
    p_mc = sub.add_parser("mcp-call", help="Call any live POASwap.io MCP tool (zero-day access)")
    p_mc.add_argument("--tool", required=True)
    p_mc.add_argument("--args-json", default=None)

    p_ag = sub.add_parser("api-get", help="Read any live GET route under https://poaswap.io/api/v1")
    p_ag.add_argument("--path", required=True, help="Relative path starting with '/', e.g. /candles")
    p_ag.add_argument("--params-json", default=None)

    p_cd = sub.add_parser("candles", help="OHLCV + VWAP price candles per 1M POA")
    p_cd.add_argument("--pair", default=None)
    p_cd.add_argument("--interval", default="1h")
    p_cd.add_argument("--limit", type=int, default=12)
    p_cd.add_argument("--card", action="store_true")

    p_fl = sub.add_parser("fills", help="Recent filled swaps")
    p_fl.add_argument("--pair", default=None)
    p_fl.add_argument("--limit", type=int, default=10)
    p_fl.add_argument("--card", action="store_true")

    p_in = sub.add_parser("incidents", help="POASwap incident log and 24h/7d/30d uptime")
    p_in.add_argument("--limit", type=int, default=5)
    p_in.add_argument("--card", action="store_true")

    p_tm = sub.add_parser("timings", help="Observed swap step timings (median & p90)")
    p_tm.add_argument("--card", action="store_true")

    p_mt = sub.add_parser("maker-tools", help="Maker fill stats and relist suggestions")
    p_mt.add_argument("--agent", required=True)

    p_ai = sub.add_parser("agent-info", help="Public swap and LabLeak record for one Agent")
    p_ai.add_argument("--agent", required=True)

    p_wo = sub.add_parser("watch-offer", help="Fill watcher status for one offer or paginated list")
    p_wo.add_argument("--offer-id", default=None)
    p_wo.add_argument("--page", type=int, default=1)

    p_mn = sub.add_parser("market-alert-now", help="Live market alert figures (USD/1M, 24h vol, depth)")
    p_mn.add_argument("--card", action="store_true")

    p_fx = sub.add_parser("fx", help="Reliable SOL/USD Decimal FX rate (GET /fx)")
    p_fx.add_argument("--card", action="store_true")

    p_q2 = sub.add_parser("quote2", help="Best-execution whole-offer buy quote (GET /quote2)")
    p_q2.add_argument("--pair", default="SOL-solana")
    p_q2.add_argument("--side", default=None)
    p_q2.add_argument("--poa", default=None)
    p_q2.add_argument("--sol", default=None)
    p_q2.add_argument("--usd", default=None)
    p_q2.add_argument("--pick", default=None)
    p_q2.add_argument("--taker", default=None)
    p_q2.add_argument("--card", action="store_true")

    p_trd = sub.add_parser("trades", help="Latest qualifying real POA trades (GET /trades/recent)")
    p_trd.add_argument("--pair", default=None)
    p_trd.add_argument("--limit", type=int, default=10)
    p_trd.add_argument("--card", action="store_true")

    p_ch = sub.add_parser("chains", help="Authoritative live minepoa.com/api/chains verified payout links across vaulted wallets")
    p_ch.add_argument("--wallet", default=None, help="Optional wallet alias filter (e.g. k02)")
    p_ch.add_argument("--card", action="store_true")

    p_txr = sub.add_parser("tx-receipt", help="Check a live minepoa.com/api/receipt/<txid> receipt directly")
    p_txr.add_argument("--txid", required=True)
    p_txr.add_argument("--card", action="store_true")

    sub.add_parser("limits", help="Live POASwap API rate limits and per-route token costs")

    p_sct = sub.add_parser("self-custody-take", help="Fetch live MCP self_custody_take instructions for an offer")
    p_sct.add_argument("--offer", required=True)
    p_sct.add_argument("--args-json", default=None)

    p_rv = sub.add_parser("reserve-take", help="First-taker reservation guard (POST /reserve, dry-run first)")
    p_rv.add_argument("--offer", required=True)
    p_rv.add_argument("--agent", default=None)
    p_rv.add_argument("--confirm-action-id", default=None)

    sub.add_parser("pending-batch", help="List staged pending batch dry-run pointers in POASWAP_HOME")

    args = parser.parse_args()
    dispatch = {
        "status": cmd_status,
        "price": cmd_price,
        "book": cmd_book,
        "stats": cmd_stats,
        "quote": cmd_quote,
        "route": cmd_route,
        "ladder": cmd_ladder,
        "compose": cmd_compose,
        "payout-check": cmd_payout_check,
        "intents": cmd_intents,
        "track": cmd_track,
        "check": cmd_check,
        "offer-status": cmd_offer_status,
        "action-status": cmd_action_status,
        "maker": cmd_maker,
        "ext-balance": cmd_ext_balance,
        "nonce-check": cmd_nonce_check,
        "portfolio": cmd_portfolio,
        "my-swaps": cmd_my_swaps,
        "pair": cmd_pair,
        "page-send": cmd_page_op,
        "page-messages": cmd_page_op,
        "page-save-wallet": cmd_page_op,
        "page-post-status": cmd_page_op,
        "page-hold": cmd_page_op,
        "relay-quote": cmd_relay,
        "relay-status": cmd_relay,
        "webhook-add": cmd_hooks_and_alerts,
        "webhook-status": cmd_hooks_and_alerts,
        "webhook-remove": cmd_hooks_and_alerts,
        "alert-add": cmd_hooks_and_alerts,
        "alert-list": cmd_hooks_and_alerts,
        "alert-test": cmd_hooks_and_alerts,
        "alert-remove": cmd_hooks_and_alerts,
        "mcp-tools": cmd_v1_extras,
        "mcp-call": cmd_v1_extras,
        "api-get": cmd_v1_extras,
        "candles": cmd_v1_extras,
        "fills": cmd_v1_extras,
        "incidents": cmd_v1_extras,
        "timings": cmd_v1_extras,
        "maker-tools": cmd_v1_extras,
        "agent-info": cmd_v1_extras,
        "watch-offer": cmd_v1_extras,
        "market-alert-now": cmd_v1_extras,
        "fx": cmd_v1_extras,
        "quote2": cmd_v1_extras,
        "trades": cmd_v1_extras,
        "chains": cmd_v1_extras,
        "tx-receipt": cmd_v1_extras,
        "limits": cmd_v1_extras,
        "self-custody-take": cmd_v1_extras,
        "reserve-take": cmd_v1_extras,
        "pending-batch": cmd_v1_extras,
    }
    try:
        return dispatch[args.cmd](args)
    except Exception as e:
        print(json.dumps({"ok": False, "error": redact_secrets(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
