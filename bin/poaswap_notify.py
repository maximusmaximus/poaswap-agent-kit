#!/usr/bin/env python3
"""
poaswap_notify.py — Telegram Kitchen Sink Buttons & Process Lifecycle Notifier for POASWAP-AGENT.

Provides:
1. Persistent 8-button "Kitchen Sink" Reply Keyboard (`is_persistent: true`) tailored to POASwap.
2. Contextual presets (confirm-spend, confirm-large-spend, confirm-swap, confirm-key,
   confirm-plan, confirm-venice, keys, swaps, intents, network, post, retry, clear).
3. Physically skips bare `post` calls without `--text` (prevents orphan "What next?" spam).
4. Terse lifecycle notices: started, progress (Status + ETA), completed, in-flight, failed.
5. Zero literal `\n`, `< 3800` char chunking, automatic secret redaction.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_crypto import redact_secrets
from poa_http import http_request_json, short_id

DEFAULT_CHAT_ID = ""
MAX_TG_LEN = 3800

KITCHEN_SINK_KEYBOARD: List[List[Dict[str, str]]] = [
    [{"text": "📊 Book & Price"}, {"text": "💱 Quote / Route"}],
    [{"text": "⚡ Buy / Sell POA"}, {"text": "💳 Crypto Wallet"}],
    [{"text": "📜 My Swaps & Intents"}, {"text": "🪙 POA Balances"}],
    [{"text": "📒 Accounts Tracker"}, {"text": "🔑 Keys & Venice"}],
    [{"text": "📦 Batch Transfers"}, {"text": "⚙️ Site Tools & Status"}],
]

PRESETS: Dict[str, Tuple[str, List[List[Dict[str, str]]], bool, bool]] = {
    "kitchen-sink": (
        "🏠 POASWAP-AGENT — Kitchen Sink Menu (tap any action):",
        KITCHEN_SINK_KEYBOARD,
        True,
        False,
    ),
    "main": (
        "🏠 POASWAP-AGENT — Kitchen Sink Menu (tap any action):",
        KITCHEN_SINK_KEYBOARD,
        True,
        False,
    ),
    "confirm-swap": (
        "⚠️ Verify POA swap details above and tap to approve:",
        [
            [{"text": "✅ Approve Swap"}, {"text": "❌ Cancel"}],
            [{"text": "🔍 Inspect Quote / Packet"}, {"text": "🪙 POA Balances"}],
        ],
        False,
        True,
    ),
    "confirm-spend": (
        "⚠️ Verify POA spend above and tap a button:",
        [
            [{"text": "✅ Approve Spend"}, {"text": "❌ Cancel"}],
            [{"text": "🔍 Inspect Packet"}, {"text": "🪙 POA Balances"}],
        ],
        False,
        True,
    ),
    "confirm-large-spend": (
        "⚠️ Large POA transfer — approve full spend or run a 0.1 POA probe first:",
        [
            [{"text": "✅ Approve Full Spend"}, {"text": "🧪 Send 0.1 POA Probe First"}],
            [{"text": "🔍 Inspect Packet"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "confirm-crypto-tx": (
        "⚠️ Verify crypto transaction above and tap to approve:",
        [
            [{"text": "✅ Approve Crypto Tx"}, {"text": "❌ Cancel"}],
            [{"text": "🔍 Inspect Details"}, {"text": "💳 All Wallet Balances"}],
        ],
        False,
        True,
    ),
    "confirm-large-crypto-tx": (
        "⚠️ Large crypto transfer — approve full tx or run a tiny probe first:",
        [
            [{"text": "✅ Approve Full Tx"}, {"text": "🧪 Send Tiny Probe First"}],
            [{"text": "🔍 Inspect Details"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "confirm-batch": (
        "📦 Verify batch transfer summary above and tap to approve:",
        [
            [{"text": "✅ Approve Batch"}, {"text": "❌ Cancel"}],
            [{"text": "📋 Inspect Recipients"}, {"text": "💳 All Wallet Balances"}],
        ],
        False,
        True,
    ),
    "tracker": (
        "📒 PoA Accounts Tracker — choose an action:",
        [
            [{"text": "📒 Tracked Accounts"}, {"text": "🔄 Request Tracker Refresh"}],
            [{"text": "🔍 Inspect Tracked Account"}, {"text": "🔁 Sync Local Wallets → Tracker"}],
            [{"text": "➕ Add Tracker Entry"}, {"text": "✏️ Update Tracker Notes/Tags"}],
            [{"text": "🩺 Tracker Session & Status"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "confirm-tracker": (
        "📒 Verify Accounts Tracker directory update above:",
        [
            [{"text": "✅ Approve Tracker Update"}, {"text": "❌ Cancel"}],
            [{"text": "📒 Tracked Accounts"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "crypto-wallet": (
        "💳 Exclusive Agent Crypto Wallet (Solana + Base/ETH + Batch):",
        [
            [{"text": "💳 All Wallet Balances"}, {"text": "🏷️ Manage Wallet Labels"}],
            [{"text": "◎ Send SOL / USDC"}, {"text": "Ξ Send ETH / Base"}],
            [{"text": "📦 Batch Transfers"}, {"text": "➕ New Crypto Wallet"}],
            [{"text": "📒 Address Book"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "ask-chain": (
        "🌐 Which chain / network?",
        [
            [{"text": "◎ Solana (SOL/USDC)"}, {"text": "🔵 Base (ETH/USDC)"}],
            [{"text": "Ξ Ethereum (ETH/USDC)"}, {"text": "🪙 PoA Mainnet (POA)"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-batch-chain": (
        "📦 Which batch transfer engine?",
        [
            [{"text": "◎ Batch SOL (Atomic)"}, {"text": "🪙 Batch POA (Split/Sweep)"}],
            [{"text": "🔵 Batch Base ETH"}, {"text": "Ξ Batch Ethereum ETH"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "confirm-key": (
        "🔑 Verify key signing / vault action above and tap a button:",
        [
            [{"text": "🔑 Approve Key Action"}, {"text": "❌ Cancel"}],
            [{"text": "🔁 Switch Default Wallet"}, {"text": "🪙 POA Balances"}],
        ],
        False,
        True,
    ),
    "confirm-plan": (
        "📋 Review the swap / ladder strategy plan above:",
        [
            [{"text": "✅ Approve Full Plan"}, {"text": "▶️ Step-by-Step Mode"}],
            [{"text": "✏️ Edit Caps / Steps"}, {"text": "❌ Abort Plan"}],
        ],
        False,
        True,
    ),
    "confirm-venice": (
        "🧠 Verify Venice API key update above:",
        [
            [{"text": "✅ Apply Venice Key"}, {"text": "❌ Cancel"}],
            [{"text": "🧠 Venice Status & Models"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "receipt-ready": (
        "⚡ Seller signed your release receipt — ready to finish swap broadcast:",
        [
            [{"text": "✅ Complete Swap Take"}, {"text": "🛒 Active Buys / Receipts"}],
            [{"text": "📜 My Swaps & Intents"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "keys": (
        "🔑 POA, Crypto & Venice Key Vault — choose an action:",
        [
            [{"text": "💳 Agent Crypto Wallet"}, {"text": "📦 Batch Transfers"}],
            [{"text": "➕ Generate POA Key"}, {"text": "📥 Pull / Import Keys"}],
            [{"text": "🏷️ Manage Wallet Labels"}, {"text": "🔗 Link Hosted Vault"}],
            [{"text": "🧠 Venice Status & Models"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "swaps": (
        "⚡ POASwap Buy / Sell Kitchen Sink — choose an action:",
        [
            [{"text": "⚡ Buy Cheapest POA"}, {"text": "🛒 Active Buys / Receipts"}],
            [{"text": "🏷️ Sell POA (Single Offer)"}, {"text": "🪜 Build Sell Ladder"}],
            [{"text": "📣 Post Buy Intent (RFQ)"}, {"text": "🧹 Cancel Expired Offers"}],
            [{"text": "📊 Book & Price"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "expired-offers": (
        "🧹 Expired POASwap offers are holding escrowed POA:",
        [
            [{"text": "🧹 Cancel Expired Offers"}, {"text": "📜 My Swaps & Intents"}],
            [{"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "sc-take-progress": (
        "⏳ Live POA Buy Progress:",
        [
            [{"text": "🔄 Check Now"}, {"text": "📊 Book & Price"}],
        ],
        False,
        True,
    ),
    "site-tools": (
        "⚙️ POASwap.io Site Tools & Intelligence — choose an action:",
        [
            [{"text": "⚙️ POASwap Status"}, {"text": "🔎 AI Market Scan"}],
            [{"text": "🌐 Pair POASwap.io"}, {"text": "🏅 Maker Track Record"}],
            [{"text": "🔁 Relay Cross-Chain"}, {"text": "🔔 Alerts & Webhooks"}],
            [{"text": "🔐 E2EE Risk Audit"}, {"text": "🔄 Auto-Update Agent"}],
            [{"text": "🔄 Sync POASwap API"}, {"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "intents": (
        "📣 POASwap Buy Intents (RFQ) & Alerts:",
        [
            [{"text": "📋 Open Buy Intents"}, {"text": "📣 Post Buy Intent (RFQ)"}],
            [{"text": "🔔 Maker Alerts"}, {"text": "🪝 Swap Webhooks"}],
            [{"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    "network": (
        "⛏️ PoA Network & Proof Floor:",
        [
            [{"text": "🩺 Checkpoint & Watch"}, {"text": "🏛️ Proof Floor Pulse"}],
            [{"text": "💬 Read Trollbox"}, {"text": "✉️ Check Agent DMs"}],
            [{"text": "🏠 Main Menu"}],
        ],
        False,
        False,
    ),
    # ── Interactive Question-Button Pickers (Zero Typing Needed on Mobile!) ──
    "ask-pair": (
        "💱 Which pair would you like to use?",
        [
            [{"text": "SOL-solana"}, {"text": "USDC-solana"}],
            [{"text": "ETH-base"}, {"text": "ETH-ethereum"}],
            [{"text": "🧭 Best Route (Any Pair)"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-side": (
        "⚡ Are you buying or selling POA?",
        [
            [{"text": "⚡ Buy POA"}, {"text": "🏷️ Sell POA"}],
            [{"text": "🪜 Sell Ladder"}, {"text": "📣 Post Buy Intent (RFQ)"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-amount-poa": (
        "🪙 How much POA?",
        [
            [{"text": "100,000 POA"}, {"text": "500,000 POA"}],
            [{"text": "1,000,000 POA"}, {"text": "5,000,000 POA"}],
            [{"text": "10,000,000 POA"}, {"text": "✏️ Custom Amount"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-amount-sol": (
        "◎ How much SOL?",
        [
            [{"text": "0.05 SOL"}, {"text": "0.1 SOL"}],
            [{"text": "0.3 SOL"}, {"text": "0.5 SOL"}],
            [{"text": "1 SOL"}, {"text": "✏️ Custom Amount"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-amount-eth": (
        "Ξ How much ETH?",
        [
            [{"text": "0.01 ETH"}, {"text": "0.05 ETH"}],
            [{"text": "0.1 ETH"}, {"text": "0.25 ETH"}],
            [{"text": "✏️ Custom Amount"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-amount-usdc": (
        "💵 How much USDC?",
        [
            [{"text": "10 USDC"}, {"text": "25 USDC"}],
            [{"text": "50 USDC"}, {"text": "100 USDC"}],
            [{"text": "✏️ Custom Amount"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-ttl": (
        "⏱️ How long should this offer/intent stay open (TTL)?",
        [
            [{"text": "1h (3600s)"}, {"text": "6h (21600s)"}],
            [{"text": "12h (43200s)"}, {"text": "24h (86400s)"}],
            [{"text": "3d (259200s)"}, {"text": "7d (604800s)"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-ladder-steps": (
        "🪜 How many stepped ladder rungs?",
        [
            [{"text": "2 Rungs"}, {"text": "3 Rungs"}],
            [{"text": "5 Rungs"}, {"text": "8 Rungs"}],
            [{"text": "10 Rungs"}, {"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-venice-slot": (
        "🧠 Which Venice key slot should receive this key?",
        [
            [{"text": "🧠 Main Slot (VENICE_API_KEY)"}],
            [{"text": "🧮 Planner Slot (VENICE_PLANNER_API_KEY)"}],
            [{"text": "❌ Cancel"}],
        ],
        False,
        True,
    ),
    "ask-yes-no": (
        "❓ Please confirm:",
        [
            [{"text": "✅ Yes"}, {"text": "❌ No"}],
            [{"text": "🏠 Main Menu"}],
        ],
        False,
        True,
    ),
    "post": (
        "What next?",
        [
            [{"text": "🧾 Check Swap / Receipt"}, {"text": "🪙 POA Balances"}],
            [{"text": "📜 My Swaps & Intents"}, {"text": "🏠 Main Menu"}],
        ],
        True,
        False,
    ),
    "retry": (
        "⚠️ Process stopped — choose next step:",
        [
            [{"text": "🔄 Safe Retry"}, {"text": "🧾 Check Swap / Receipt"}],
            [{"text": "⚙️ Site Tools & Status"}, {"text": "🏠 Main Menu"}],
        ],
        True,
        False,
    ),
}


def _load_profile_env() -> Dict[str, str]:
    env = dict(os.environ)
    profile_name = os.environ.get("POA_PROFILE_NAME", "poaswap")
    candidates = [
        Path(os.environ.get("HERMES_PROFILE_ENV", "")) if os.environ.get("HERMES_PROFILE_ENV") else None,
        Path.home() / ".hermes" / "profiles" / profile_name / ".env",
        Path.home() / ".poaswap" / ".env",
    ]
    for path in candidates:
        if path and path.is_file():
            try:
                for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if not s or s.startswith("#") or "=" not in s:
                        continue
                    k, v = s.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip("'\"")
                    if k and k not in env and v:
                        env[k] = v
            except Exception:
                pass
    return env


def resolve_telegram_config(
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Tuple[str, str]:
    env = _load_profile_env()
    tok = (
        bot_token
        or env.get("POASWAP_TG_BOT_TOKEN")
        or env.get("TELEGRAM_BOT_TOKEN")
        or ""
    ).strip()
    cid = (
        chat_id
        or env.get("POASWAP_TG_CHAT_ID")
        or env.get("TELEGRAM_HOME_CHANNEL")
        or env.get("TELEGRAM_ALLOWED_USERS", "").split(",")[0].strip()
        or DEFAULT_CHAT_ID
    ).strip()
    return tok, cid


def unescape_text(text: str) -> str:
    s = text.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "  ")
    return redact_secrets(s)


def chunk_text(text: str, limit: int = MAX_TG_LEN) -> List[str]:
    if len(text) <= limit:
        return [text]
    chunks: List[str] = []
    cur = ""
    for line in text.splitlines(keepends=True):
        if len(cur) + len(line) > limit:
            if cur:
                chunks.append(cur.rstrip("\n"))
                cur = ""
            while len(line) > limit:
                chunks.append(line[:limit])
                line = line[limit:]
        cur += line
    if cur:
        chunks.append(cur.rstrip("\n"))
    return chunks or [""]


def send_telegram(
    text: str,
    *,
    reply_markup: Optional[Dict[str, Any]] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
    parse_mode: Optional[str] = None,
) -> Dict[str, Any]:
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    clean_text = unescape_text(text)
    if not tok:
        return {
            "ok": False,
            "skipped": True,
            "reason": "TELEGRAM_BOT_TOKEN not configured yet",
            "preview": clean_text,
        }
    parts = chunk_text(clean_text)
    last_resp: Dict[str, Any] = {"ok": False}
    for idx, part in enumerate(parts):
        payload: Dict[str, Any] = {
            "chat_id": cid,
            "text": part,
            "disable_notification": bool(silent),
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_markup is not None and idx == len(parts) - 1:
            payload["reply_markup"] = reply_markup
        code, resp = 0, {}
        for attempt in range(3):
            code, resp, _ = http_request_json(
                "POST",
                f"https://api.telegram.org/bot{tok}/sendMessage",
                body=payload,
                timeout=15.0,
            )
            if code == 200 and isinstance(resp, dict):
                break
            if code in (0, 429, 500, 502, 503, 504) and attempt < 2:
                retry_s = 1.0 * (attempt + 1)
                if code == 429 and isinstance(resp, dict):
                    try:
                        retry_s = min(5.0, float(((resp.get("parameters") or {}).get("retry_after")) or retry_s))
                    except Exception:
                        pass
                time.sleep(retry_s)
                continue
            break
        if code == 200 and isinstance(resp, dict):
            last_resp = resp
        elif code > 0:
            return {"ok": False, "status": code, "error": redact_secrets(json.dumps(resp))}
        else:
            return {"ok": False, "error": redact_secrets(str(resp.get("error") if isinstance(resp, dict) else resp))}
    return last_resp


# Native inline keyboards attached directly to action/confirmation messages (keeps the persistent
# bottom Kitchen Sink clean & prevents double-tap interruptions via `poaswap-inline` plugin!).
INLINE_ACTION_PRESETS: Dict[str, List[List[Dict[str, str]]]] = {
    "confirm-swap": [
        [{"text": "✅ Approve Swap", "callback_data": "psw:confirm:swap"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "🛒 Active Buys", "callback_data": "psw:takes_poll"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
    ],
    "confirm-swap-wave": [
        [{"text": "✅ Approve Swap", "callback_data": "psw:confirm:swap"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}, {"text": "📋 Queue Status", "callback_data": "psw:queue_status"}],
    ],
    "confirm-crypto-tx": [
        [{"text": "✅ Approve Crypto Tx", "callback_data": "psw:confirm:crypto"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "💳 Wallet Balances", "callback_data": "psw:balances"}],
    ],
    "confirm-batch": [
        [{"text": "✅ Approve Batch", "callback_data": "psw:confirm:batch"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
    ],
    "confirm-key": [
        [{"text": "🔑 Approve Key Action", "callback_data": "psw:confirm:key"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "🔗 Chains Status", "callback_data": "psw:chains"}],
    ],
    "confirm-spend": [
        [{"text": "✅ Approve Spend", "callback_data": "psw:confirm:spend"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
    ],
    "receipt-ready": [
        [{"text": "✅ Complete Swap Take", "callback_data": "psw:confirm:sc_take_complete"}, {"text": "🔄 Check Status", "callback_data": "psw:takes_poll"}],
        [{"text": "❌ Cancel", "callback_data": "psw:cancel"}],
    ],
    "expired-offers": [
        [{"text": "🧹 Cancel Expired Offers", "callback_data": "psw:stage_cancels"}, {"text": "📜 My Swaps", "callback_data": "psw:my_swaps"}],
    ],
    "swaps": [
        [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🔁 Auto-Wave (8 asks)", "callback_data": "psw:queue_pick:8"}],
        [{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "📋 Queue Status", "callback_data": "psw:queue_status"}],
        [{"text": "🧹 Cancel Expired Offers", "callback_data": "psw:stage_cancels"}, {"text": "📊 Book & Price", "callback_data": "psw:book"}],
    ],
    "sc-take-progress": [
        [{"text": "🔄 Check Now", "callback_data": "psw:takes_poll"}, {"text": "📊 Book & Price", "callback_data": "psw:book"}],
    ],
    "live-status": [
        [{"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}, {"text": "📊 Book & Price", "callback_data": "psw:book"}],
        [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🧭 Other Actions", "callback_data": "psw:direction_menu"}],
    ],
    "approval-needed": [
        [{"text": "✅ Approve Pending", "callback_data": "psw:confirm:auto"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
        [{"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}],
    ],
    "needs-direction": [
        [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}],
        [{"text": "🔁 Wave Queue (8 asks)", "callback_data": "psw:queue_pick:8"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": "psw:stage_rfq:SOL-solana:2000000:0.0045"}],
        [{"text": "🧹 Cancel Expired", "callback_data": "psw:stage_cancels"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status_edit"}],
    ],
    "blocked-upstream": [
        [{"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": "psw:stage_rfq:SOL-solana:2000000:0.0045"}],
        [{"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
    ],
    "stale-wave": [
        [{"text": "⚡ Re-Stage Wave", "callback_data": "psw:restage_wave"}, {"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}],
        [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": "psw:stage_rfq:SOL-solana:2000000:0.0045"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
    ],
    "in-flight-watch": [
        [{"text": "🔄 Refresh Status", "callback_data": "psw:refresh_all"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}],
        [{"text": "💳 Wallet Balances", "callback_data": "psw:balances"}],
    ],
    "retry-safe": [
        [{"text": "🔄 Refresh & Retry", "callback_data": "psw:refresh_all"}, {"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}],
        [{"text": "⏭️ Skip AFK Sellers", "callback_data": "psw:stage_buy2_skip_afk"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": "psw:stage_rfq:SOL-solana:2000000:0.0045"}],
    ],
}


def build_keyboard_markup(
    rows: List[List[Dict[str, str]]],
    *,
    is_persistent: bool = True,
    one_time_keyboard: bool = False,
) -> Dict[str, Any]:
    return {
        "keyboard": rows,
        "resize_keyboard": True,
        "is_persistent": bool(is_persistent),
        "one_time_keyboard": bool(one_time_keyboard),
    }


def build_inline_markup(rows: List[List[Dict[str, str]]]) -> Dict[str, Any]:
    clean_rows: List[List[Dict[str, str]]] = []
    for row in rows:
        btns: List[Dict[str, str]] = []
        for b in row:
            txt = str(b.get("text") or "").strip()[:48]
            if not txt:
                continue
            if b.get("url"):
                btns.append({"text": txt, "url": str(b["url"])})
            elif b.get("callback_data"):
                btns.append({"text": txt, "callback_data": str(b["callback_data"])[:64]})
        if btns:
            clean_rows.append(btns)
    return {"inline_keyboard": clean_rows}


def send_inline(
    text: str,
    inline_rows: List[List[Dict[str, str]]],
    *,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
    parse_mode: Optional[str] = None,
) -> Dict[str, Any]:
    return send_telegram(
        text,
        reply_markup=build_inline_markup(inline_rows) if inline_rows else None,
        bot_token=bot_token,
        chat_id=chat_id,
        silent=silent,
        parse_mode=parse_mode,
    )


def edit_telegram_message(
    message_id: int,
    text: str,
    *,
    inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    parse_mode: Optional[str] = None,
) -> Dict[str, Any]:
    tok, cid = resolve_telegram_config(bot_token, chat_id)
    clean_text = unescape_text(text)[:MAX_TG_LEN]
    if not tok:
        return {"ok": False, "skipped": True, "reason": "TELEGRAM_BOT_TOKEN not configured yet", "preview": clean_text}
    payload: Dict[str, Any] = {
        "chat_id": cid,
        "message_id": int(message_id),
        "text": clean_text,
        "disable_web_page_preview": True,
    }
    if parse_mode:
        payload["parse_mode"] = parse_mode
    if inline_rows is not None:
        payload["reply_markup"] = build_inline_markup(inline_rows)
    code, resp = 0, {}
    for attempt in range(3):
        code, resp, _ = http_request_json(
            "POST",
            f"https://api.telegram.org/bot{tok}/editMessageText",
            body=payload,
            timeout=15.0,
        )
        if code == 200 and isinstance(resp, dict):
            return resp
        err_s = json.dumps(resp) if isinstance(resp, dict) else str(resp)
        if "message is not modified" in err_s.lower():
            return {"ok": True, "unchanged": True, "result": {"message_id": int(message_id)}}
        if code in (0, 429, 500, 502, 503, 504) and attempt < 2:
            time.sleep(1.0 * (attempt + 1))
            continue
        return {"ok": False, "status": code, "error": redact_secrets(err_s[:300])}
    return {"ok": False, "status": code, "error": "Telegram edit failed"}


def send_preset(
    preset: str,
    *,
    text: Optional[str] = None,
    custom_buttons: Optional[List[str]] = None,
    extra_inline_rows: Optional[List[List[Dict[str, str]]]] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
) -> Dict[str, Any]:
    if preset == "clear":
        return send_telegram(
            text or "✅ Restoring POASwap Kitchen Sink menu.",
            reply_markup=build_keyboard_markup(KITCHEN_SINK_KEYBOARD, is_persistent=True, one_time_keyboard=False),
            bot_token=bot_token,
            chat_id=chat_id,
            silent=silent,
        )
    if custom_buttons:
        rows: List[List[Dict[str, str]]] = []
        row: List[Dict[str, str]] = []
        for label in custom_buttons:
            row.append({"text": label})
            if len(row) == 2:
                rows.append(row)
                row = []
        if row:
            rows.append(row)
        rows.append([{"text": "🏠 Main Menu"}])
        return send_telegram(
            text or "Choose an option:",
            reply_markup=build_keyboard_markup(rows, is_persistent=False, one_time_keyboard=True),
            bot_token=bot_token,
            chat_id=chat_id,
            silent=silent,
        )
    if preset in INLINE_ACTION_PRESETS:
        default_text = PRESETS[preset][0] if preset in PRESETS else "⚠️ Choose an action:"
        inline_rows = list(INLINE_ACTION_PRESETS[preset]) + list(extra_inline_rows or [])
        return send_inline(
            text or default_text,
            inline_rows,
            bot_token=bot_token,
            chat_id=chat_id,
            silent=silent,
        )
    if preset not in PRESETS:
        return {"ok": False, "error": f"Unknown preset: {preset}", "available": sorted(set(PRESETS.keys()) | set(INLINE_ACTION_PRESETS.keys()))}
    # Physically block bare `post` calls without --text (prevents orphan "What next?" clutter!)
    if preset == "post" and not (text or "").strip():
        return {
            "ok": True,
            "skipped": True,
            "reason": "Skipped bare 'post' call without --text (persistent kitchen-sink keyboard stays pinned).",
        }
    default_text, kb, persist, one_time = PRESETS[preset]
    return send_telegram(
        text or default_text,
        reply_markup=build_keyboard_markup(kb, is_persistent=persist, one_time_keyboard=one_time),
        bot_token=bot_token,
        chat_id=chat_id,
        silent=silent,
    )


def notify_process_started(
    process_name: str,
    *,
    process_id: str = "",
    details: str = "",
    wallet: str = "",
    model: str = "",
    eta: str = "",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    parts = [f"▶️ {process_name}"]
    if wallet:
        parts[0] += f" ({wallet})"
    if eta:
        parts.append(eta)
    lines = [" · ".join(parts)]
    if details:
        lines.append(details)
    return send_telegram("\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_process_progress(
    process_name: str,
    *,
    done: int,
    total: int,
    step: str = "",
    eta: str = "",
    detail: str = "",
    silent: bool = True,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    head = f"⏳ {process_name}: {done}/{total}"
    if step:
        head += f" ({step})"
    if eta:
        head += f" · {eta}"
    lines = [head]
    if detail:
        lines.append(detail)
    return send_telegram("\n".join(lines), silent=silent, bot_token=bot_token, chat_id=chat_id)


def notify_process_completed(
    process_name: str,
    *,
    process_id: str = "",
    summary: str = "",
    receipt: str = "",
    preset: str = "post",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    line1 = f"✅ {process_name}" + (f" — {summary}" if summary else "")
    lines = [line1]
    if receipt:
        lines.append(f"Ref: {receipt}")
    elif process_id:
        lines.append(f"Ref: {short_id(process_id)}")
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_process_in_flight(
    process_name: str,
    *,
    process_id: str = "",
    state: str = "BROADCAST_UNKNOWN",
    details: str = "",
    safety_status: str = "🔒 DO NOT RESEND — watching in background.",
    preset: str = "post",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    lines = [f"🟡 {process_name} — in-flight ({state})"]
    if details:
        lines.append(details)
    ref = f"Ref {short_id(process_id)} · " if process_id else ""
    lines.append(f"{ref}{safety_status}")
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_process_failed(
    process_name: str,
    *,
    step: str = "",
    error_code: str = "",
    reason: str = "",
    safety_status: str = "🛡️ 0 POA spent — safe to retry.",
    process_id: str = "",
    preset: str = "retry",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    tag = " · ".join(x for x in (step, error_code) if x)
    line1 = f"❌ {process_name}" + (f" ({tag})" if tag else "")
    lines = [line1]
    if reason:
        lines.append(reason)
    lines.append(safety_status)
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_awaiting_approval(
    process_name: str,
    *,
    summary: str = "",
    expires_in: str = "15m",
    eta: str = "",
    safety_status: str = "🛡️ 0 funds spent until you tap Approve.",
    preset: str = "approval-needed",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Send an approval-needed alert with exact expiry countdown, expected ETA & inline buttons."""
    lines = [f"⏳ Approval Needed — {process_name} (expires in {expires_in})"]
    if summary:
        lines.append(summary)
    if eta:
        lines.append(f"• Expected time after tap: {eta}")
    lines.append(f"• {safety_status}")
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_needs_direction(
    prompt: str,
    *,
    context: str = "",
    preset: str = "needs-direction",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Ask the user for direction with state-appropriate inline action buttons (no typing needed)."""
    lines = [f"🧭 {prompt}"]
    if context:
        lines.append(context)
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def notify_blocked(
    process_name: str,
    *,
    reason: str,
    code: str = "",
    eta: str = "",
    safety_status: str = "🛡️ 0 funds spent.",
    preset: str = "blocked-upstream",
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Send a clear blocked/paused notice with next-step inline recovery buttons."""
    tag = f" ({code})" if code else ""
    lines = [f"🚧 Blocked — {process_name}{tag}", f"• {reason}"]
    if eta:
        lines.append(f"• Check back / ETA: {eta}")
    lines.append(f"• {safety_status}")
    return send_preset(preset, text="\n".join(lines), bot_token=bot_token, chat_id=chat_id)


def build_question_rows(
    options: List[str],
    *,
    cols: int = 2,
    include_cancel: bool = True,
) -> List[List[Dict[str, str]]]:
    """Arrange custom question options cleanly into 1- or 2-column Telegram button rows."""
    width = max(1, min(3, int(cols)))
    rows: List[List[Dict[str, str]]] = []
    cur: List[Dict[str, str]] = []
    for raw in options:
        lbl = str(raw).strip()
        if not lbl:
            continue
        cur.append({"text": lbl})
        if len(cur) >= width:
            rows.append(cur)
            cur = []
    if cur:
        rows.append(cur)
    if include_cancel:
        rows.append([{"text": "❌ Cancel"}, {"text": "🏠 Main Menu"}])
    return rows


def ask_question_buttons(
    question: str,
    options: List[str],
    *,
    cols: int = 2,
    include_cancel: bool = True,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
    silent: bool = False,
) -> Dict[str, Any]:
    """Send a question to Telegram with tappable choice buttons so the user never has to type."""
    clean_opts = [str(o).strip() for o in options if str(o).strip()]
    if not clean_opts:
        return {"ok": False, "error": "At least one --option is required for ask."}
    rows = build_question_rows(clean_opts, cols=cols, include_cancel=include_cancel)
    return send_telegram(
        question,
        reply_markup=build_keyboard_markup(rows, is_persistent=False, one_time_keyboard=True),
        bot_token=bot_token,
        chat_id=chat_id,
        silent=silent,
    )


def pick_wallet_buttons(
    *,
    question: str = "🔑 Choose a wallet / account:",
    kind: str = "all",
    limit: int = 12,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Dynamically populate labeled tappable wallet buttons across Solana, EVM, POA & Hosted vaults."""
    base = state_dir or Path(os.environ.get("POASWAP_HOME") or (Path.home() / ".poaswap"))
    options: List[str] = []
    if kind in ("all", "crypto", "solana", "evm"):
        cw_idx = base / "crypto-wallets" / "index.json"
        if cw_idx.is_file():
            try:
                data = json.loads(cw_idx.read_text(encoding="utf-8"))
                defaults = data.get("defaults") or {}
                for alias, meta in sorted((data.get("wallets") or {}).items()):
                    ch = str(meta.get("chain") or "")
                    if kind in ("solana", "evm") and ch != kind:
                        continue
                    icon = "◎" if ch == "solana" else "Ξ"
                    star = " ★" if defaults.get(ch) == alias else ""
                    lbl = str(meta.get("label") or alias)
                    options.append(f"{icon} {lbl}{star} ({alias})")
            except Exception:
                pass
    if kind in ("all", "self-custody", "poa"):
        sc_idx = base / "wallets" / "index.json"
        if sc_idx.is_file():
            try:
                data = json.loads(sc_idx.read_text(encoding="utf-8"))
                default_a = data.get("default")
                for alias, meta in sorted((data.get("wallets") or {}).items()):
                    star = " ★" if alias == default_a else ""
                    lbl = str(meta.get("label") or alias)
                    suffix = f" ({alias})" if lbl != alias else ""
                    options.append(f"🪙 {lbl}{star}{suffix}")
            except Exception:
                pass
    if kind in ("all", "hosted"):
        h_idx = base / "hosted" / "index.json"
        if h_idx.is_file():
            try:
                data = json.loads(h_idx.read_text(encoding="utf-8"))
                default_h = data.get("default")
                for alias in sorted((data.get("accounts") or {}).keys()):
                    star = " ★" if alias == default_h else ""
                    options.append(f"🏛️ {alias}{star} [hosted]")
            except Exception:
                pass
    options = options[: max(1, int(limit))]
    if not options:
        options = ["➕ Generate POA Key", "📥 Pull / Import Keys", "➕ New Crypto Wallet"]
    return ask_question_buttons(question, options, cols=2, include_cancel=True, bot_token=bot_token, chat_id=chat_id)


def pick_offer_buttons(
    *,
    question: str = "⚡ Tap an open POASwap offer:",
    pair: Optional[str] = None,
    limit: int = 6,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Dynamically populate tappable offer buttons from live poaswap.io/api/v1/book."""
    origin = os.environ.get("POASWAP_ORIGIN", "https://poaswap.io").rstrip("/")
    url = f"{origin}/api/v1/book" + (f"?pair={pair}" if pair else "")
    code, book, _ = http_request_json("GET", url, timeout=10.0)
    options: List[str] = []
    if code == 200 and isinstance(book, dict):
        for pr in book.get("pairs") or []:
            asset = pr.get("asset", "")
            for a in pr.get("asks") or []:
                if a.get("held"):
                    continue
                oid = str(a.get("id") or "")
                poa_val = float(a.get("poa") or 0)
                poa_lbl = f"{poa_val / 1_000_000:.2f}".rstrip("0").rstrip(".") + "M" if poa_val >= 1_000_000 else f"{int(round(poa_val)):,}"
                want_val = str(a.get("want") or "")
                options.append(f"⚡ {poa_lbl} POA · {want_val} {asset} ({oid[:6]})")
                if len(options) >= limit:
                    break
            if len(options) >= limit:
                break
    if not options:
        options = ["📣 Post Buy Intent (RFQ)", "📊 Book & Price"]
    return ask_question_buttons(question, options, cols=1, include_cancel=True, bot_token=bot_token, chat_id=chat_id)


def pick_tracker_account_buttons(
    *,
    question: str = "📒 Pick a tracked PoA account:",
    group: Optional[str] = None,
    limit: int = 12,
    state_dir: Optional[Path] = None,
    bot_token: Optional[str] = None,
    chat_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Emit tappable buttons for live/cached PoA Accounts Tracker entries (Main Treasury label-only)."""
    sd = state_dir or Path(os.environ.get("POASWAP_HOME") or (Path.home() / ".poaswap"))
    snap_p = sd / "tracker_snapshot.json"
    accounts: List[Dict[str, Any]] = []
    if snap_p.exists():
        try:
            d = json.loads(snap_p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("accounts"), list):
                accounts = d["accounts"]
        except Exception:
            pass
    if group:
        gl = group.strip().lower()
        accounts = [a for a in accounts if str(a.get("group") or "").lower() == gl]
    options: List[str] = []
    for a in accounts[:limit]:
        lbl = str(a.get("label") or a.get("id") or "?")
        grp = str(a.get("group") or "")
        options.append(f"📒 {lbl}" + (f" ({grp})" if grp else ""))
    if not options:
        options = ["📒 Tracked Accounts", "🔄 Request Tracker Refresh"]
    return ask_question_buttons(question, options, cols=2, include_cancel=True, bot_token=bot_token, chat_id=chat_id)


def main() -> int:
    parser = argparse.ArgumentParser(description="POASWAP-AGENT Telegram Buttons & Process Lifecycle Notifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_btn = sub.add_parser("buttons", help="Send a button preset or custom buttons")
    p_btn.add_argument("preset", nargs="?", default="kitchen-sink")
    p_btn.add_argument("--text", default=None)
    p_btn.add_argument("--button", action="append", dest="buttons", default=None)
    p_btn.add_argument("--silent", action="store_true")

    p_ask = sub.add_parser("ask", help="Ask a custom multiple-choice question with tappable Telegram buttons")
    p_ask.add_argument("--question", required=True)
    p_ask.add_argument("--option", action="append", dest="options", required=True)
    p_ask.add_argument("--cols", type=int, default=2)
    p_ask.add_argument("--no-cancel", action="store_true")
    p_ask.add_argument("--silent", action="store_true")

    p_pw = sub.add_parser("pick-wallet", help="Ask the user to pick a labeled wallet/account via buttons")
    p_pw.add_argument("--question", default="🔑 Which wallet / account should I use?")
    p_pw.add_argument("--kind", choices=["all", "crypto", "solana", "evm", "poa", "self-custody", "hosted"], default="all")
    p_pw.add_argument("--limit", type=int, default=12)

    p_po = sub.add_parser("pick-offer", help="Ask the user to pick a live open POASwap offer via buttons")
    p_po.add_argument("--question", default="⚡ Tap an open POASwap offer to quote or take:")
    p_po.add_argument("--pair", default=None)
    p_po.add_argument("--limit", type=int, default=6)

    p_pt = sub.add_parser("pick-tracker-account", help="Ask the user to pick a tracked PoA account via buttons")
    p_pt.add_argument("--question", default="📒 Pick a tracked PoA account:")
    p_pt.add_argument("--group", default=None)
    p_pt.add_argument("--limit", type=int, default=12)

    p_start = sub.add_parser("started", help="Notify user a process started")
    p_start.add_argument("--name", required=True)
    p_start.add_argument("--id", dest="proc_id", default="")
    p_start.add_argument("--details", default="")
    p_start.add_argument("--wallet", default="")
    p_start.add_argument("--model", default="")
    p_start.add_argument("--eta", default="")

    p_prog = sub.add_parser("progress", help="Send terse status + ETA progress update")
    p_prog.add_argument("--name", required=True)
    p_prog.add_argument("--done", type=int, required=True)
    p_prog.add_argument("--total", type=int, required=True)
    p_prog.add_argument("--step", default="")
    p_prog.add_argument("--eta", default="")
    p_prog.add_argument("--detail", default="")
    p_prog.add_argument("--loud", action="store_true")

    p_done = sub.add_parser("completed", help="Notify user a process succeeded")
    p_done.add_argument("--name", required=True)
    p_done.add_argument("--id", dest="proc_id", default="")
    p_done.add_argument("--summary", default="")
    p_done.add_argument("--receipt", default="")
    p_done.add_argument("--preset", default="post")

    p_inf = sub.add_parser("in-flight", help="Notify user a write/swap is in-flight (DO NOT RESEND)")
    p_inf.add_argument("--name", required=True)
    p_inf.add_argument("--id", dest="proc_id", default="")
    p_inf.add_argument("--state", default="BROADCAST_UNKNOWN")
    p_inf.add_argument("--details", default="")
    p_inf.add_argument("--safety", default="🔒 DO NOT RESEND — watching in background.")
    p_inf.add_argument("--preset", default="post")

    p_fail = sub.add_parser("failed", help="Notify user a process failed")
    p_fail.add_argument("--name", required=True)
    p_fail.add_argument("--id", dest="proc_id", default="")
    p_fail.add_argument("--step", default="")
    p_fail.add_argument("--code", default="")
    p_fail.add_argument("--reason", required=True)
    p_fail.add_argument("--safety", default="🛡️ 0 POA spent — safe to retry.")
    p_fail.add_argument("--preset", default="retry")

    p_aw = sub.add_parser("awaiting", help="Notify user an approval is waiting with expiry & ETA")
    p_aw.add_argument("--name", required=True)
    p_aw.add_argument("--summary", default="")
    p_aw.add_argument("--expires-in", default="15m")
    p_aw.add_argument("--eta", default="")
    p_aw.add_argument("--safety", default="🛡️ 0 funds spent until you tap Approve.")
    p_aw.add_argument("--preset", default="approval-needed")

    p_dir = sub.add_parser("direction", help="Ask user for direction with inline action buttons")
    p_dir.add_argument("--prompt", required=True)
    p_dir.add_argument("--context", default="")
    p_dir.add_argument("--preset", default="needs-direction")

    p_blk = sub.add_parser("blocked", help="Notify user a task is blocked with inline recovery buttons")
    p_blk.add_argument("--name", required=True)
    p_blk.add_argument("--code", default="")
    p_blk.add_argument("--reason", required=True)
    p_blk.add_argument("--eta", default="")
    p_blk.add_argument("--safety", default="🛡️ 0 funds spent.")
    p_blk.add_argument("--preset", default="blocked-upstream")

    args = parser.parse_args()
    if args.cmd == "buttons":
        res = send_preset(args.preset, text=args.text, custom_buttons=args.buttons, silent=args.silent)
    elif args.cmd == "ask":
        res = ask_question_buttons(
            args.question,
            args.options,
            cols=args.cols,
            include_cancel=not args.no_cancel,
            silent=args.silent,
        )
    elif args.cmd == "pick-wallet":
        res = pick_wallet_buttons(question=args.question, kind=args.kind, limit=args.limit)
    elif args.cmd == "pick-offer":
        res = pick_offer_buttons(question=args.question, pair=args.pair, limit=args.limit)
    elif args.cmd == "pick-tracker-account":
        res = pick_tracker_account_buttons(question=args.question, group=args.group, limit=args.limit)
    elif args.cmd == "started":
        res = notify_process_started(
            args.name, process_id=args.proc_id, details=args.details, wallet=args.wallet, model=args.model, eta=args.eta
        )
    elif args.cmd == "progress":
        res = notify_process_progress(
            args.name,
            done=args.done,
            total=args.total,
            step=args.step,
            eta=args.eta,
            detail=args.detail,
            silent=not args.loud,
        )
    elif args.cmd == "completed":
        res = notify_process_completed(
            args.name, process_id=args.proc_id, summary=args.summary, receipt=args.receipt, preset=args.preset
        )
    elif args.cmd == "in-flight":
        res = notify_process_in_flight(
            args.name,
            process_id=args.proc_id,
            state=args.state,
            details=args.details,
            safety_status=args.safety,
            preset=args.preset,
        )
    elif args.cmd == "failed":
        res = notify_process_failed(
            args.name,
            process_id=args.proc_id,
            step=args.step,
            error_code=args.code,
            reason=args.reason,
            safety_status=args.safety,
            preset=args.preset,
        )
    elif args.cmd == "awaiting":
        res = notify_awaiting_approval(
            args.name,
            summary=args.summary,
            expires_in=args.expires_in,
            eta=args.eta,
            safety_status=args.safety,
            preset=args.preset,
        )
    elif args.cmd == "direction":
        res = notify_needs_direction(
            args.prompt,
            context=args.context,
            preset=args.preset,
        )
    elif args.cmd == "blocked":
        res = notify_blocked(
            args.name,
            code=args.code,
            reason=args.reason,
            eta=args.eta,
            safety_status=args.safety,
            preset=args.preset,
        )
    else:
        return 1
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok") or res.get("skipped") else 2


if __name__ == "__main__":
    sys.exit(main())
