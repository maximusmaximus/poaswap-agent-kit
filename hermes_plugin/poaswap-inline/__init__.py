"""
poaswap-inline — Native Hermes Telegram Inline Button Plugin for POASWAP-AGENT.

Registers a scoped `CallbackQueryHandler(pattern=r"^psw:")` ahead of Hermes core handlers
via `ctx.register_telegram_handler(...)` so inline approvals (`✅ Approve Swap`,
`✅ Complete Swap Take`, `✅ Approve Crypto Tx`, `✅ Approve Batch`, `🔑 Approve Key Action`),
live buy-progress refreshes (`🔄 Check Now`), wave price-cap pickers, and quick action cards
execute directly in Python with:
  - Explicit live state machine on EVERY button press (instant in-message progress banner,
    locked status pill `[⏳ Working...]`, 5s elapsed heartbeat, and final stamped outcome)
  - Chat-wide concurrency lock + 2s post-mutation mis-tap shield (prevents accidental double-taps
    or hitting adjacent buttons during network latency)
  - ZERO LLM inference tokens or context-window bloat
  - Strict `TELEGRAM_ALLOWED_USERS` authorization (fail-closed)
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import json
import logging
import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)
_PROGRESS_TLS = threading.local()

_STATUS_DIVIDER = "\n\n───\n"
POST_MUTATION_COOLDOWN_S = 2.0
HEARTBEAT_INTERVAL_S = 5.0
CONFIRM_MAX_RETRIES = 3
CONFIRM_RETRY_BACKOFFS: Tuple[float, ...] = (2.0, 4.0)
_NON_RETRYABLE_BROADCAST_OPS = frozenset({"sc_take_complete", "sol_nonce_init", "sol_transfer"})
_MUTATING_PREFIXES = ("psw:confirm:", "psw:cancel", "psw:queue_start:", "psw:queue_stop", "psw:stage_", "psw:restage_wave", "psw:heal_queue", "psw:topup:", "psw:link_chain:", "psw:v2_resign")

# Chat-wide concurrency lock: prevents tapping ANY other button in the same chat while running.
_CHAT_IN_FLIGHT: Dict[str, Dict[str, Any]] = {}
# Post-completion mis-tap shield: `(monotonic_ts, short_label)` of last completed mutating action.
_CHAT_LAST_MUTATION_DONE: Dict[str, Tuple[float, str]] = {}


def _repo_bin_dir() -> Path:
    custom = os.environ.get("POASWAP_REPO_DIR")
    if custom:
        cand = Path(custom).expanduser() / "bin"
        if (cand / "poaswap_exec.py").exists():
            return cand
    resolved = Path(__file__).resolve()
    cand = resolved.parents[2] / "bin"
    if (cand / "poaswap_exec.py").exists():
        return cand
    for fallback in (Path.home() / "poaswap-agent" / "bin", Path.home() / "poaswap-agent-kit" / "bin"):
        if (fallback / "poaswap_exec.py").exists():
            return fallback
    return cand


def _ensure_bin_on_path() -> None:
    bdir = str(_repo_bin_dir())
    if bdir not in sys.path:
        sys.path.insert(0, bdir)


def _to_ptb_markup(rows: Optional[List[List[Dict[str, str]]]]):
    if not rows:
        return None
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup

    kb_rows = []
    for row in rows:
        btns = []
        for b in row:
            txt = str(b.get("text") or "").strip()[:48]
            if not txt:
                continue
            if b.get("url"):
                btns.append(InlineKeyboardButton(text=txt, url=str(b["url"])))
            elif b.get("callback_data"):
                btns.append(InlineKeyboardButton(text=txt, callback_data=str(b["callback_data"])[:64]))
        if btns:
            kb_rows.append(btns)
    return InlineKeyboardMarkup(kb_rows) if kb_rows else None


def _allowed_users() -> Set[str]:
    _ensure_bin_on_path()
    from poaswap_notify import _load_profile_env

    env = _load_profile_env()
    allowed: Set[str] = set()
    for key in ("TELEGRAM_ALLOWED_USERS", "TELEGRAM_HOME_CHANNEL", "POASWAP_TG_CHAT_ID"):
        raw = str(env.get(key) or "")
        for tok in raw.split(","):
            s = tok.strip()
            if s:
                allowed.add(s)
    return allowed


def _is_authorized(update: Any) -> bool:
    allowed = _allowed_users()
    if not allowed:
        return False
    uid = str(getattr(getattr(update, "effective_user", None), "id", "") or "")
    cid = str(getattr(getattr(update, "effective_chat", None), "id", "") or "")
    return (uid in allowed) or (cid in allowed)


def _run_captured(fn, *args, **kwargs) -> Tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return int(rc or 0), buf.getvalue().strip()


def _clean_base_text(raw_text: str, *, strip_tap_prompt: bool = False) -> str:
    base = str(raw_text or "")
    if _STATUS_DIVIDER in base:
        base = base.split(_STATUS_DIVIDER, 1)[0]
    base = base.rstrip()
    if strip_tap_prompt and base:
        lines = base.splitlines()
        while lines and re.match(r"^\s*Tap\s+[✅🔑⚡📣].*:\s*$", lines[-1]):
            lines.pop()
        base = "\n".join(lines).rstrip()
    return base


def _with_status_footer(base_text: str, status_block: str, *, limit: int = 3800) -> str:
    clean_base = str(base_text or "").rstrip()
    clean_status = str(status_block or "").strip()
    if not clean_base:
        return clean_status[:limit]
    if not clean_status:
        return clean_base[:limit]
    avail = max(120, limit - len(_STATUS_DIVIDER) - len(clean_status))
    if len(clean_base) > avail:
        clean_base = clean_base[: avail - 1].rstrip() + "…"
    return f"{clean_base}{_STATUS_DIVIDER}{clean_status}"


def _now_hms() -> str:
    return time.strftime("%H:%M:%S", time.localtime())


def _resolve_confirm_op(hint: str) -> Optional[str]:
    _ensure_bin_on_path()
    import poaswap_exec

    active = poaswap_exec._load_active_pending_batches()
    if not active:
        return None
    ops = [str(d.get("op") or "") for _, d in active]
    if hint == "sc_take_complete":
        return "sc_take_complete"
    if len(ops) == 1:
        return ops[0]
    if hint == "auto":
        for cand in ("sc_take_complete", "sc_swap_take", "sc_cancels_batch", "sc_offers_batch", "sc_chains_batch", "poaswap_intent_post"):
            if cand in ops:
                return cand
        return ops[-1]
    hint_map = {
        "swap": ("sc_swap_take", "sc_swap_offer", "sc_take_complete"),
        "crypto": ("sol_nonce_init", "sol_transfer"),
        "batch": ("sc_cancels_batch", "sc_offers_batch", "sc_chains_batch"),
        "key": ("poaswap_intent_post", "sc_chains_update"),
        "spend": ("sc_swap_offer", "sc_swap_take"),
    }
    for cand in hint_map.get(hint, ()):
        if cand in ops:
            return cand
    return ops[-1]


def _describe_action(action: str) -> Dict[str, Any]:
    """Return exact plain-English in-flight descriptions & locking flags for every `psw:*` button."""
    mutating = action.startswith(_MUTATING_PREFIXES)
    if action == "psw:noop":
        return {
            "short": "Working",
            "pill": "⏳ Working — please wait...",
            "working": "⏳ Still working on this step — please wait until it finishes.",
            "mutating": False,
        }
    if action.startswith("psw:confirm:"):
        hint = action.split(":", 2)[2].strip()
        try:
            op = _resolve_confirm_op(hint)
        except Exception:
            op = None
        op_desc = {
            "sc_swap_take": (
                "Approving Swap",
                "⏳ Approving Swap (0 SOL sent)...",
                "⏳ Approving Swap — Signing SOL payment offline & registering with minepoa.com (~5–20s, 0 SOL sent yet). Buttons are locked; please wait...",
            ),
            "sc_take_complete": (
                "Completing Swap",
                "⏳ Broadcasting payment & claiming...",
                "⏳ Completing Swap — Verifying seller receipt offline, broadcasting payment ONCE & submitting POA swap-fill (~10–30s). Buttons are locked; please wait...",
            ),
            "sol_nonce_init": (
                "Setting Up Solana Nonce",
                "⏳ Initializing Solana nonce...",
                "⏳ Initializing Solana durable nonce slot(s) on-chain (~10–25s). Buttons are locked; please wait...",
            ),
            "sol_transfer": (
                "Sending SOL",
                "⏳ Broadcasting SOL transfer...",
                "⏳ Broadcasting approved SOL transfer & waiting for confirmation (~5–25s). Buttons are locked; please wait...",
            ),
            "poaswap_intent_post": (
                "Publishing Buy Intent",
                "⏳ Signing & posting RFQ...",
                "⏳ Publishing Buy Intent (RFQ) — Signing locally & posting to poaswap.io (~3–8s, 0 funds locked). Buttons are locked; please wait...",
            ),
            "sc_cancels_batch": (
                "Cancelling Expired Offers",
                "⏳ Submitting offer cancels...",
                "⏳ Cancelling Expired Offers — Submitting on-ledger cancels to unlock escrowed POA (~5–20s). Buttons are locked; please wait...",
            ),
            "sc_offers_batch": (
                "Submitting Batch Offers",
                "⏳ Submitting sell offers...",
                "⏳ Submitting approved batch sell offers to minepoa.com. Buttons are locked; please wait...",
            ),
            "sc_swap_offer": (
                "Creating Sell Offer",
                "⏳ Creating sell offer...",
                "⏳ Signing & submitting POA sell offer to minepoa.com. Buttons are locked; please wait...",
            ),
            "sc_chains_batch": (
                "Updating Chain Links",
                "⏳ Updating verified chains...",
                "⏳ Submitting batch verified chain-link updates to minepoa.com. Buttons are locked; please wait...",
            ),
            "sc_chains_update": (
                "Updating Chain Link",
                "⏳ Updating verified chain...",
                "⏳ Signing & submitting verified chain-link update to minepoa.com. Buttons are locked; please wait...",
            ),
        }
        short, pill, working = op_desc.get(
            op or "",
            (
                "Checking Approval",
                "⏳ Checking approval...",
                "⏳ Checking staged approval status... Buttons are locked; please wait.",
            ),
        )
        return {"short": short, "pill": pill, "working": working, "mutating": True}

    table = {
        "psw:cancel": (
            "Cancelling",
            "⏳ Cancelling...",
            "⏳ Cancelling pending approval(s) — 0 funds spent. Please wait...",
        ),
        "psw:takes_poll": (
            "Checking Seller Receipts",
            "⏳ Checking minepoa.com...",
            "⏳ Checking minepoa.com for seller release receipt(s)...",
        ),
        "psw:stage_buy2": (
            "Staging Best 2 POA",
            "⏳ Scanning book & staging...",
            "⏳ Scanning live order book & staging best 2 POA offers (0 funds spent). Please wait...",
        ),
        "psw:stage_buy2_skip_afk": (
            "Skipping AFK Sellers",
            "⏳ Finding non-AFK sellers...",
            "⏳ Scanning live order book for non-AFK sellers (0 funds spent). Please wait...",
        ),
        "psw:stage_cancels": (
            "Scanning Expired Offers",
            "⏳ Scanning expired offers...",
            "⏳ Scanning live escrow for expired offers & preparing cancel batch (0 funds spent)...",
        ),
        "psw:queue_stop": (
            "Stopping Wave Queue",
            "⏳ Stopping wave queue...",
            "⏳ Stopping multi-wave buy queue...",
        ),
        "psw:queue_status": (
            "Loading Queue Status",
            "⏳ Loading queue status...",
            "⏳ Loading multi-wave buy queue status...",
        ),
        "psw:book": (
            "Loading Order Book",
            "⏳ Fetching live order book...",
            "⏳ Fetching live order book from poaswap.io...",
        ),
        "psw:my_swaps": (
            "Loading My Swaps",
            "⏳ Fetching live swaps...",
            "⏳ Fetching your live offers from minepoa.com...",
        ),
        "psw:portfolio": (
            "Loading POA Balances",
            "⏳ Fetching POA balances...",
            "⏳ Fetching live POA wallet balances...",
        ),
        "psw:fills_all": (
            "Loading All Swap Fills",
            "⏳ Loading swap fills...",
            "⏳ Fetching completed 24h swap fills & TX links...",
        ),
        "psw:chains": (
            "Loading Chain Links",
            "⏳ Checking verified chains...",
            "⏳ Fetching verified payout chain links from minepoa.com...",
        ),
        "psw:balances": (
            "Loading Crypto Balances",
            "⏳ Fetching crypto balances...",
            "⏳ Fetching live Solana/EVM vault balances (~3–8s)...",
        ),
        "psw:live_status": (
            "Loading Live Status & ETAs",
            "⏳ Reading live status & ETAs...",
            "⏳ Checking active approvals, orders, timers & POASwap v1/v2 status (~2–6s)...",
        ),
        "psw:live_status_edit": (
            "Refreshing Live Status",
            "⏳ Refreshing live status & ETAs...",
            "⏳ Checking active approvals, orders, timers & POASwap v1/v2 status (~2–6s)...",
        ),
        "psw:refresh_all": (
            "Polling & Refreshing All",
            "⏳ Polling receipts & status...",
            "⏳ Polling seller receipts, clearing expired flags & refreshing live ETAs (~3–12s)...",
        ),
        "psw:restage_wave": (
            "Re-Staging Buy Wave",
            "⏳ Scanning book & staging wave...",
            "⏳ Checking Swap v1/v2 status, clearing stale wave flag & staging next wave (~5–20s, 0 funds spent)...",
        ),
        "psw:heal_queue": (
            "Healing Stale Queue",
            "⏳ Clearing expired flags...",
            "⏳ Clearing expired approval pointers & stuck wave flags (0 funds spent, ~1–4s)...",
        ),
        "psw:direction_menu": (
            "Loading Action Menu",
            "⏳ Opening action menu...",
            "⏳ Loading state-aware action buttons (~1–2s)...",
        ),
        "psw:v2_resign": (
            "Re-Signing Stuck Swap v2 Fill",
            "⏳ Re-signing fill (0 SOL)...",
            "⏳ Fetching finalized Solana bytes & re-POSTing swap-fill v2 at fresh nonce (0 extra SOL spent)...",
        ),
    }
    if action in table:
        short, pill, working = table[action]
        return {"short": short, "pill": pill, "working": working, "mutating": mutating}
    if action.startswith("psw:queue_pick:"):
        return {
            "short": "Loading Price Caps",
            "pill": "⏳ Reading live book floor...",
            "working": "⏳ Reading live order book floor & seller responsiveness...",
            "mutating": False,
        }
    if action.startswith("psw:queue_start:"):
        return {
            "short": "Arming Wave Queue",
            "pill": "⏳ Arming & staging Wave #1...",
            "working": "⏳ Arming multi-wave buy queue & staging Wave #1 (0 funds spent). Please wait...",
            "mutating": True,
        }
    if action.startswith("psw:stage_of:"):
        return {
            "short": "Staging Selected Offer",
            "pill": "⏳ Resolving offer & staging...",
            "working": "⏳ Resolving offer ID on live book & staging approval card (0 funds spent)...",
            "mutating": True,
        }
    if action.startswith("psw:stage_rfq:"):
        return {
            "short": "Drafting Buy Intent",
            "pill": "⏳ Drafting Buy Intent...",
            "working": "⏳ Fetching fresh Buy Intent (RFQ) draft from poaswap.io (0 funds locked)...",
            "mutating": True,
        }
    if action.startswith("psw:topup:"):
        return {
            "short": "Staging SOL Top-Up",
            "pill": "⏳ Staging SOL top-up...",
            "working": "⏳ Checking balances & staging SOL transfer approval card (0 SOL spent yet)...",
            "mutating": True,
        }
    if action.startswith("psw:link_chain:"):
        return {
            "short": "Staging Chain Link",
            "pill": "⏳ Staging chain-link update...",
            "working": "⏳ Signing poa-owns proof & staging verified chain-link approval (0 funds spent)...",
            "mutating": True,
        }
    return {
        "short": "Working",
        "pill": "⏳ Working...",
        "working": "⏳ Processing action... Please wait.",
        "mutating": mutating,
    }


def _clean_error_text(code: str, err: str) -> str:
    """Strip duplicate leading `<CODE>:` prefixes so Telegram alerts never show `CODE: CODE: ...`."""
    c = str(code or "").strip()
    e = str(err or "").strip()
    if c and e:
        prefix = f"{c}:"
        while e.lower().startswith(prefix.lower()):
            e = e[len(prefix) :].strip()
    return e


def _is_retryable_confirm_error(code: str, err: str, parsed: Dict[str, Any]) -> bool:
    """Return True only for safe transient network/upstream errors (never on-chain broadcast errors)."""
    if parsed.get("retryable") is True:
        return True
    c = str(code or "").strip().upper()
    if c == "UPSTREAM_TIMEOUT":
        return True
    low = str(err or "").lower()
    transient_markers = (
        "timed out",
        "timeout",
        "http 0",
        "http 429",
        "http 502",
        "http 503",
        "http 504",
        "temporarily",
        "connection reset",
        "connection refused",
        "remote end closed",
    )
    if c in ("OFFER_INSPECT_FAILED", "SWAPS_UNAVAILABLE", "PREFLIGHT_BLOCKED", "TAKE_REGISTER_FAILED", "ERROR"):
        return any(m in low for m in transient_markers)
    return False


def _execute_psw_action(
    action: str,
    *,
    message_id: Optional[int] = None,
    progress_state: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Run a `psw:*` inline action synchronously in a worker thread (zero LLM tokens)."""
    if progress_state is None:
        tls_state = getattr(_PROGRESS_TLS, "state", None)
        if isinstance(tls_state, dict):
            progress_state = tls_state
    _ensure_bin_on_path()
    import poa_confirm
    import poaswap_cli
    import poaswap_exec
    import poaswap_wallet

    if action == "psw:noop":
        return {"ok": True, "mode": "noop", "toast": "⏳ Still working — please wait."}

    if action == "psw:cancel":
        n = poa_confirm.cancel_all()
        for p in poa_confirm.get_state_dir().glob("pending_*.json"):
            try:
                p.unlink(missing_ok=True)
            except Exception:
                pass
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": "Cancelled — 0 funds spent",
            "text": f"❌ Cancelled ({_now_hms()}) — {n} pending approval(s) cleared. 0 funds spent.",
            "inline_rows": None,
        }

    if action.startswith("psw:confirm:"):
        hint = action.split(":", 2)[2].strip()
        op = _resolve_confirm_op(hint)
        if not op:
            rfq_cb = poaswap_exec.build_rfq_fallback_callback()
            return {
                "ok": False,
                "mode": "edit",
                "preserve_context": True,
                "toast": "Approval expired — 0 funds spent",
                "text": f"⌛ Approval Expired ({_now_hms()}) — This card's 15m window ran out (0 funds spent).\n• Tap below to stage a fresh wave or post a Buy Intent (RFQ):",
                "inline_rows": [
                    [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🔁 Wave Queue (8 asks)", "callback_data": "psw:queue_pick:8"}],
                    [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}],
                ],
            }

        max_tries = 1 if op in _NON_RETRYABLE_BROADCAST_OPS else max(1, int(CONFIRM_MAX_RETRIES))
        rc = 2
        out = ""
        parsed: Dict[str, Any] = {}
        attempts_used = 0

        for attempt in range(max_tries):
            attempts_used = attempt + 1
            if attempt > 0 and progress_state is not None:
                progress_state["note"] = f"Retrying after upstream blip (attempt {attempts_used}/{max_tries})..."
            rc, out = _run_captured(
                poaswap_exec.cmd_confirm_pending,
                argparse.Namespace(op=op, delay=0.5, notify=True),
            )
            parsed = {}
            try:
                parsed = json.loads(out) if out else {}
            except Exception:
                parsed = {}

            # Real authenticated human tap via Telegram CallbackQuery: if hit anti-LLM min-age guard
            # (<=10s), wait out the remaining seconds smoothly while buttons remain locked and retry once!
            if rc != 0 and str(parsed.get("code") or "") == "CONFIRM_TOO_FAST":
                err_msg = str(parsed.get("error") or "")
                m_wait = re.search(r"\((\d+)s\s*<\s*(\d+)s\)", err_msg)
                wait_s = (int(m_wait.group(2)) - int(m_wait.group(1)) + 1) if m_wait else 0
                if 0 < wait_s <= 10:
                    time.sleep(wait_s)
                    rc, out = _run_captured(
                        poaswap_exec.cmd_confirm_pending,
                        argparse.Namespace(op=op, delay=0.5, notify=True),
                    )
                    try:
                        parsed = json.loads(out) if out else {}
                    except Exception:
                        parsed = {}

            if rc == 0:
                break

            code_try = str(parsed.get("code") or "ERROR")
            err_try = str(parsed.get("error") or "").strip()
            if parsed.get("retry_staged"):
                # Stage 1 already performed 3 internal POST retries & re-staged a fresh token for 1-tap Try Again
                attempts_used = max(attempts_used, CONFIRM_MAX_RETRIES)
                break
            if (
                attempt < max_tries - 1
                and _is_retryable_confirm_error(code_try, err_try, parsed)
                and _resolve_confirm_op(hint) == op
            ):
                sleep_s = CONFIRM_RETRY_BACKOFFS[min(attempt, len(CONFIRM_RETRY_BACKOFFS) - 1)] if CONFIRM_RETRY_BACKOFFS else 2.0
                if progress_state is not None:
                    progress_state["note"] = f"Upstream timed out — auto-retrying ({attempt + 2}/{max_tries})..."
                if sleep_s > 0:
                    time.sleep(sleep_s)
                continue
            break

        if rc != 0:
            code = str(parsed.get("code") or "ERROR")
            err = str(parsed.get("error") or "").strip()
            if not err and isinstance(parsed.get("results"), list):
                for r_item in parsed["results"]:
                    if isinstance(r_item, dict) and not r_item.get("ok") and r_item.get("error"):
                        err = str(r_item["error"]).strip()
                        break
            if not err:
                err = "Action did not complete (check status below)." if out.strip().startswith("{") else (out[:220] or "Action did not complete.")
            err = _clean_error_text(code, err)
            if code == "CONFIRM_TOO_FAST":
                return {
                    "ok": False,
                    "mode": "restore",
                    "toast": "Wait a few seconds, then tap once to confirm.",
                    "status_note": f"⏱️ Safety pause ({_now_hms()}) — wait a few seconds, then tap once to confirm.",
                }

            rfq_cb = poaswap_exec.build_rfq_fallback_callback()
            still_pending = _resolve_confirm_op(hint)
            tries_note = f" after {attempts_used} tries" if attempts_used > 1 else ""
            if still_pending:
                retry_rows: List[List[Dict[str, str]]] = [
                    [{"text": "🔄 Try Again", "callback_data": f"psw:confirm:{hint}"}, {"text": "❌ Cancel", "callback_data": "psw:cancel"}],
                    [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}],
                ]
                return {
                    "ok": False,
                    "mode": "edit",
                    "preserve_context": True,
                    "toast": f"Stopped ({code}) — tap Try Again",
                    "text": (
                        f"⚠️ Stopped ({_now_hms()}{tries_note}) — {code}: {err[:240]}\n"
                        f"• 0 funds spent — approval is still ready. Tap 🔄 Try Again, or 📣 Post Buy Intent (RFQ)."
                    ),
                    "inline_rows": retry_rows,
                }
            return {
                "ok": False,
                "mode": "edit",
                "preserve_context": True,
                "toast": f"Stopped: {code}",
                "text": (
                    f"⚠️ Stopped ({_now_hms()}{tries_note}) — {code}: {err[:240]}\n"
                    f"• No additional funds spent."
                ),
                "inline_rows": [
                    [{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}],
                    [{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}],
                ],
            }

        ts = _now_hms()
        if op == "sc_swap_take":
            reg = int(parsed.get("registered") or 0)
            tot = int(parsed.get("total") or reg or 1)
            rdy = int(parsed.get("receipt_ready_now") or 0)
            rows_res = parsed.get("results") or []
            v2_cnt = sum(1 for r in rows_res if isinstance(r, dict) and r.get("ok") and int(r.get("swap_version") or 1) == 2)
            if v2_cnt == reg and reg > 0:
                done_txt = f"✅ Approved ({ts}) — Submitted {reg}/{tot} Swap v2 buy(s)!\n• Next: Node broadcasts payment & writes attested fill automatically (no seller receipt needed)."
            elif rdy > 0:
                done_txt = f"✅ Approved ({ts}) — Registered {reg}/{tot} POA buy(s); {rdy} seller receipt(s) already verified!\n• Next: Tap ✅ Complete Swap Take on the message below."
            else:
                done_txt = f"✅ Approved ({ts}) — Registered {reg}/{tot} POA buy(s) (0 SOL sent yet).\n• Next: Watch the Live Progress Card below (auto-checks every ~1m). No tap needed right now."
        elif op == "sc_take_complete":
            comp = int(parsed.get("completed") or 0)
            tot = int(parsed.get("total") or comp or 1)
            done_txt = f"✅ Completed ({ts}) — Payment broadcast & {comp}/{tot} POA swap fill(s) submitted!\n• Next: Watcher tracks settlement automatically."
        elif op == "sol_nonce_init":
            done_txt = f"✅ Done ({ts}) — Solana durable nonce slot(s) initialized on-chain.\n• Next: Tap ⚡ Buy Best 2 POA below."
        elif op == "sol_transfer":
            sol_url = str(parsed.get("solscan_url") or "")
            st_tx = str(parsed.get("status") or "submitted")
            done_txt = f"✅ Sent ({ts}) — SOL transfer {st_tx}!" + (f"\n• {sol_url}" if sol_url else "") + "\n• Next: Tap ⚡ Buy Best 2 POA below."
        elif op == "poaswap_intent_post":
            done_txt = f"✅ Published ({ts}) — Signed Buy Intent (RFQ) published on poaswap.io (0 funds locked).\n• Next: Active sellers can now fill your intent."
        elif op == "sc_cancels_batch":
            sub = int(parsed.get("submitted") or 0)
            done_txt = f"✅ Submitted ({ts}) — {sub} expired offer cancel(s) sent; escrowed POA is unlocking."
        else:
            label_map = {
                "sc_offers_batch": f"✅ Submitted ({ts}) — Batch sell offers submitted!",
                "sc_chains_batch": f"✅ Submitted ({ts}) — Batch chain-link updates submitted!",
                "sc_swap_offer": f"✅ Submitted ({ts}) — Sell offer submitted!",
                "sc_chains_update": f"✅ Submitted ({ts}) — Verified chains-map update submitted!",
            }
            done_txt = label_map.get(op, f"✅ Approved & executed ({ts}).")

        next_rows = None
        if op in ("sol_nonce_init", "sol_transfer"):
            next_rows = [[{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "💳 Wallet Balances", "callback_data": "psw:balances"}]]
        elif op in ("sc_take_complete", "sc_cancels_batch"):
            next_rows = [[{"text": "⚡ Buy Next 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}]]
        elif op == "poaswap_intent_post":
            next_rows = [[{"text": "📊 Book & Price", "callback_data": "psw:book"}, {"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}]]
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": "✅ Done!",
            "text": done_txt,
            "inline_rows": next_rows,
        }

    if action == "psw:takes_poll":
        takes = poaswap_exec.list_sc_takes()
        newly_ready = []
        polled = False
        for t in takes:
            st_t = str(t.get("stage") or "")
            if st_t in ("v2_reserved", "v2_broadcast", "v2_landed"):
                pr = poaswap_exec.poll_sc_take_v2(t, min_interval_s=10)
                if pr.get("status") != "throttled":
                    polled = True
            elif st_t == "awaiting_receipt":
                pr = poaswap_exec.poll_sc_take_receipt(t, min_interval_s=10)
                if pr.get("status") != "throttled":
                    polled = True
                if pr.get("status") == "receipt_ready":
                    newly_ready.append(t)
        if newly_ready:
            poaswap_exec._stage_sc_complete_pointer(newly_ready, ttl_s=1800)
        p_path = poaswap_exec._sc_progress_card_path()
        meta: Dict[str, Any] = {}
        if p_path.is_file():
            try:
                meta = json.loads(p_path.read_text(encoding="utf-8")) or {}
            except Exception:
                meta = {}
        chk = int(meta.get("check_count") or 0) + (1 if polled else 0)
        now_s = int(time.time())
        takes_latest = poaswap_exec.list_sc_takes()
        text, rows, has_active = poaswap_exec.render_sc_takes_progress_card(
            takes_latest, check_count=chk, now_ts=now_s, buy_queue=poaswap_exec.load_buy_queue()
        )
        if has_active and message_id:
            poaswap_exec._atomic_write_state(
                p_path,
                {
                    "message_id": int(message_id),
                    "check_count": chk,
                    "last_checked_at": now_s,
                    "created_at": int(meta.get("created_at") or now_s),
                },
            )
        toast = "⚡ Seller receipt verified!" if newly_ready else ("🔄 Checked — still waiting on seller" if polled else "⏳ Checked <10s ago")
        return {"ok": True, "mode": "edit", "preserve_context": False, "toast": toast, "text": text, "inline_rows": rows}

    if action in ("psw:stage_buy2", "psw:stage_buy2_skip_afk"):
        skip_afk_now = action == "psw:stage_buy2_skip_afk"
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_swap_take,
            argparse.Namespace(
                offer=None, auto=True, pair="SOL-solana", count=2, max_price=None,
                cheapest_only=False, exclude_maker=None, include_voided_makers=False,
                skip_afk=skip_afk_now,
                wallet=None, from_crypto=None, nonce_slot=None, allow_recent_blockhash=False,
                dry_run=True, confirm=None, notify=True,
            ),
        )
        if rc == 0:
            lbl_ok = "non-AFK POA buy" if skip_afk_now else "new POA buy"
            return {"ok": True, "mode": "restore", "toast": "⚡ Staged — approve below!", "status_note": f"✅ Staged {lbl_ok} card below ({_now_hms()})."}
        parsed = {}
        try:
            parsed = json.loads(out) if out else {}
        except Exception:
            pass
        code_st = str(parsed.get("code") or "")
        if code_st == "NONCE_SETUP_STAGED":
            return {"ok": True, "mode": "restore", "toast": "🔧 Nonce setup staged below!", "status_note": f"🔧 Staged Solana nonce setup below ({_now_hms()})."}
        err = _clean_error_text(code_st, str(parsed.get("error") or out[:260] or "Unable to stage buy."))
        if code_st in ("NON_AFK_PRICE_JUMP", "NO_NON_AFK_OFFERS"):
            from decimal import Decimal
            fair_cap = float(parsed.get("fair_cap") or 0.0045)
            fair_cap_s = poaswap_exec.format_asset_human(Decimal(f"{fair_cap:.6f}"))
            pair_s = str(parsed.get("pair") or "SOL-solana")
            rfq_cb = poaswap_exec.build_rfq_fallback_callback(pair=pair_s, poa_size=2_000_000, max_price=fair_cap)
            return {
                "ok": False,
                "mode": "reply",
                "toast": "Next non-AFK ask is far above floor",
                "text": f"🛡️ {err}",
                "inline_rows": [
                    [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": f"🛡️ Wait Queue (<= {fair_cap_s})", "callback_data": f"psw:queue_start:8:{fair_cap_s}:skip_afk"}],
                    [{"text": "📊 Live Sellers", "callback_data": "psw:queue_pick:8"}, {"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}],
                ],
            }
        rfq_cb = poaswap_exec.build_rfq_fallback_callback()
        return {
            "ok": False,
            "mode": "reply",
            "toast": "Could not stage buy",
            "text": f"⚠️ {err}",
            "inline_rows": [
                [{"text": "🔄 Try Again", "callback_data": action}, {"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}],
                [{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}],
            ],
        }

    if action.startswith("psw:queue_pick:"):
        try:
            tgt = max(1, min(50, int(action.split(":", 2)[2].strip())))
        except Exception:
            tgt = 8
        txt, rows = poaswap_exec.render_wave_price_picker(target_fills=tgt, pair="SOL-solana")
        return {"ok": True, "mode": "reply", "toast": "Pick your max price cap", "text": txt, "inline_rows": rows}

    if action.startswith("psw:queue_start:"):
        parts = action.split(":")
        try:
            tgt = max(1, min(50, int(parts[2].strip())))
        except Exception:
            tgt = 8
        max_px: Optional[float] = None
        cap_lbl = "1.25x floor guard"
        if len(parts) >= 4 and parts[3].strip() and parts[3].strip().lower() != "auto":
            try:
                max_px = float(parts[3].strip())
                cap_lbl = f"<= {parts[3].strip()} SOL/1M"
            except Exception:
                max_px = None
        skip_afk_flag = len(parts) >= 5 and parts[4].strip().lower() in ("skip_afk", "skipafk", "1", "true")
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_buy_queue,
            argparse.Namespace(
                pick_price=False, start=True, status=False, stop=False, target_fills=tgt, wave_size=2,
                pair="SOL-solana", max_price=max_px, wallet=None, from_crypto=None,
                cheapest_only=False, skip_afk=skip_afk_flag, exclude_maker=None, card=False, notify=True,
            ),
        )
        if rc == 0:
            parsed_q: Dict[str, Any] = {}
            try:
                parsed_q = json.loads(out) if out else {}
            except Exception:
                parsed_q = {}
            staged_now = bool((parsed_q.get("stage") or {}).get("staged"))
            skip_lbl = " · 🛡️ Skip AFK ON" if skip_afk_flag else ""
            if staged_now:
                next_line = "• Next: Approve Wave #1 on the card below (0 funds spent until approved)."
                q_rows: List[List[Dict[str, str]]] = [
                    [{"text": "📋 Queue Status", "callback_data": "psw:queue_status"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
                ]
            else:
                rfq_cb = poaswap_exec.build_rfq_fallback_callback(pair="SOL-solana", poa_size=min(5_000_000, tgt * 1_000_000), max_price=max_px)
                next_line = "• Watching: No matching non-AFK seller <= cap right now — Wave #1 will auto-stage for your approval the moment one appears (0 funds spent)."
                q_rows = [
                    [{"text": "📣 Post Buy Intent (RFQ)", "callback_data": rfq_cb}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}],
                    [{"text": "📋 Queue Status", "callback_data": "psw:queue_status"}],
                ]
            return {
                "ok": True,
                "mode": "edit",
                "preserve_context": False,
                "toast": f"🔁 {tgt}-ask wave queue armed!",
                "text": f"🔁 Armed ({_now_hms()}) — {tgt}-ask wave queue ({cap_lbl}{skip_lbl}).\n{next_line}",
                "inline_rows": q_rows,
            }
        return {"ok": False, "mode": "reply", "toast": "Queue start failed", "text": f"⚠️ Could not start wave queue: {out[:200]}", "inline_rows": None}

    if action.startswith("psw:stage_of:"):
        pref = action.split(":", 2)[2].strip()
        res_p = poaswap_exec.resolve_offer_prefix(pref)
        if not res_p.get("ok"):
            return {
                "ok": False,
                "mode": "reply",
                "toast": str(res_p.get("code") or "Offer unavailable"),
                "text": f"⚠️ {res_p.get('error') or 'Offer unavailable (0 funds spent).'}",
                "inline_rows": [[{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "📊 Book & Price", "callback_data": "psw:book"}]],
            }
        full_oid = str(res_p["offer_id"])
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_swap_take,
            argparse.Namespace(
                offer=full_oid, auto=False, pair="SOL-solana", count=1, max_price=None,
                cheapest_only=False, exclude_maker=None, include_voided_makers=False,
                skip_afk=False, wallet=None, from_crypto=None, nonce_slot=None,
                allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True,
            ),
        )
        if rc == 0:
            return {"ok": True, "mode": "restore", "toast": "⚡ Offer staged below!", "status_note": f"✅ Staged offer {full_oid[:6]}…{full_oid[-4:]} below ({_now_hms()})."}
        parsed_o: Dict[str, Any] = {}
        try:
            parsed_o = json.loads(out) if out else {}
        except Exception:
            pass
        if parsed_o.get("telegram_sent"):
            return {"ok": False, "mode": "restore", "toast": "Action needed — see card below", "status_note": f"⚠️ See action card below ({parsed_o.get('code') or 'BLOCKED'}, {_now_hms()})."}
        err_o = _clean_error_text(str(parsed_o.get("code") or ""), str(parsed_o.get("error") or out[:220] or "Unable to stage offer."))
        return {"ok": False, "mode": "reply", "toast": "Could not stage offer", "text": f"⚠️ {err_o}", "inline_rows": None}

    if action.startswith("psw:stage_rfq:"):
        parts = action.split(":")
        pair_s = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else "SOL-solana"
        try:
            size_i = max(100, min(5_000_000, int(float(parts[3].strip())))) if len(parts) >= 4 else 2_000_000
        except Exception:
            size_i = 2_000_000
        max_px_s = parts[4].strip() if len(parts) >= 5 and parts[4].strip() else "0.0045"
        rc, out = _run_captured(
            poaswap_exec.cmd_intent_post,
            argparse.Namespace(
                wallet=None, pair=pair_s, size=str(size_i), max_price=max_px_s,
                ttl=21600, dry_run=True, confirm=None, notify=True,
            ),
        )
        if rc == 0:
            return {"ok": True, "mode": "restore", "toast": "📣 Buy Intent staged — tap Approve below!", "status_note": f"📣 Staged Buy Intent (RFQ) card below ({_now_hms()})."}
        return {"ok": False, "mode": "reply", "toast": "Could not stage RFQ", "text": f"⚠️ Could not stage Buy Intent (RFQ): {out[:220]}", "inline_rows": None}

    if action == "psw:queue_stop":
        _run_captured(
            poaswap_exec.cmd_sc_buy_queue,
            argparse.Namespace(pick_price=False, start=False, status=False, stop=True, notify=False),
        )
        q_now = poaswap_exec.load_buy_queue() or {}
        done_n = int(q_now.get("completed_fills") or 0)
        tgt_n = int(q_now.get("target_fills") or 0)
        return {
            "ok": True,
            "mode": "edit",
            "preserve_context": True,
            "toast": "⏹️ Wave queue stopped",
            "text": f"⏹️ Wave Queue Stopped ({_now_hms()}) — {done_n}/{tgt_n} filled. Already-open buys stay tracked.",
            "inline_rows": [[{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}]],
        }

    if action in ("psw:live_status", "psw:live_status_edit"):
        import poaswap_status

        live = poaswap_status.collect_live_state(include_network=True)
        txt, rows = poaswap_status.render_live_status_board(live)
        return {
            "ok": True,
            "mode": "edit" if action == "psw:live_status_edit" else "reply",
            "preserve_context": False,
            "toast": "Live status updated",
            "text": txt,
            "inline_rows": rows,
        }

    if action == "psw:refresh_all":
        import poaswap_status

        takes = poaswap_exec.list_sc_takes()
        newly_ready = []
        for t in takes:
            st_t = str(t.get("stage") or "")
            if st_t in ("v2_reserved", "v2_broadcast", "v2_landed"):
                poaswap_exec.poll_sc_take_v2(t, min_interval_s=10)
            elif st_t == "awaiting_receipt":
                pr = poaswap_exec.poll_sc_take_receipt(t, min_interval_s=10)
                if pr.get("status") == "receipt_ready":
                    newly_ready.append(t)
        if newly_ready:
            poaswap_exec._stage_sc_complete_pointer(newly_ready, ttl_s=1800)
        heal_res = poaswap_status.heal_stale_approvals_and_queue()
        live = poaswap_status.collect_live_state(include_network=True)
        txt, rows = poaswap_status.render_live_status_board(live)
        toast = "⚡ Seller receipt verified!" if newly_ready else ("🧹 Cleared stale queue flag" if heal_res.get("healed") else "🔄 Refreshed")
        return {"ok": True, "mode": "edit", "preserve_context": False, "toast": toast, "text": txt, "inline_rows": rows}

    if action == "psw:heal_queue":
        import poaswap_status

        heal_res = poaswap_status.heal_stale_approvals_and_queue()
        live = poaswap_status.collect_live_state(include_network=True)
        txt, rows = poaswap_status.render_live_status_board(live)
        toast = "🧹 Stale queue healed (0 funds spent)" if heal_res.get("healed") else "✅ Already clean"
        return {"ok": True, "mode": "edit", "preserve_context": False, "toast": toast, "text": txt, "inline_rows": rows}

    if action == "psw:restage_wave":
        import poaswap_status

        poaswap_status.heal_stale_approvals_and_queue()
        live_pre = poaswap_status.collect_live_state(include_network=True)
        q_now = poaswap_exec.load_buy_queue()
        if not q_now or not q_now.get("active"):
            msg_i, rows_i = poaswap_status.render_state_buttons("idle", text="ℹ️ No active Wave Queue right now — start one or buy 2 POA below (0 funds spent):", live=live_pre)
            return {"ok": True, "mode": "reply", "toast": "Queue is idle", "text": msg_i, "inline_rows": rows_i}
        wres = poaswap_exec.maybe_prompt_next_buy_wave(completed_delta=0, notify=True, force_stage=True)
        if wres.get("staged"):
            return {"ok": True, "mode": "restore", "toast": f"⚡ Wave #{wres.get('wave')} staged below!", "status_note": f"✅ Staged Wave #{wres.get('wave')} card below ({_now_hms()})."}
        code_w = str(wres.get("code") or wres.get("reason") or "NOT_STAGED")
        err_w = _clean_error_text(code_w, str(wres.get("error") or f"Could not stage next wave ({code_w})."))
        st_k = "swaps-upgrading-v2" if "V2" in code_w.upper() else "stale-wave"
        msg_w, rows_w = poaswap_status.render_state_buttons(st_k, text=f"⚠️ {err_w}", live=live_pre)
        return {"ok": False, "mode": "reply", "toast": f"Not staged: {code_w}", "text": msg_w, "inline_rows": rows_w}

    if action == "psw:direction_menu":
        import poaswap_status

        live = poaswap_status.collect_live_state(include_network=False)
        msg_d, rows_d = poaswap_status.render_state_buttons("needs-direction", live=live)
        return {"ok": True, "mode": "reply", "toast": "Choose next action", "text": msg_d, "inline_rows": rows_d}

    if action == "psw:queue_status":
        txt, rows = poaswap_exec.render_buy_queue_card(poaswap_exec.load_buy_queue(), poaswap_exec.list_sc_takes())
        return {"ok": True, "mode": "reply", "toast": "Queue status", "text": txt, "inline_rows": rows}

    if action.startswith("psw:topup:"):
        import poaswap_wallet
        parts = action.split(":")
        if len(parts) < 5:
            return {"ok": False, "mode": "reply", "toast": "Invalid top-up", "text": "⚠️ Missing top-up arguments (0 funds spent).", "inline_rows": None}
        from_a, to_a, amt_s = parts[2].strip(), parts[3].strip(), parts[4].strip()
        rc, out = _run_captured(
            poaswap_wallet.cmd_send_sol,
            argparse.Namespace(from_alias=from_a, to=to_a, amount=amt_s, dry_run=True, confirm=None, notify=True),
        )
        if rc == 0:
            return {"ok": True, "mode": "restore", "toast": "◎ Top-up staged — approve below!", "status_note": f"◎ Staged {amt_s} SOL {from_a} -> {to_a} below ({_now_hms()})."}
        return {"ok": False, "mode": "reply", "toast": "Top-up stage failed", "text": f"⚠️ Could not stage SOL top-up: {out[:220]}", "inline_rows": None}

    if action.startswith("psw:link_chain:"):
        parts = action.split(":")
        if len(parts) < 4:
            return {"ok": False, "mode": "reply", "toast": "Invalid link", "text": "⚠️ Missing wallet/crypto alias (0 funds spent).", "inline_rows": None}
        w_a, c_a = parts[2].strip(), parts[3].strip()
        nav_rows = [[{"text": "🔗 Chains Status", "callback_data": "psw:chains"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}]]
        try:
            _, w_doc = poaswap_exec.load_wallet(w_a)
            _, c_doc = poaswap_wallet.load_crypto_wallet(c_a)
            c_addr = str(c_doc.get("address") or "").strip()
            c_chain = str(c_doc.get("chain") or "solana").lower()
            cur = poaswap_exec.resolve_verified_payout_address(w_doc["address"], c_chain)
            if cur.get("ok") and cur.get("verified") and str(cur.get("addr") or "").strip().lower() == c_addr.lower():
                short_c = f"{c_addr[:6]}…{c_addr[-4:]}" if len(c_addr) > 12 else c_addr
                return {
                    "ok": True,
                    "mode": "edit",
                    "toast": "✅ Already linked & verified!",
                    "text": (
                        f"✅ Already Linked & Verified\n"
                        f"• {w_a} → {c_a} ({short_c})\n"
                        f"• No approval needed — 0 transactions staged."
                    ),
                    "inline_rows": nav_rows,
                }
        except Exception:
            pass
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_chains_update,
            argparse.Namespace(
                wallet=w_a, crypto_wallet=c_a, chain=None, chains_json=None,
                proofs_json=None, allow_unverified=False, nonce=None,
                dry_run=True, confirm=None, notify=True,
            ),
        )
        if rc == 0:
            rep_w = ""
            try:
                rep_w = str((json.loads(out) or {}).get("replaced_pending_wallet") or "").strip()
            except Exception:
                pass
            rep_line = f"\n• Replaced unapproved card: {rep_w}" if rep_w else ""
            return {
                "ok": True,
                "mode": "edit",
                "toast": "🔗 Approval card sent below!",
                "text": (
                    f"🔗 Approval Card Sent Below ({_now_hms()})\n"
                    f"• Pending link: {w_a} → {c_a}"
                    f"{rep_line}\n"
                    f"• Tap 🔑 Approve Key Action on the newest card below within 5m."
                ),
                "inline_rows": nav_rows,
            }
        return {"ok": False, "mode": "reply", "toast": "Link stage failed", "text": f"⚠️ Could not stage chain link {w_a} → {c_a}: {out[:220]}", "inline_rows": None}

    if action == "psw:v2_resign":
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_v2_resign,
            argparse.Namespace(offer=None, all_stuck=True, dry_run=False, notify=False),
        )
        parsed_r: Dict[str, Any] = {}
        try:
            parsed_r = json.loads(out) if out else {}
        except Exception:
            pass
        cnt_r = int(parsed_r.get("resigned") or 0)
        tot_r = int(parsed_r.get("total") or cnt_r)
        if rc == 0:
            msg_r = (
                f"✅ Re-Signed ({_now_hms()}) — {cnt_r}/{tot_r} stuck Swap v2 fill(s) resubmitted at fresh nonces (0 extra SOL spent)."
                if tot_r
                else f"✅ All Clear ({_now_hms()}) — No stuck v2_landed fills need re-signing."
            )
            return {"ok": True, "mode": "reply", "toast": f"Re-signed {cnt_r} fill(s)", "text": msg_r, "inline_rows": [[{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status"}]]}
        return {"ok": False, "mode": "reply", "toast": "Resign check failed", "text": f"⚠️ Re-sign stopped ({_now_hms()}): {out[:200]}", "inline_rows": None}

    if action == "psw:stage_cancels":
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_cancels_batch,
            argparse.Namespace(
                auto_expired=True, wallets=None, plan_file=None, state_file=None,
                workers=3, delay=0.5, allow_partial=False, offline_verify=False,
                dry_run=True, confirm=None, confirm_pending=False, notify=True,
            ),
        )
        if rc == 0:
            return {"ok": True, "mode": "restore", "toast": "🧹 Cancel batch staged below!", "status_note": f"🧹 Staged batch cancel card below ({_now_hms()})."}
        return {"ok": False, "mode": "reply", "toast": "No expired offers", "text": "ℹ️ No expired offers found in escrow (or check failed).", "inline_rows": None}

    if action == "psw:fills_all":
        txt_f, rows_f = poaswap_exec.render_all_fills_card(poaswap_exec.list_sc_takes())
        return {"ok": True, "mode": "reply", "toast": "Loaded all fills", "text": txt_f, "inline_rows": rows_f}

    card_cmds = {
        "psw:book": (poaswap_cli.cmd_book, argparse.Namespace(pair="SOL-solana", card=True)),
        "psw:my_swaps": (poaswap_cli.cmd_my_swaps, argparse.Namespace(card=True)),
        "psw:portfolio": (poaswap_cli.cmd_portfolio, argparse.Namespace(card=True)),
        "psw:chains": (poaswap_cli.cmd_v1_extras, argparse.Namespace(cmd="chains", wallet=None, card=True)),
        "psw:balances": (poaswap_wallet.cmd_balances, argparse.Namespace(alias=None, all=True, card=True)),
    }
    if action in card_cmds:
        fn, ns = card_cmds[action]
        _, txt = _run_captured(fn, ns)
        ir = (
            [[{"text": "📜 View All Fills", "callback_data": "psw:fills_all"}, {"text": "🔄 Live Status", "callback_data": "psw:live_status"}]]
            if action == "psw:portfolio"
            else None
        )
        return {"ok": True, "mode": "reply", "toast": "Updated", "text": txt or "No data.", "inline_rows": ir}

    return {"ok": False, "mode": "restore", "toast": f"Unknown action: {action}"}


def _wire_poaswap_telegram(app: Any, adapter: Any = None) -> None:
    if getattr(app, "_poaswap_inline_wired", False):
        return
    try:
        setattr(app, "_poaswap_inline_wired", True)
    except Exception:
        pass
    from telegram.ext import ApplicationHandlerStop, CallbackQueryHandler

    async def _safe_answer(query: Any, text: str, *, show_alert: bool = False) -> None:
        try:
            await query.answer(text[:190], show_alert=show_alert)
        except Exception as exc:
            logger.debug("[poaswap-inline] query.answer ignored (%s)", exc)

    async def _on_callback(update: Any, context: Any) -> None:
        query = getattr(update, "callback_query", None)
        if not query or not getattr(query, "data", None):
            return
        data = str(query.data)
        if not data.startswith("psw:"):
            return
        if not _is_authorized(update):
            await _safe_answer(query, "Unauthorized.", show_alert=True)
            raise ApplicationHandlerStop

        if data == "psw:noop":
            await _safe_answer(query, "⏳ Still working — wait for the current step to finish.", show_alert=False)
            raise ApplicationHandlerStop

        msg = getattr(query, "message", None)
        cid = str(getattr(msg, "chat_id", "") or getattr(getattr(update, "effective_chat", None), "id", ""))
        mid = int(getattr(msg, "message_id", 0) or 0)
        info = _describe_action(data)

        # 1. Chat-wide concurrency lock: blocks tapping ANY other button in this chat while running!
        active_job = _CHAT_IN_FLIGHT.get(cid)
        if active_job is not None:
            el = max(1, int(time.monotonic() - float(active_job.get("started_at") or time.monotonic())))
            await _safe_answer(
                query,
                f"⏳ Busy ({el}s): {active_job.get('label', 'Action')} — wait for it to finish first!",
                show_alert=False,
            )
            raise ApplicationHandlerStop

        # 2. Post-mutation accidental-tap shield: blocks late/queued mutating taps for 2s after completion
        if info["mutating"] and cid in _CHAT_LAST_MUTATION_DONE:
            done_ts, prev_lbl = _CHAT_LAST_MUTATION_DONE[cid]
            if (time.monotonic() - done_ts) < POST_MUTATION_COOLDOWN_S:
                await _safe_answer(
                    query,
                    f"✅ '{prev_lbl}' just finished — wait 2s before tapping the next button.",
                    show_alert=False,
                )
                raise ApplicationHandlerStop

        started_mono = time.monotonic()
        _CHAT_IN_FLIGHT[cid] = {
            "action": data,
            "label": info["short"],
            "message_id": mid,
            "started_at": started_mono,
        }
        orig_text = str(getattr(msg, "text", None) or getattr(msg, "caption", None) or "") if msg is not None else ""
        orig_markup = getattr(msg, "reply_markup", None) if msg is not None else None
        base_clean = _clean_base_text(orig_text, strip_tap_prompt=True)
        edit_lock = asyncio.Lock()
        done_evt = asyncio.Event()
        hb_task: Optional[asyncio.Task] = None
        progress_state: Dict[str, str] = {}

        async def _safe_edit(text: str, markup: Any) -> None:
            if msg is None:
                return
            async with edit_lock:
                try:
                    await query.edit_message_text(
                        text=text[:3800],
                        reply_markup=markup,
                        disable_web_page_preview=True,
                    )
                except Exception as exc:
                    if "message is not modified" not in str(exc).lower():
                        logger.debug("[poaswap-inline] edit_message_text skipped: %s", exc)

        async def _heartbeat() -> None:
            while not done_evt.is_set():
                try:
                    await asyncio.wait_for(done_evt.wait(), timeout=HEARTBEAT_INTERVAL_S)
                    break
                except asyncio.TimeoutError:
                    el = max(1, int(time.monotonic() - started_mono))
                    hb_pill = _to_ptb_markup([[{"text": f"⏳ {info['short']} ({el}s)...", "callback_data": "psw:noop"}]])
                    extra_note = str(progress_state.get("note") or "").strip()
                    hb_detail = extra_note or "Still in progress; buttons are locked so nothing else fires by accident..."
                    hb_status = f"⏳ {info['short']} ({el}s) — {hb_detail}"
                    await _safe_edit(_with_status_footer(base_clean, hb_status), hb_pill)

        async def _notify_fallback(text: str, inline_rows: Optional[List[List[Dict[str, str]]]] = None) -> None:
            """Last-resort delivery via 3-retry poaswap_notify HTTP API when PTB socket fails."""
            try:
                _ensure_bin_on_path()
                import poaswap_notify
                await asyncio.to_thread(
                    poaswap_notify.send_inline,
                    text[:3800],
                    inline_rows or [],
                    chat_id=cid or None,
                )
            except Exception as fb_exc:
                logger.error("[poaswap-inline] Fallback send_inline failed: %s", fb_exc)

        logger.warning("[poaswap-inline] Click %s (chat=%s, msg=%s)", data, cid, mid)
        try:
            # 3. Acknowledge immediately AND lock the tapped card with clear in-progress state & pill!
            await _safe_answer(query, info["pill"][:180], show_alert=False)
            if msg is not None and orig_text:
                lock_pill = _to_ptb_markup([[{"text": info["pill"], "callback_data": "psw:noop"}]])
                await _safe_edit(_with_status_footer(base_clean, info["working"]), lock_pill)
                hb_task = asyncio.create_task(_heartbeat())

            def _run_with_progress() -> Dict[str, Any]:
                prev_ps = getattr(_PROGRESS_TLS, "state", None)
                _PROGRESS_TLS.state = progress_state
                try:
                    return _execute_psw_action(data, message_id=mid if mid else None)
                finally:
                    _PROGRESS_TLS.state = prev_ps

            res = await asyncio.to_thread(_run_with_progress)
            done_evt.set()
            if hb_task is not None:
                hb_task.cancel()
                try:
                    await hb_task
                except BaseException:
                    pass

            mode = res.get("mode") or "restore"
            markup = _to_ptb_markup(res.get("inline_rows"))
            logger.warning("[poaswap-inline] Done %s (ok=%s, mode=%s)", data, res.get("ok"), mode)
            async with edit_lock:
                if mode == "restore" and msg is not None:
                    note = str(res.get("status_note") or "").strip()
                    restored_txt = _with_status_footer(_clean_base_text(orig_text, strip_tap_prompt=False), note) if note else orig_text
                    try:
                        await query.edit_message_text(
                            text=restored_txt[:3800],
                            reply_markup=orig_markup,
                            disable_web_page_preview=True,
                        )
                    except Exception:
                        try:
                            await query.edit_message_reply_markup(reply_markup=orig_markup)
                        except Exception:
                            if note:
                                await _notify_fallback(note)
                elif mode == "edit" and msg is not None:
                    final_body = str(res.get("text") or "Done.")
                    if res.get("preserve_context") and base_clean:
                        final_txt = _with_status_footer(base_clean, final_body)
                    else:
                        final_txt = final_body
                    try:
                        await query.edit_message_text(
                            text=final_txt[:3800],
                            reply_markup=markup,
                            disable_web_page_preview=True,
                        )
                    except Exception as exc:
                        if "message is not modified" not in str(exc).lower():
                            logger.warning("[poaswap-inline] edit_message_text failed (%s); sending reply fallback", exc)
                            try:
                                await msg.reply_text(
                                    final_body[:3800],
                                    reply_markup=markup,
                                    disable_web_page_preview=True,
                                )
                            except Exception:
                                await _notify_fallback(final_body, res.get("inline_rows"))
                elif mode == "reply" and msg is not None:
                    if orig_text:
                        try:
                            await query.edit_message_text(
                                text=orig_text[:3800],
                                reply_markup=orig_markup,
                                disable_web_page_preview=True,
                            )
                        except Exception:
                            pass
                    try:
                        await msg.reply_text(
                            str(res.get("text") or "Done.")[:3800],
                            reply_markup=markup,
                            disable_web_page_preview=True,
                        )
                    except Exception as exc:
                        logger.warning("[poaswap-inline] reply_text failed (%s); using HTTP fallback", exc)
                        await _notify_fallback(str(res.get("text") or "Done."), res.get("inline_rows"))
        except Exception as exc:
            done_evt.set()
            if hb_task is not None:
                hb_task.cancel()
            logger.error("[poaswap-inline] Callback %s failed: %s", data, exc, exc_info=True)
            err_line = f"⚠️ Failed ({_now_hms()}) — {str(exc)[:180]} (buttons restored)."
            if msg is not None:
                try:
                    await query.edit_message_text(
                        text=_with_status_footer(_clean_base_text(orig_text, strip_tap_prompt=False), err_line)[:3800],
                        reply_markup=orig_markup,
                        disable_web_page_preview=True,
                    )
                except Exception:
                    try:
                        await msg.reply_text(err_line, disable_web_page_preview=True)
                    except Exception:
                        await _notify_fallback(err_line)
            else:
                await _notify_fallback(err_line)
        finally:
            done_evt.set()
            _CHAT_IN_FLIGHT.pop(cid, None)
            if info["mutating"]:
                _CHAT_LAST_MUTATION_DONE[cid] = (time.monotonic(), info["short"])
        raise ApplicationHandlerStop

    app.add_handler(CallbackQueryHandler(_on_callback, pattern=r"^psw:"))
    logger.warning("[poaswap-inline] Wired Telegram psw:* inline action handler (adapter=%s).", getattr(adapter, "name", type(adapter).__name__))


def register(ctx: Any) -> None:
    ctx.register_telegram_handler(_wire_poaswap_telegram)
