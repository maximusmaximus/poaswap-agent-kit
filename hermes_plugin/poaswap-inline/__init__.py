"""
poaswap-inline — Native Hermes Telegram Inline Button Plugin for POASWAP-AGENT.

Registers a scoped `CallbackQueryHandler(pattern=r"^psw:")` ahead of Hermes core handlers
via `ctx.register_telegram_handler(...)` so inline approvals (`✅ Approve Swap`,
`✅ Complete Swap Take`, `✅ Approve Crypto Tx`, `✅ Approve Batch`, `🔑 Approve Key Action`),
live buy-progress refreshes (`🔄 Check Now`), and quick action cards execute directly in
Python with:
  - ZERO double-tap interruptions (per-message lock + immediate button disable)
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
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

_IN_FLIGHT: Set[Tuple[str, int]] = set()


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
    hint_map = {
        "swap": ("sc_swap_take", "sc_swap_offer", "sc_take_complete"),
        "crypto": ("sol_nonce_init",),
        "batch": ("sc_cancels_batch", "sc_offers_batch", "sc_chains_batch"),
        "key": ("poaswap_intent_post", "sc_chains_update"),
        "spend": ("sc_swap_offer", "sc_swap_take"),
    }
    for cand in hint_map.get(hint, ()):
        if cand in ops:
            return cand
    return ops[-1]


def _execute_psw_action(action: str, *, message_id: Optional[int] = None) -> Dict[str, Any]:
    """Run a `psw:*` inline action synchronously in a worker thread (zero LLM tokens)."""
    _ensure_bin_on_path()
    import poa_confirm
    import poaswap_cli
    import poaswap_exec
    import poaswap_wallet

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
            "toast": "Cancelled — 0 funds spent",
            "text": f"❌ Cancelled ({n} pending approval(s) cleared — 0 funds spent).",
            "inline_rows": None,
        }

    if action.startswith("psw:confirm:"):
        hint = action.split(":", 2)[2].strip()
        op = _resolve_confirm_op(hint)
        if not op:
            return {
                "ok": False,
                "mode": "edit",
                "toast": "Approval expired — 0 funds spent",
                "text": "⌛ That approval expired (0 funds spent). Tap below to stage a fresh action:",
                "inline_rows": [
                    [{"text": "⚡ Buy Cheapest 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}],
                ],
            }
        rc, out = _run_captured(
            poaswap_exec.cmd_confirm_pending,
            argparse.Namespace(op=op, delay=0.5, notify=True),
        )
        parsed: Dict[str, Any] = {}
        try:
            parsed = json.loads(out) if out else {}
        except Exception:
            parsed = {}
        if rc != 0:
            code = str(parsed.get("code") or "ERROR")
            err = str(parsed.get("error") or out[:220] or "Action did not complete.")
            if code == "CONFIRM_TOO_FAST":
                return {
                    "ok": False,
                    "mode": "restore",
                    "toast": "Wait a few seconds, then tap once to confirm.",
                }
            return {
                "ok": False,
                "mode": "edit",
                "toast": f"Blocked: {code}",
                "text": f"⚠️ Could not execute ({code}):\n{err[:300]}",
                "inline_rows": [
                    [{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "⚡ Buy Cheapest 2 POA", "callback_data": "psw:stage_buy2"}],
                ],
            }
        label_map = {
            "sol_nonce_init": "✅ Solana durable nonce slots initialized! Tap below to stage your POA buy:",
            "sc_swap_take": "✅ POA buy order(s) registered (0 SOL sent yet — live progress tracker posted below).",
            "sc_take_complete": "✅ Payment broadcast & POA swap fill submitted!",
            "sc_cancels_batch": "✅ Expired offer cancels submitted — escrowed POA is unlocking.",
            "sc_offers_batch": "✅ Batch sell offers submitted!",
            "sc_chains_batch": "✅ Batch chain-link updates submitted!",
            "sc_swap_offer": "✅ Sell offer submitted!",
            "sc_chains_update": "✅ Verified chains-map update submitted!",
            "poaswap_intent_post": "✅ Signed Buy Intent (RFQ) published on poaswap.io! Active sellers can now fill you.",
        }
        next_rows = None
        if op == "sol_nonce_init":
            next_rows = [[{"text": "⚡ Buy Best 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "💳 Wallet Balances", "callback_data": "psw:balances"}]]
        elif op in ("sc_take_complete", "sc_cancels_batch"):
            next_rows = [[{"text": "⚡ Buy Next 2 POA", "callback_data": "psw:stage_buy2"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}]]
        elif op == "poaswap_intent_post":
            next_rows = [[{"text": "📊 Book & Price", "callback_data": "psw:book"}, {"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}]]
        return {
            "ok": True,
            "mode": "edit",
            "toast": "✅ Done!",
            "text": label_map.get(op, "✅ Approved & executed."),
            "inline_rows": next_rows,
        }

    if action == "psw:takes_poll":
        takes = poaswap_exec.list_sc_takes()
        newly_ready = []
        polled = False
        for t in takes:
            if t.get("stage") == "awaiting_receipt":
                pr = poaswap_exec.poll_sc_take_receipt(t, min_interval_s=10)
                if pr.get("status") != "throttled":
                    polled = True
                if pr.get("status") == "receipt_ready":
                    newly_ready.append(t)
        if newly_ready:
            poaswap_exec._stage_sc_complete_pointer(newly_ready, ttl_s=1800)
        # Update progress_card.json counter & message_id so background ticks keep editing THIS card!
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
        return {"ok": True, "mode": "edit", "toast": toast, "text": text, "inline_rows": rows}

    if action == "psw:stage_buy2":
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_swap_take,
            argparse.Namespace(
                offer=None, auto=True, pair="SOL-solana", count=2, max_price=None,
                cheapest_only=False, exclude_maker=None, include_voided_makers=False,
                wallet=None, from_crypto=None, nonce_slot=None, allow_recent_blockhash=False,
                dry_run=True, confirm=None, notify=True,
            ),
        )
        if rc == 0:
            return {"ok": True, "mode": "toast_only", "toast": "⚡ Staged — approve below!"}
        parsed = {}
        try:
            parsed = json.loads(out) if out else {}
        except Exception:
            pass
        if parsed.get("code") == "NONCE_SETUP_STAGED":
            return {"ok": True, "mode": "toast_only", "toast": "🔧 Nonce setup staged below!"}
        err = str(parsed.get("error") or out[:220] or "Unable to stage buy.")
        return {"ok": False, "mode": "reply", "toast": "Could not stage buy", "text": f"⚠️ {err}", "inline_rows": [[{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}]]}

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
        rc, out = _run_captured(
            poaswap_exec.cmd_sc_buy_queue,
            argparse.Namespace(
                pick_price=False, start=True, status=False, stop=False, target_fills=tgt, wave_size=2,
                pair="SOL-solana", max_price=max_px, wallet=None, from_crypto=None,
                cheapest_only=False, exclude_maker=None, card=False, notify=True,
            ),
        )
        if rc == 0:
            return {
                "ok": True,
                "mode": "edit",
                "toast": f"🔁 {tgt}-ask wave queue armed!",
                "text": f"🔁 Armed {tgt}-ask wave queue ({cap_lbl}) — Wave #1 staged below (or waiting for free slot).",
                "inline_rows": [[{"text": "📋 Queue Status", "callback_data": "psw:queue_status"}, {"text": "⏹️ Stop Wave Queue", "callback_data": "psw:queue_stop"}]],
            }
        return {"ok": False, "mode": "reply", "toast": "Queue start failed", "text": f"⚠️ Could not start wave queue: {out[:200]}", "inline_rows": None}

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
            return {"ok": True, "mode": "toast_only", "toast": "📣 Buy Intent staged — tap Approve below!"}
        return {"ok": False, "mode": "reply", "toast": "Could not stage RFQ", "text": f"⚠️ Could not stage Buy Intent (RFQ): {out[:220]}", "inline_rows": None}

    if action == "psw:queue_stop":
        _run_captured(
            poaswap_exec.cmd_sc_buy_queue,
            argparse.Namespace(start=False, status=False, stop=True, notify=False),
        )
        q_now = poaswap_exec.load_buy_queue() or {}
        done_n = int(q_now.get("completed_fills") or 0)
        tgt_n = int(q_now.get("target_fills") or 0)
        return {
            "ok": True,
            "mode": "edit",
            "toast": "⏹️ Wave queue stopped",
            "text": f"⏹️ Multi-Wave Buy Queue stopped ({done_n}/{tgt_n} filled). Already-open buys remain tracked.",
            "inline_rows": [[{"text": "🔄 Check Active Buys", "callback_data": "psw:takes_poll"}, {"text": "🪙 POA Balances", "callback_data": "psw:portfolio"}]],
        }

    if action == "psw:queue_status":
        txt, rows = poaswap_exec.render_buy_queue_card(poaswap_exec.load_buy_queue(), poaswap_exec.list_sc_takes())
        return {"ok": True, "mode": "reply", "toast": "Queue status", "text": txt, "inline_rows": rows}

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
            return {"ok": True, "mode": "toast_only", "toast": "🧹 Cancel batch staged below!"}
        return {"ok": False, "mode": "reply", "toast": "No expired offers", "text": "ℹ️ No expired offers found in escrow (or check failed).", "inline_rows": None}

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
        return {"ok": True, "mode": "reply", "toast": "Updated", "text": txt or "No data.", "inline_rows": None}

    return {"ok": False, "mode": "toast_only", "toast": f"Unknown action: {action}"}


def _wire_poaswap_telegram(app: Any, adapter: Any = None) -> None:
    from telegram.ext import ApplicationHandlerStop, CallbackQueryHandler

    async def _on_callback(update: Any, context: Any) -> None:
        query = getattr(update, "callback_query", None)
        if not query or not getattr(query, "data", None):
            return
        data = str(query.data)
        if not data.startswith("psw:"):
            return
        if not _is_authorized(update):
            await query.answer("Unauthorized.", show_alert=True)
            raise ApplicationHandlerStop

        msg = getattr(query, "message", None)
        cid = str(getattr(msg, "chat_id", "") or getattr(getattr(update, "effective_chat", None), "id", ""))
        mid = int(getattr(msg, "message_id", 0) or 0)
        key = (cid, mid)
        if key in _IN_FLIGHT:
            await query.answer("⏳ Already running...", show_alert=False)
            raise ApplicationHandlerStop

        _IN_FLIGHT.add(key)
        orig_markup = getattr(msg, "reply_markup", None) if msg is not None else None
        try:
            # Immediately disable buttons on confirm/cancel actions so accidental double-taps cannot double-fire!
            if data.startswith(("psw:confirm:", "psw:cancel")):
                await query.answer("⏳ Running...")
                try:
                    await query.edit_message_reply_markup(reply_markup=None)
                except Exception:
                    pass
            else:
                await query.answer("⏳ Working...")

            res = await asyncio.to_thread(_execute_psw_action, data, message_id=mid if mid else None)
            mode = res.get("mode") or "toast_only"
            markup = _to_ptb_markup(res.get("inline_rows"))
            if mode == "restore" and msg is not None:
                try:
                    await query.edit_message_reply_markup(reply_markup=orig_markup)
                except Exception:
                    pass
            elif mode == "edit" and msg is not None:
                try:
                    await query.edit_message_text(
                        text=str(res.get("text") or "Done."),
                        reply_markup=markup,
                        disable_web_page_preview=True,
                    )
                except Exception as exc:
                    if "message is not modified" not in str(exc).lower():
                        await msg.reply_text(
                            str(res.get("text") or "Done."),
                            reply_markup=markup,
                            disable_web_page_preview=True,
                        )
            elif mode == "reply" and msg is not None:
                await msg.reply_text(
                    str(res.get("text") or "Done."),
                    reply_markup=markup,
                    disable_web_page_preview=True,
                )
        except Exception as exc:
            logger.error("[poaswap-inline] Callback %s failed: %s", data, exc, exc_info=True)
            if msg is not None:
                try:
                    await msg.reply_text(f"⚠️ Action error: {str(exc)[:180]}", disable_web_page_preview=True)
                except Exception:
                    pass
        finally:
            _IN_FLIGHT.discard(key)
        raise ApplicationHandlerStop

    app.add_handler(CallbackQueryHandler(_on_callback, pattern=r"^psw:"))
    logger.info("[poaswap-inline] Registered Telegram psw:* inline action buttons handler.")


def register(ctx: Any) -> None:
    ctx.register_telegram_handler(_wire_poaswap_telegram)
