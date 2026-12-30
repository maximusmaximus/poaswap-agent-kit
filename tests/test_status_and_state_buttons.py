#!/usr/bin/env python3
"""Unit tests for poaswap_status.py, state-aware inline buttons, stale-queue healing & Swap v2 clarity."""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))

import poaswap_exec
import poaswap_notify
import poaswap_status


def _load_inline_plugin():
    spec = importlib.util.spec_from_file_location(
        "poaswap_inline_test",
        ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py",
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class TestStatusFormattingAndButtons(unittest.TestCase):
    def test_format_countdown_and_progress_bar(self):
        self.assertEqual(poaswap_status.format_countdown(0), "now")
        self.assertEqual(poaswap_status.format_countdown(-5), "now")
        self.assertEqual(poaswap_status.format_countdown(42), "42s")
        self.assertEqual(poaswap_status.format_countdown(135), "2m 15s")
        self.assertEqual(poaswap_status.format_countdown(780), "13m")
        self.assertEqual(poaswap_status.format_countdown(4320), "1h 12m")
        self.assertEqual(poaswap_status.format_countdown(90000), "1d 1h")
        self.assertEqual(poaswap_status.format_countdown(None), "unknown")

        bar = poaswap_status.format_progress_bar(2, 8, width=8)
        self.assertEqual(bar, "▓▓░░░░░░ 2/8")
        bar_empty = poaswap_status.format_progress_bar(0, 8, width=8)
        self.assertEqual(bar_empty, "░░░░░░░░ 0/8")
        bar_full = poaswap_status.format_progress_bar(8, 8, width=8)
        self.assertEqual(bar_full, "▓▓▓▓▓▓▓▓ 8/8")

    def test_all_state_buttons_and_notify_presets_valid_callbacks(self):
        states = [
            "approval-needed",
            "receipt-ready",
            "awaiting-receipt",
            "in-flight",
            "stale-wave",
            "swaps-upgrading-v2",
            "blocked-upstream",
            "retry-safe",
            "partial-batch",
            "needs-direction",
            "queue-watching",
            "idle",
        ]
        for st in states:
            txt, rows = poaswap_status.render_state_buttons(st)
            self.assertTrue(txt.strip(), f"Empty text for {st}")
            self.assertTrue(rows, f"Empty buttons for {st}")
            for row in rows:
                for btn in row:
                    cb = str(btn.get("callback_data") or "")
                    self.assertTrue(cb.startswith("psw:"), f"Bad prefix for {st}: {cb}")
                    self.assertLessEqual(len(cb.encode("utf-8")), 64, f"Callback >64B for {st}: {cb}")

        for preset in (
            "live-status",
            "approval-needed",
            "needs-direction",
            "blocked-upstream",
            "stale-wave",
            "in-flight-watch",
            "retry-safe",
        ):
            self.assertIn(preset, poaswap_notify.INLINE_ACTION_PRESETS)
            for row in poaswap_notify.INLINE_ACTION_PRESETS[preset]:
                for btn in row:
                    cb = str(btn.get("callback_data") or "")
                    self.assertTrue(cb.startswith("psw:"))
                    self.assertLessEqual(len(cb.encode("utf-8")), 64)

    def test_notify_lifecycle_helpers(self):
        calls = []

        def _fake_send_preset(preset, **kwargs):
            calls.append((preset, kwargs.get("text", "")))
            return {"ok": True}

        with mock.patch.object(poaswap_notify, "send_preset", side_effect=_fake_send_preset):
            r1 = poaswap_notify.notify_awaiting_approval("Buy 2M POA", expires_in="12m", eta="~2m")
            r2 = poaswap_notify.notify_needs_direction("Pick route", context="2 AFK sellers skipped")
            r3 = poaswap_notify.notify_blocked("Buy POA", code="SWAPS_UPGRADING_V2", reason="v1 paused")
        self.assertTrue(r1["ok"] and r2["ok"] and r3["ok"])
        self.assertEqual(calls[0][0], "approval-needed")
        self.assertIn("expires in 12m", calls[0][1])
        self.assertEqual(calls[1][0], "needs-direction")
        self.assertEqual(calls[2][0], "blocked-upstream")
        self.assertIn("SWAPS_UPGRADING_V2", calls[2][1])


class TestLiveStateCollectionAndHealing(unittest.TestCase):
    def _seed_state(self, sd: Path, now_s: int):
        (sd / "sc_takes").mkdir(parents=True, exist_ok=True)
        (sd / "cache").mkdir(parents=True, exist_ok=True)
        (sd / "cache" / "timings.json").write_text(
            json.dumps({
                "_cached_at": now_s,
                "source": "live",
                "take_to_receipt_med_s": 117,
                "take_to_receipt_p90_s": 2302,
                "landed_to_fill_med_s": 29,
                "landed_to_fill_p90_s": 49,
            }),
            encoding="utf-8",
        )

    def test_detect_and_heal_stale_wave_and_expired_pending(self):
        now_s = int(time.time())
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            self._seed_state(sd, now_s)
            (sd / "pending_sc_take.json").write_text(
                json.dumps({
                    "op": "sc_swap_take",
                    "wallet": "k01",
                    "confirm_token": "psw1_dummy",
                    "expires_at": now_s - 600,
                }),
                encoding="utf-8",
            )
            q_path = sd / "sc_takes" / "buy_queue.json"
            q_path.write_text(
                json.dumps({
                    "active": True,
                    "target_fills": 8,
                    "completed_fills": 0,
                    "waves_staged": 7,
                    "awaiting_user_tap": True,
                    "last_prompt_at": now_s - 7200,
                    "pair": "SOL-solana",
                }),
                encoding="utf-8",
            )
            live = poaswap_status.collect_live_state(sd, include_network=False, now_ts=now_s)
            cls = poaswap_status.classify_action_state(live)
            self.assertEqual(cls["primary"], "stale_wave_approval")
            self.assertTrue(cls["stale_wave_approval"])
            self.assertEqual(len(live["pending_expired"]), 1)

            board_txt, board_rows = poaswap_status.render_live_status_board(live)
            self.assertIn("Wave Approval Expired", board_txt)
            self.assertIn("0/8", board_txt)
            self.assertIn("2h", board_txt)
            cbs = [b["callback_data"] for r in board_rows for b in r]
            self.assertIn("psw:restage_wave", cbs)

            healed = poaswap_status.heal_stale_approvals_and_queue(sd, now_ts=now_s)
            self.assertTrue(healed["healed"])
            self.assertTrue(healed["healed_wave"])
            self.assertEqual(len(healed["pruned_pending"]), 1)
            self.assertEqual(healed["funds_spent"], 0)
            self.assertFalse((sd / "pending_sc_take.json").exists())
            q_after = json.loads(q_path.read_text(encoding="utf-8"))
            self.assertFalse(q_after["awaiting_user_tap"])
            self.assertEqual(q_after["last_expired_wave_at"], now_s)

    def test_state_classification_priority_and_v2_upgrading(self):
        now_s = int(time.time())
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            self._seed_state(sd, now_s)
            live_v2 = poaswap_status.collect_live_state(sd, include_network=False, now_ts=now_s)
            live_v2["poaswap"] = {
                "ok": True,
                "swap_available": False,
                "swaps_code": "v1_off",
                "swaps_state": "upgrading",
                "v2_write_ok": True,
                "open_offer_count": 3,
                "open_epoch": 246,
                "next_close_in_s": 3000,
                "swaps_since_pt": "2026-12-25 13:22 PST",
            }
            cls = poaswap_status.classify_action_state(live_v2)
            self.assertEqual(cls["primary"], "swaps_upgrading_v2")
            txt, _ = poaswap_status.render_live_status_board(live_v2)
            self.assertIn("Swap v2 Live", txt)
            self.assertIn("v2_write_ok", txt)
            self.assertIn("Epoch 246", txt)

            # Active pending approval overrides idle/v2
            (sd / "pending_sc_take.json").write_text(
                json.dumps({
                    "op": "sc_swap_take",
                    "wallet": "k01",
                    "summary": "Buy 1M POA",
                    "confirm_token": "psw1_dummy",
                    "expires_at": now_s + 420,
                }),
                encoding="utf-8",
            )
            live_p = poaswap_status.collect_live_state(sd, include_network=False, now_ts=now_s)
            self.assertEqual(poaswap_status.classify_action_state(live_p)["primary"], "approval_needed")
            txt_p, rows_p = poaswap_status.render_live_status_board(live_p)
            self.assertIn("expires in 7m", txt_p)
            self.assertTrue(any(b["callback_data"] == "psw:confirm:swap" for r in rows_p for b in r))

            # Receipt ready beats everything!
            (sd / "sc_takes" / ("a" * 64 + ".json")).write_text(
                json.dumps({
                    "offer_id": "a" * 64,
                    "stage": "receipt_ready",
                    "taker_receives_poa": "990000",
                    "want_amount": "0.003",
                    "asset": "SOL",
                    "taker_wallet": "k01",
                    "created_at": now_s - 120,
                    "hold_until": now_s + 900,
                }),
                encoding="utf-8",
            )
            live_r = poaswap_status.collect_live_state(sd, include_network=False, now_ts=now_s)
            self.assertEqual(poaswap_status.classify_action_state(live_r)["primary"], "receipt_ready")
            txt_r, rows_r = poaswap_status.render_live_status_board(live_r)
            self.assertIn("15m left", txt_r)
            self.assertTrue(any(b["callback_data"] == "psw:confirm:sc_take_complete" for r in rows_r for b in r))

    def test_preflight_reports_swaps_upgrading_v2(self):
        def _fake_rest_get(path, params=None):
            if path == "/swaps/status":
                return 200, {"available": False, "code": "v1_off", "state": "upgrading", "since": {"pt": "2026-12-25 13:22 PST"}}
            if path == "/health":
                return 200, {"swaps": {"v2_write_ok": True, "v2_take_ok": True}}
            return 200, {}

        with mock.patch.object(poaswap_exec, "rest_get", side_effect=_fake_rest_get):
            ok, msg, diag = poaswap_exec.preflight_write_safety(require_swaps_live=True)
            ok_v2, msg_v2, diag_v2 = poaswap_exec.preflight_write_safety(require_swaps_live=True, allow_v2=True)
        self.assertFalse(ok)
        self.assertIn("SWAPS_UPGRADING_V2", msg)
        self.assertTrue(diag.get("v2_write_ok"))
        self.assertTrue(ok_v2)
        self.assertEqual(msg_v2, "OK_V2")
        self.assertTrue(diag_v2.get("v2_write_ok"))

    def test_swap_v2_signing_polling_and_footer_keys(self):
        import base64
        import poa_crypto

        w = poa_crypto.generate_poa_wallet()
        now_s = int(time.time())
        parent = "a" * 64
        tx_v2, _ = poa_crypto.sign_swap_offer_tx(
            w["privkey"],
            amount_poa="10",
            chain="solana",
            asset="SOL",
            want_amount="0.005",
            pay_to="65SWq5ufqfK4hz8oy3cqwZCF4nFPJZkL9hnPNqMQmg6D",
            expires_ts=now_s + 7200,
            nonce=1,
            ts=now_s,
            parents=[parent],
            swap_version=2,
            release="attested",
        )
        self.assertEqual(tx_v2["v"], 2)
        self.assertEqual(tx_v2["release"], "attested")

        with self.assertRaises(poa_crypto.CryptoError):
            poa_crypto.sign_swap_offer_tx(
                w["privkey"],
                amount_poa="10",
                chain="solana",
                asset="USDC",
                want_amount="1",
                pay_to="65SWq5ufqfK4hz8oy3cqwZCF4nFPJZkL9hnPNqMQmg6D",
                expires_ts=now_s + 7200,
                nonce=1,
                ts=now_s,
                parents=[parent],
                swap_version=2,
                release="attested",
            )

        raw_b64 = base64.b64encode(b"fake-solana-signed-bytes").decode("ascii")
        fill_v2, fill_id = poa_crypto.sign_swap_fill_v2_tx(
            w["privkey"],
            offer_id="b" * 64,
            chain="solana",
            ref="5abcRefSig",
            raw_b64=raw_b64,
            nonce=2,
            ts=now_s,
            parents=[parent],
        )
        self.assertEqual(fill_v2["v"], 2)
        self.assertEqual(fill_v2["type"], "swap-fill")
        self.assertEqual(fill_v2["proof"], {"chain": "solana", "ref": "5abcRefSig", "raw": raw_b64})
        self.assertNotIn("recv_sig", fill_v2["proof"])
        self.assertEqual(len(fill_id), 64)

        # Verify footer picks up real last_deploy.json (short_sha) & sync_state.json (synced_at) keys
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "upstream").mkdir(parents=True, exist_ok=True)
            (sd / "last_deploy.json").write_text(
                json.dumps({"short_sha": "b4c167b", "verified": True, "deployed_at": now_s - 60}),
                encoding="utf-8",
            )
            (sd / "upstream" / "sync_state.json").write_text(
                json.dumps({"synced_at": now_s - 1200, "api_version": "1.1.25", "route_count": 99, "mcp_tools": ["a", "b"]}),
                encoding="utf-8",
            )
            live = poaswap_status.collect_live_state(sd, include_network=False, now_ts=now_s)
            self.assertEqual(live["deploy"]["commit"], "b4c167b")
            self.assertEqual(live["upstream_sync"]["next_sync_in_s"], 2400)
            self.assertEqual(live["upstream_sync"]["mcp_tools"], 2)
            board_txt, _ = poaswap_status.render_live_status_board(live)
            self.assertIn("Build b4c167b", board_txt)
            self.assertIn("API v1.1.25", board_txt)
            self.assertIn("sync in 40m", board_txt)

        # Verify poll_sc_take_v2 advances reserved -> broadcast -> landed -> fill_submitted
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"POASWAP_HOME": td}):
            rec = {
                "offer_id": "c" * 64,
                "swap_version": 2,
                "ref": "ref123",
                "stage": "v2_reserved",
                "created_at": now_s - 30,
                "last_receipt_poll_ts": 0,
            }
            with mock.patch.object(
                poaswap_exec,
                "http_request_json",
                return_value=(200, [{"ref": "ref123", "state": "landed", "fill": "f" * 64}], {}),
            ):
                pr = poaswap_exec.poll_sc_take_v2(rec, min_interval_s=0)
            self.assertEqual(pr["status"], "fill_submitted")
            self.assertEqual(rec["stage"], "fill_submitted")
            self.assertEqual(rec["fill_txid"], "f" * 64)

    def test_maybe_prompt_next_buy_wave_respects_anti_spam_guard(self):
        now_s = int(time.time())
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "sc_takes").mkdir(parents=True, exist_ok=True)
            q_path = sd / "sc_takes" / "buy_queue.json"
            q_path.write_text(
                json.dumps({
                    "active": True,
                    "target_fills": 8,
                    "completed_fills": 0,
                    "waves_staged": 3,
                    "awaiting_user_tap": True,
                    "last_prompt_at": now_s - 3600,
                }),
                encoding="utf-8",
            )
            with (
                mock.patch.dict(os.environ, {"POASWAP_HOME": str(sd)}),
                mock.patch.object(poaswap_exec, "_load_active_pending_batches", return_value=[]),
            ):
                res = poaswap_exec.maybe_prompt_next_buy_wave(notify=False, state_dir=sd)
            self.assertTrue(res["active"])
            self.assertFalse(res["staged"])
            self.assertEqual(res["reason"], "awaiting_user_tap")

    def test_inline_plugin_new_handlers_and_soul_budget(self):
        mod = _load_inline_plugin()
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"POASWAP_HOME": td}):
            fake_live = poaswap_status.collect_live_state(Path(td), include_network=False)
            with mock.patch.object(poaswap_status, "collect_live_state", return_value=fake_live):
                r1 = mod._execute_psw_action("psw:live_status_edit")
                r2 = mod._execute_psw_action("psw:direction_menu")
                r3 = mod._execute_psw_action("psw:heal_queue")
            self.assertTrue(r1["ok"] and r1["mode"] == "edit")
            self.assertTrue(r2["ok"] and r2["mode"] == "reply")
            self.assertTrue(r3["ok"] and r3["mode"] == "edit")
        self.assertIn("psw:restage_wave", mod._MUTATING_PREFIXES)
        self.assertIn("ETA", mod._describe_action("psw:live_status")["short"])
        self.assertIn("~2–6s", mod._describe_action("psw:live_status")["working"])

        soul_raw = (ROOT / "SOUL.md").read_bytes().replace(b"\r\n", b"\n")
        self.assertLessEqual(len(soul_raw), 8500)
        self.assertIn(b"<!-- UPSTREAM-SYNC:START -->", soul_raw)
        self.assertIn(b"<!-- UPSTREAM-SYNC:END -->", soul_raw)
        self.assertIn(b"poaswap_status.py", soul_raw)
        self.assertIn(b"PAYER_WALLET_MISMATCH", soul_raw)

    def test_explorer_body_v2_detection_and_payer_mismatch_preflight(self):
        import argparse
        import contextlib
        import io
        import poaswap_wallet

        oid = "d" * 64
        now_s = int(time.time())
        swap_row = {
            "offer_id": oid,
            "state": "open",
            "maker": "poa1SyntheticMaker",
            "poa_locked": "100000000.000000",
            "fee": {"taker_receives_poa": "99000000.000000"},
            "want": {"chain": "solana", "asset": "SOL", "amount": "0.23", "to": "So11111111111111111111111111111111111111112"},
            "expires_ts": now_s + 36000,
        }
        explorer_body_doc = {
            "id": oid,
            "type": "swap-offer",
            "body": {"type": "swap-offer", "v": 2, "release": "attested"},
        }

        def _fake_http(method, url, body=None, timeout=10.0):
            if url.endswith(f"/api/swaps/{oid}"):
                return 200, swap_row, {}
            if url.endswith(f"/api/explorer/tx/{oid}"):
                return 200, explorer_body_doc, {}
            if url.endswith(f"/api/swap-v2-intents/{oid}"):
                return 200, [], {}
            return 404, {}, {}

        with mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_http):
            info = poaswap_exec._inspect_live_offer_for_take(oid)
        self.assertEqual(info["swap_version"], 2)
        self.assertEqual(info["release"], "attested")

        sent_cards = []
        sol_main_doc = {"chain": "solana", "address": "11111111111111111111111111111111", "label": "SOL Main"}
        sol_01_addr = "SysvarRent111111111111111111111111111111111"

        def _fake_load_crypto(alias=None, chain=None):
            return ("sol-main", sol_main_doc) if alias in (None, "sol-main") else ("sol-01", {"chain": "solana", "address": sol_01_addr, "label": "SOL 01"})

        def _fake_sol_bal(addr):
            return {"ok": True, "lamports": 1_000_000_000, "sol": "1"} if addr == sol_main_doc["address"] else {"ok": True, "lamports": 0, "sol": "0"}

        buf = io.StringIO()
        with (
            mock.patch.object(poaswap_exec, "load_wallet", return_value=("k01", {"address": "poa1SyntheticTaker"})),
            mock.patch.object(poaswap_exec, "list_sc_takes", return_value=[]),
            mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "OK_V2", {})),
            mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value={
                "offer_id": oid,
                "maker": "poa1SyntheticMaker",
                "poa_locked": "39000000.000000",
                "taker_receives_poa": "38610000.000000",
                "want_chain": "solana",
                "want_asset": "SOL",
                "want_amount": "0.0858",
                "want_to": "So11111111111111111111111111111111111111112",
                "expires_ts": now_s + 36000,
                "swap_version": 2,
                "release": "attested",
            }),
            mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={
                "ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_01_addr, "verified": True,
            }),
            mock.patch.object(poaswap_exec, "_find_vault_crypto_alias_by_addr", return_value="sol-01"),
            mock.patch.object(poaswap_exec, "send_inline", side_effect=lambda t, r, **kw: sent_cards.append((t, r)) or {"ok": True}),
            mock.patch.object(poaswap_wallet, "load_crypto_wallet", side_effect=_fake_load_crypto),
            mock.patch.object(poaswap_wallet, "fetch_sol_balances", side_effect=_fake_sol_bal),
            contextlib.redirect_stdout(buf),
        ):
            rc = poaswap_exec.cmd_sc_swap_take(argparse.Namespace(
                offer=oid, auto=False, pair="SOL-solana", count=1, max_price=None,
                cheapest_only=False, exclude_maker=None, include_voided_makers=False,
                skip_afk=False, wallet="k01", from_crypto="sol-main",
                nonce_slot=None, allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True,
            ))
        self.assertEqual(rc, 2)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["code"], "PAYER_WALLET_MISMATCH")
        self.assertEqual(payload["recommended_topup_sol"], "0.0908")
        cbs = [b["callback_data"] for r in sent_cards[0][1] for b in r]
        self.assertIn("psw:topup:sol-main:sol-01:0.0908", cbs)
        self.assertIn("psw:link_chain:k01:sol-main", cbs)

        mod = _load_inline_plugin()
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"POASWAP_HOME": td}):
            (Path(td) / "pending_sol_transfer.json").write_text(
                json.dumps({"op": "sol_transfer", "confirm_token": "psw1_tok", "expires_at": now_s + 600}),
                encoding="utf-8",
            )
            self.assertEqual(mod._resolve_confirm_op("crypto"), "sol_transfer")
            self.assertIn("sol_transfer", mod._NON_RETRYABLE_BROADCAST_OPS)
            with mock.patch.object(poaswap_wallet, "cmd_send_sol", return_value=0) as m_send:
                r_top = mod._execute_psw_action("psw:topup:sol-main:sol-01:0.0908")
            self.assertTrue(r_top["ok"])
            self.assertTrue(m_send.called)
        self.assertIn("psw:topup:", mod._MUTATING_PREFIXES)
        self.assertIn("psw:link_chain:", mod._MUTATING_PREFIXES)

    def test_book_v2_fallback_offer_prefix_and_parallel_pending_ops(self):
        oid_a = "611d4026bc43" + "0" * 52
        oid_b = "611d4026bc44" + "0" * 52
        now_s = int(time.time())
        book_doc = {
            "pairs": [
                {
                    "key": "SOL|solana",
                    "asset": "SOL",
                    "chain": "solana",
                    "asks": [
                        {
                            "id": oid_a,
                            "poa": 39_000_000.0,
                            "want": 0.0858,
                            "exp": now_s + 36000,
                            "v": 2,
                            "release_mode": "attested",
                            "takeable": True,
                            "spoken_for": False,
                            "held": False,
                            "payout": {"state": "verified", "chain": "solana", "address": "So11111111111111111111111111111111111111112"},
                            "maker": {"addr": "poa1SyntheticMaker"},
                        },
                        {
                            "id": oid_b,
                            "poa": 39_000_000.0,
                            "want": 0.0858,
                            "exp": now_s + 36000,
                            "v": 2,
                            "release_mode": "attested",
                            "takeable": True,
                            "payout": {"state": "verified", "chain": "solana", "address": "So11111111111111111111111111111111111111112"},
                            "maker": {"addr": "poa1SyntheticMaker2"},
                        },
                    ],
                }
            ]
        }

        def _fake_503(method, url, body=None, timeout=10.0):
            if "/api/swap-v2-intents/" in url:
                return 200, [], {}
            return 503, {"error": "origin busy"}, {}

        with (
            mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_503),
            mock.patch.object(poaswap_exec, "rest_get", return_value=(200, book_doc)),
            mock.patch("time.sleep", return_value=None),
        ):
            info = poaswap_exec._inspect_live_offer_for_take(oid_a)
        self.assertEqual(info["swap_version"], 2)
        self.assertEqual(info["release"], "attested")

        mod = _load_inline_plugin()
        cb = "psw:stage_of:611d4026bc43"
        self.assertLessEqual(len(cb.encode("utf-8")), 64)
        with (
            mock.patch.object(poaswap_exec, "rest_get", return_value=(200, book_doc)),
            mock.patch.object(poaswap_exec, "cmd_sc_swap_take", return_value=0) as m_take,
        ):
            r_ok = mod._execute_psw_action(cb)
        self.assertTrue(r_ok["ok"])
        self.assertEqual(m_take.call_args[0][0].offer, oid_a)

        with mock.patch.object(poaswap_exec, "rest_get", return_value=(200, book_doc)):
            r_amb = mod._execute_psw_action("psw:stage_of:611d4026bc4")
            r_miss = mod._execute_psw_action("psw:stage_of:deadbeef0000")
        self.assertFalse(r_amb["ok"])
        self.assertIn("matched 2", r_amb["text"])
        self.assertFalse(r_miss["ok"])
        self.assertIn("No live open offer", r_miss["text"])

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"POASWAP_HOME": td}):
            (Path(td) / "pending_sol_transfer.json").write_text(
                json.dumps({"op": "sol_transfer", "confirm_token": "psw1_sol", "expires_at": now_s + 600}),
                encoding="utf-8",
            )
            (Path(td) / "pending_sc_chains.json").write_text(
                json.dumps({"op": "sc_chains_update", "confirm_token": "psw1_ch", "expires_at": now_s + 600}),
                encoding="utf-8",
            )
            self.assertEqual(mod._resolve_confirm_op("crypto"), "sol_transfer")
            self.assertEqual(mod._resolve_confirm_op("key"), "sc_chains_update")
        self.assertEqual(mod._describe_action(cb)["short"], "Staging Selected Offer")
        self.assertTrue(mod._describe_action(cb)["mutating"])

    def test_preflight_surfaces_health_reason_during_stale_write_pause(self):
        def _fake_rest(path, params=None):
            if path == "/swaps/status":
                return 200, {
                    "available": False,
                    "status": "paused",
                    "code": "v1_off",
                    "state": "upgrading",
                    "reason": "Swaps paused while POASwap moves to Swap v2.",
                    "v2_write_ok": False,
                    "v2_take_ok": False,
                }
            if path == "/health":
                return 200, {
                    "swaps": {
                        "state": "paused",
                        "available": False,
                        "reason": "POAScan: order write status stale.",
                        "v2_write_ok": False,
                        "v2_take_ok": False,
                    }
                }
            return 404, {}

        with mock.patch.object(poaswap_exec, "rest_get", side_effect=_fake_rest):
            ok, msg, diag = poaswap_exec.preflight_write_safety(require_swaps_live=True, allow_v2=True)
        self.assertFalse(ok)
        self.assertTrue(msg.startswith("SWAPS_TEMPORARY_PAUSE:"))
        self.assertIn("POAScan: order write status stale.", msg)
        self.assertNotIn("moves to Swap v2", msg)
        self.assertEqual(diag["health_reason"], "POAScan: order write status stale.")

    def test_v2_nonce_reservation_stuck_detection_and_resign_recovery(self):
        import base64
        import poa_crypto
        import poaswap_keys
        import poaswap_wallet

        existing = [
            {"taker_address": "poa1TakerA", "swap_version": 2, "stage": "v2_landed", "fill_nonce": 72},
            {"taker_address": "poa1TakerA", "swap_version": 2, "stage": "v2_reserved", "fill_nonce": 73},
            {"taker_address": "poa1TakerA", "swap_version": 2, "stage": "fill_submitted", "fill_nonce": 99},
            {"taker_address": "poa1Other", "swap_version": 2, "stage": "v2_landed", "fill_nonce": 120},
        ]
        self.assertEqual(poaswap_exec._next_v2_fill_nonce("poa1TakerA", existing, 72), 74)
        self.assertEqual(poaswap_exec._next_v2_fill_nonce("poa1TakerA", existing, 80), 80)

        now_s = int(time.time())
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"POASWAP_HOME": td}):
            rec_stuck = {
                "offer_id": "a" * 64,
                "swap_version": 2,
                "ref": "solSigStuck",
                "stage": "v2_landed",
                "fill_txid": "b" * 64,
                "created_at": now_s - 300,
                "last_receipt_poll_ts": 0,
            }

            def _fake_poll_http(method, url, body=None, timeout=10.0):
                if "/api/swap-v2-intents/" in url:
                    return 200, [{"ref": "solSigStuck", "state": "landed"}], {}
                return 404, {"error": "not found"}, {}

            with mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_poll_http):
                pr = poaswap_exec.poll_sc_take_v2(rec_stuck, min_interval_s=0)
            self.assertEqual(pr["status"], "v2_resign_needed")

            w = poa_crypto.generate_poa_wallet()
            poaswap_keys.save_wallet("k01", w, set_default=True)
            rec_stuck["taker_wallet"] = "k01"
            rec_stuck["taker_address"] = w["address"]
            rec_stuck["chain"] = "solana"
            rec_stuck["chain_id"] = "poa-mainnet-1"
            raw_sample = base64.b64encode(b"finalized-sol-wire-bytes").decode("ascii")
            posted_bodies = []

            def _fake_resign_http(method, url, body=None, timeout=10.0):
                if url.endswith("/api/swap-v2-intent"):
                    posted_bodies.append(body)
                    return 200, {"ok": True, "state": "landed", "fill": "f" * 64}, {}
                return 404, {}, {}

            with (
                mock.patch.object(poaswap_wallet, "sol_rpc", return_value={"transaction": [raw_sample, "base64"]}),
                mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(74, now_s, ["c" * 64])),
                mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_resign_http),
            ):
                res = poaswap_exec.resign_sc_take_v2(rec_stuck)
            self.assertTrue(res["ok"])
            self.assertEqual(res["nonce"], 74)
            self.assertEqual(posted_bodies[0]["fill"]["proof"]["raw"], raw_sample)

            mod = _load_inline_plugin()
            with mock.patch.object(poaswap_exec, "cmd_sc_v2_resign", return_value=0):
                r_btn = mod._execute_psw_action("psw:v2_resign")
            self.assertTrue(r_btn["ok"])
        self.assertIn("psw:v2_resign", mod._MUTATING_PREFIXES)

    def test_auto_pick_skips_reserved_v2_and_offer_accepts_prefix(self):
        import argparse
        import contextlib
        import io
        import poaswap_wallet

        oid_res = "5810ed160bee" + "1" * 52
        oid_ok = "e2c268d10570" + "2" * 52
        now_s = int(time.time())
        book_doc = {
            "pairs": [
                {
                    "asset": "SOL",
                    "chain": "solana",
                    "asks": [
                        {"id": oid_res, "px": 0.0022, "poa": 35_000_000.0, "want": 0.077, "exp": now_s + 36000, "v": 2, "takeable": True, "payout": {"state": "verified", "chain": "solana", "address": "11111111111111111111111111111111"}, "maker": {"addr": "poa1MakerRes"}, "v2_intents_reserved": 0, "v2_intents_stale": True},
                        {"id": oid_ok, "px": 0.0022, "poa": 39_000_000.0, "want": 0.0858, "exp": now_s + 36000, "v": 2, "takeable": True, "payout": {"state": "verified", "chain": "solana", "address": "11111111111111111111111111111111"}, "maker": {"addr": "poa1MakerOk"}, "v2_intents_reserved": 0, "v2_intents_stale": False},
                    ],
                }
            ]
        }

        def _fake_inspect(oid):
            if oid == oid_res:
                raise RuntimeError("OFFER_SPOKEN_FOR: Swap v2 offer 5810ed…1111 is already reserved (reserved).")
            return {
                "offer_id": oid_ok, "maker": "poa1MakerOk", "poa_locked": "39000000.000000", "taker_receives_poa": "38610000.000000",
                "want_chain": "solana", "want_asset": "SOL", "want_amount": "0.0858", "want_to": "11111111111111111111111111111111",
                "expires_ts": now_s + 36000, "swap_version": 2, "release": "attested",
            }

        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {"POASWAP_HOME": td}):
            buf = io.StringIO()
            with (
                mock.patch.object(poaswap_exec, "load_wallet", return_value=("k01", {"address": "poa1TakerAddr"})),
                mock.patch.object(poaswap_exec, "list_sc_takes", return_value=[]),
                mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "OK_V2", {})),
                mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, {})),
                mock.patch.object(poaswap_exec, "rest_get", return_value=(200, book_doc)),
                mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", side_effect=_fake_inspect),
                mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "chain_key": "solana", "addr": "11111111111111111111111111111111", "verified": True}),
                mock.patch.object(poaswap_exec, "_find_vault_crypto_alias_by_addr", return_value="sol-main"),
                mock.patch.object(poaswap_wallet, "load_crypto_wallet", return_value=("sol-main", {"chain": "solana", "address": "11111111111111111111111111111111", "label": "SOL Main"})),
                mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 500_000_000, "sol": "0.5"}),
                contextlib.redirect_stdout(buf),
            ):
                rc = poaswap_exec.cmd_sc_swap_take(argparse.Namespace(
                    offer=None, auto=True, pair="SOL-solana", count=1, max_price=None,
                    cheapest_only=True, exclude_maker=None, include_voided_makers=False,
                    skip_afk=False, wallet="k01", from_crypto=None, nonce_slot=None,
                    allow_recent_blockhash=False, dry_run=True, confirm=None, notify=False,
                ))
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["offers"][0]["offer_id"], oid_ok)

            buf_typo = io.StringIO()
            typo_oid = "e2c268d10570" + "f" * 52
            with (
                mock.patch.object(poaswap_exec, "load_wallet", return_value=("k01", {"address": "poa1TakerAddr"})),
                mock.patch.object(poaswap_exec, "list_sc_takes", return_value=[]),
                mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "OK_V2", {})),
                mock.patch.object(poaswap_exec, "rest_get", return_value=(200, book_doc)),
                mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", side_effect=RuntimeError("OFFER_NOT_FOUND: HTTP 404")),
                contextlib.redirect_stdout(buf_typo),
            ):
                rc_t = poaswap_exec.cmd_sc_swap_take(argparse.Namespace(
                    offer=typo_oid, auto=False, pair="SOL-solana", count=1, max_price=None,
                    cheapest_only=False, exclude_maker=None, include_voided_makers=False,
                    skip_afk=False, wallet="k01", from_crypto=None, nonce_slot=None,
                    allow_recent_blockhash=False, dry_run=True, confirm=None, notify=False,
                ))
            self.assertEqual(rc_t, 2)
            self.assertEqual(json.loads(buf_typo.getvalue())["did_you_mean"], oid_ok)

    def test_live_account_balance_portfolio_and_tx_links(self):
        import argparse
        import contextlib
        import io
        import poaswap_cli
        import poaswap_keys
        import poaswap_wallet
        import poaswap_watch

        addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
        fill_id = "86769d3451190f24f8162149984b965de4fbcecedd682d8eab485faa85639484"
        sol_sig = "5LgTN1NQ5JAvm4SYdGf1wT2VgW6ruJjvPsuvpEP3UTpTteimDA5Y2WfciJwd9GzcJWpxr7ibCRzyxwKSHJ248NqH"
        oid = "19b463741527" + "a" * 52
        oid_void = "5810ed160bee" + "b" * 52
        now_s = int(time.time())

        def _fake_get(url, timeout=10):
            if "/api/explorer/address/" in url:
                return 200, {"address": addr, "balance": "9175.005000", "next_nonce": 82, "txs": []}, {}
            if "/api/account/" in url:
                return 200, {"balance": "299979175.005000", "spendable": "299979175.005000", "locked": "0.000000", "next_nonce": 83}, {}
            return 404, {}, {}

        with mock.patch.object(poaswap_keys, "http_get_json_with_headers", side_effect=_fake_get):
            st = poaswap_keys.fetch_address_state(addr, include_checkpoint_health=False)
        self.assertTrue(st["ok"])
        self.assertEqual(st["checkpointed_poa"], "9175.005000")
        self.assertEqual(st["effective_spendable_poa"], "9175.005000")
        self.assertEqual(st["live_spendable_poa"], "299979175.005000")
        self.assertEqual(st["balance_source"], "live")

        def _fake_get_only_live(url, timeout=10):
            if "/api/account/" in url:
                return 200, {"balance": "299979175.005000", "spendable": "299979175.005000", "locked": "0.000000", "next_nonce": 83}, {}
            return 503, {"error": "busy"}, {}

        with mock.patch.object(poaswap_keys, "http_get_json_with_headers", side_effect=_fake_get_only_live):
            st2 = poaswap_keys.fetch_address_state(addr, include_checkpoint_health=False)
        self.assertTrue(st2["ok"])
        self.assertEqual(st2["balance_source"], "live_account_only")
        self.assertEqual(st2["live_spendable_poa"], "299979175.005000")

        fake_takes = [
            {
                "offer_id": oid,
                "stage": "fill_submitted",
                "taker_wallet": "k01",
                "taker_address": addr,
                "poa_amount": "36000000.000000",
                "taker_receives_poa": "35640000.000000",
                "want_amount": "0.0792",
                "asset": "SOL",
                "chain": "solana",
                "fill_txid": fill_id,
                "ref": sol_sig,
                "updated_at": now_s - 3600,
            },
            {
                "offer_id": oid_void,
                "stage": "voided",
                "taker_wallet": "k01",
                "taker_address": addr,
                "poa_amount": "35000000.000000",
                "taker_receives_poa": "34650000.000000",
                "want_amount": "0.077",
                "asset": "SOL",
                "chain": "solana",
                "updated_at": now_s - 1800,
            },
        ]
        cw_map = {
            f"sol-0{i}": {"alias": f"sol-0{i}", "label": f"SOL 0{i}", "chain": "solana", "address": f"EmptySol{i:02d}11111111111111111111111"}
            for i in range(1, 7)
        }
        cw_map["sol-main"] = {"alias": "sol-main", "label": "SOL Main", "chain": "solana", "address": "1xFxjDVjPkasHvxaecLkSFpvimcb92eDDGKvvek9bvW"}

        def _fake_sol_bal(a):
            if "1xFxj" in a:
                return {"ok": True, "lamports": 375_573_331, "sol": "0.375573331", "usdc": "0"}
            return {"ok": True, "lamports": 0, "sol": "0", "usdc": "0"}

        buf = io.StringIO()
        with (
            mock.patch.object(poaswap_cli, "_load_index", return_value={"default": "k01", "wallets": {"k01": {"address": addr}}}),
            mock.patch.object(poaswap_cli, "_load_hosted_index", return_value={"default": None, "accounts": {}}),
            mock.patch.object(poaswap_cli, "inspect_checkpoint_health", return_value={"checkpoint_age_min": 67}),
            mock.patch.object(poaswap_cli, "fetch_address_state", return_value=st),
            mock.patch.object(poaswap_cli, "rest_get", return_value=(200, {"market": {"best_ask": {"per_1m_poa": 0.0022, "asset": "SOL"}}})),
            mock.patch.object(poaswap_cli, "load_watch_queue", return_value={"swaps": {}, "items": {}, "jobs": {}}),
            mock.patch.object(poaswap_exec, "list_sc_takes", return_value=fake_takes),
            mock.patch.object(poaswap_wallet, "load_crypto_index", return_value={"defaults": {"solana": "sol-01"}, "wallets": cw_map}),
            mock.patch.object(poaswap_wallet, "fetch_sol_balances", side_effect=_fake_sol_bal),
            contextlib.redirect_stdout(buf),
        ):
            rc_p = poaswap_cli.cmd_portfolio(argparse.Namespace(card=True))
        self.assertEqual(rc_p, 0)
        card = buf.getvalue()
        self.assertIn("POA Spendable (Live):", card)
        self.assertIn("299,979,175", card)
        self.assertIn("Checkpointed:", card)
        self.assertIn("Recent Swap Fills (24h · 1 fill(s))", card)
        self.assertIn("k01 (poa1FC", card)
        self.assertIn(f"https://poascan.io/tx/{fill_id}", card)
        self.assertIn(f"https://solscan.io/tx/{sol_sig}", card)
        self.assertIn("SOL Main", card)
        self.assertLess(card.index("SOL Main"), card.index("SOL 02"))

        prog_txt, _, has_active = poaswap_exec.render_sc_takes_progress_card(fake_takes, now_ts=now_s)
        self.assertFalse(has_active)
        self.assertIn("1 filled · 1 expired in 24h", prog_txt)
        self.assertIn("Total Received (24h): +35,640,000 POA net", prog_txt)
        self.assertIn(f"https://poascan.io/tx/{fill_id}", prog_txt)
        self.assertIn(f"https://solscan.io/tx/{sol_sig}", prog_txt)
        self.assertNotIn("+34,650,000 POA", prog_txt)
        self.assertIn("voided", prog_txt)

        v2_take = {
            "offer_id": oid,
            "stage": "v2_landed",
            "taker_wallet": "k01",
            "taker_address": addr,
            "taker_receives_poa": "35640000.000000",
            "want_amount": "0.0792",
            "asset": "SOL",
            "chain": "solana",
            "fill_txid": fill_id,
            "ref": sol_sig,
        }
        sent = []
        with (
            mock.patch.object(poaswap_exec, "list_sc_takes", return_value=[v2_take]),
            mock.patch.object(poaswap_exec, "poll_sc_take_v2", return_value={"status": "fill_submitted", "fill_txid": fill_id, "take": v2_take}),
            mock.patch.object(poaswap_exec, "save_sc_take"),
            mock.patch.object(poaswap_watch, "http_request_json", return_value=(200, {"spendable": "299979175.005000"}, {})),
            mock.patch.object(poaswap_watch, "send_preset", side_effect=lambda p, text="": sent.append((p, text)) or {"ok": True}),
            mock.patch.object(poaswap_watch, "heal_stale_approvals_and_queue", return_value={"healed": False}),
            mock.patch.object(poaswap_exec, "load_buy_queue", return_value={}),
        ):
            poaswap_watch.process_sc_takes({"swaps": {}})
        self.assertEqual(len(sent), 1)
        alert_txt = sent[0][1]
        self.assertIn("Swap v2 Fill Complete", alert_txt)
        self.assertIn("k01 (poa1FC", alert_txt)
        self.assertIn("299,979,175", alert_txt)
        self.assertIn(f"https://poascan.io/tx/{fill_id}", alert_txt)
        self.assertIn(f"https://solscan.io/tx/{sol_sig}", alert_txt)

    def test_view_all_fills_and_expanded_progress_card(self):
        import poaswap_cli

        addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
        now_s = int(time.time())
        takes_8 = [
            {
                "offer_id": f"{i:02d}" + "a" * 62,
                "stage": "fill_submitted",
                "taker_wallet": "k01",
                "taker_address": addr,
                "poa_amount": "36000000.000000",
                "taker_receives_poa": "35640000.000000",
                "want_amount": "0.0792",
                "asset": "SOL",
                "chain": "solana",
                "fill_txid": f"{i:02d}" + "b" * 62,
                "ref": f"{i}Sig111111111111111111111111111111111111111111",
                "updated_at": now_s - (i * 120),
            }
            for i in range(1, 9)
        ]
        prog_txt, prog_rows, has_act = poaswap_exec.render_sc_takes_progress_card(takes_8, now_ts=now_s)
        self.assertFalse(has_act)
        self.assertIn("8 filled · 0 expired in 24h", prog_txt)
        for i in range(1, 9):
            self.assertIn(f"{i:02d}aaaa", prog_txt)
        cbs = [b["callback_data"] for r in prog_rows for b in r]
        self.assertIn("psw:fills_all", cbs)

        all_txt, all_rows = poaswap_exec.render_all_fills_card(takes_8, now_ts=now_s)
        self.assertIn("All Swap Fills (24h · 8 filled", all_txt)
        self.assertIn("285,120,000 POA net", all_txt)
        self.assertLessEqual(len(all_txt), 3650)
        for i in range(1, 9):
            self.assertIn(f"#{i} ", all_txt)
            self.assertIn(f"https://poascan.io/tx/{i:02d}" + "b" * 62, all_txt)
        for r in all_rows:
            for b in r:
                self.assertTrue(b["callback_data"].startswith("psw:"))
                self.assertLessEqual(len(b["callback_data"].encode("utf-8")), 64)

        mod = _load_inline_plugin()
        with mock.patch.object(poaswap_exec, "list_sc_takes", return_value=takes_8):
            res = mod._execute_psw_action("psw:fills_all")
        self.assertTrue(res["ok"])
        self.assertIn("All Swap Fills", res["text"])
        self.assertTrue(any(b["callback_data"] == "psw:portfolio" for r in res["inline_rows"] for b in r))

        with mock.patch.object(poaswap_cli, "cmd_portfolio", return_value=0):
            res_pf = mod._execute_psw_action("psw:portfolio")
        self.assertTrue(res_pf["ok"])
        self.assertTrue(any(b["callback_data"] == "psw:fills_all" for r in res_pf["inline_rows"] for b in r))
        self.assertEqual(mod._describe_action("psw:fills_all")["short"], "Loading All Swap Fills")

    def test_link_chain_skips_already_verified_and_replaces_stale_prompt(self):
        import poaswap_wallet

        poa_addr = "poa184PHx5R2eoDGr54zUbMv4Abjhb1wrU7jY4oo8vCJ2A3p"
        sol_addr = "D9naGriQXAhCemELF65L5kATtZmfzxJ87y2vcCpPyMVX"
        mod = _load_inline_plugin()
        with (
            mock.patch.object(poaswap_exec, "load_wallet", return_value=("k02", {"address": poa_addr})),
            mock.patch.object(poaswap_wallet, "load_crypto_wallet", return_value=("sol-01", {"chain": "solana", "address": sol_addr})),
            mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "verified": True, "addr": sol_addr}),
            mock.patch.object(poaswap_exec, "cmd_sc_chains_update") as m_upd,
        ):
            r1 = mod._execute_psw_action("psw:link_chain:k02:sol-01")
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["mode"], "edit")
        self.assertIn("Already Linked & Verified", r1["text"])
        m_upd.assert_not_called()

        def _fake_stage(_args):
            print(json.dumps({"ok": True, "replaced_pending_wallet": "k01"}))
            return 0

        with (
            mock.patch.object(poaswap_exec, "load_wallet", return_value=("k02", {"address": poa_addr})),
            mock.patch.object(poaswap_wallet, "load_crypto_wallet", return_value=("sol-01", {"chain": "solana", "address": sol_addr})),
            mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "verified": False, "addr": sol_addr}),
            mock.patch.object(poaswap_exec, "cmd_sc_chains_update", side_effect=_fake_stage),
        ):
            r2 = mod._execute_psw_action("psw:link_chain:k02:sol-01")
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["mode"], "edit")
        self.assertIn("Approval Card Sent Below", r2["text"])
        self.assertIn("Replaced unapproved card: k01", r2["text"])

    def test_stacked_order_consolidation_and_silent_auto_resign(self):
        import poaswap_watch

        addr1 = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
        addr3 = "poa1CgUKXbGPibjxYUdmNLaYnKn3h77azTBmPpYFrsGC7Jrh"
        now_s = int(time.time())

        rec_p = {"offer_id": "182ea1" + "a" * 58, "taker_wallet": "k04", "chain": "solana", "ref": "sig1", "raw_b64": "AAAA"}
        with (
            mock.patch.object(poaswap_exec, "load_wallet", return_value=("k04", {"address": addr3, "privkey": b"\x01" * 32})),
            mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(112, now_s, [])),
        ):
            rp = poaswap_exec.resign_sc_take_v2(rec_p)
        self.assertFalse(rp["ok"])
        self.assertEqual(rp["code"], "UPSTREAM_UNAVAILABLE")

        t_fill_1 = {"offer_id": "aa" + "1" * 62, "stage": "v2_landed", "taker_wallet": "k01", "taker_address": addr1, "taker_receives_poa": "37620000.000000", "want_amount": "0.0836", "asset": "SOL", "chain": "solana", "fill_txid": "f1" + "0" * 62, "ref": "r1", "created_at": now_s - 500}
        t_fill_2 = {"offer_id": "bb" + "2" * 62, "stage": "v2_landed", "taker_wallet": "k03", "taker_address": addr3, "taker_receives_poa": "38610000.000000", "want_amount": "0.0858", "asset": "SOL", "chain": "solana", "fill_txid": "f2" + "0" * 62, "ref": "r2", "created_at": now_s - 490}
        t_auto_1 = {"offer_id": "cc" + "3" * 62, "stage": "v2_landed", "taker_wallet": "k03", "taker_address": addr3, "taker_receives_poa": "36630000.000000", "want_amount": "0.0814", "asset": "SOL", "chain": "solana", "ref": "r3", "auto_resign_attempts": 0, "created_at": now_s - 480}
        t_auto_2 = {"offer_id": "dd" + "4" * 62, "stage": "v2_landed", "taker_wallet": "k03", "taker_address": addr3, "taker_receives_poa": "990000.000000", "want_amount": "0.0028", "asset": "SOL", "chain": "solana", "ref": "r4", "auto_resign_attempts": 0, "created_at": now_s - 470}
        t_man_1 = {"offer_id": "ee" + "5" * 62, "stage": "v2_landed", "taker_wallet": "k01", "taker_address": addr1, "taker_receives_poa": "99000000.000000", "want_amount": "0.23", "asset": "SOL", "chain": "solana", "ref": "r5", "auto_resign_attempts": 3, "created_at": now_s - 900}

        def _fake_poll(rec, min_interval_s=15):
            oid = rec["offer_id"]
            if oid.startswith(("aa", "bb")):
                rec["stage"] = "fill_submitted"
                return {"status": "fill_submitted", "fill_txid": rec["fill_txid"], "take": rec}
            return {"status": "v2_resign_needed", "error": "Payment landed; fill receipt missing (nonce collision — safe to re-sign, 0 extra SOL)", "take": rec}

        inline_sent = []
        presets_sent = []
        with (
            mock.patch.object(poaswap_exec, "list_sc_takes", return_value=[t_fill_1, t_fill_2, t_auto_1, t_auto_2, t_man_1]),
            mock.patch.object(poaswap_exec, "poll_sc_take_v2", side_effect=_fake_poll),
            mock.patch.object(poaswap_exec, "resign_sc_take_v2", return_value={"ok": True, "nonce": 97}) as m_resign,
            mock.patch.object(poaswap_exec, "save_sc_take"),
            mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card"),
            mock.patch.object(poaswap_exec, "load_buy_queue", return_value={}),
            mock.patch.object(poaswap_watch, "heal_stale_approvals_and_queue", return_value={"healed": False}),
            mock.patch.object(poaswap_watch, "http_request_json", return_value=(200, {"spendable": "500000000.000000"}, {})),
            mock.patch.object(poaswap_watch, "send_inline", side_effect=lambda txt, rows: inline_sent.append((txt, rows)) or {"ok": True}),
            mock.patch.object(poaswap_watch, "send_preset", side_effect=lambda p, text="": presets_sent.append((p, text)) or {"ok": True}),
        ):
            rep = poaswap_watch.process_sc_takes({"swaps": {}})

        self.assertEqual(m_resign.call_count, 1)
        self.assertEqual(rep["auto_resigned"], 1)
        self.assertEqual(rep["v2_filled"], 2)
        self.assertEqual(rep["manual_resign"], 1)
        self.assertEqual(len(presets_sent), 0)
        self.assertEqual(len(inline_sent), 2)
        self.assertIn("2 Stacked Swap v2 Fills Complete", inline_sent[0][0])
        self.assertIn("76,230,000 POA net", inline_sent[0][0])
        self.assertIn("1 Paid Swap v2 Order(s) Need Manual Re-Sign", inline_sent[1][0])
        self.assertNotIn("run sc-v2-resign", inline_sent[1][0])
        self.assertNotIn(". —", inline_sent[1][0])

        ptxt, prows, has_act = poaswap_exec.render_sc_takes_progress_card(
            [
                {"offer_id": "11" + "a" * 62, "stage": "fill_submitted", "taker_wallet": "k01", "taker_receives_poa": "37620000.000000", "want_amount": "0.0836", "asset": "SOL", "updated_at": now_s - 60},
                t_auto_1, t_auto_2, t_man_1,
            ],
            now_ts=now_s,
        )
        self.assertTrue(has_act)
        self.assertIn("Settled (24h): 1 fill(s)", ptxt)
        self.assertIn("Paid — Releasing: 3", ptxt)
        self.assertIn("Needs Manual Re-Sign: 1", ptxt)
        self.assertIn("psw:v2_resign", [b["callback_data"] for r in prows for b in r])

        q_sw = {
            "swaps": {
                "s1": {"offer_id": "1" * 64, "role": "maker", "account_alias": "k05", "poa_amount": "1000000", "want_summary": "0.003 SOL", "last_stage": "open", "next_poll_ts": 0},
                "s2": {"offer_id": "2" * 64, "role": "maker", "account_alias": "k06", "poa_amount": "2000000", "want_summary": "0.006 SOL", "last_stage": "open", "next_poll_ts": 0},
            }
        }
        sw_sent = []
        with (
            mock.patch.object(poaswap_watch, "_fetch_live_swaps_map", return_value={"1" * 64: {"state": "filled", "poa_locked": "1000000"}, "2" * 64: {"state": "filled", "poa_locked": "2000000"}}),
            mock.patch.object(poaswap_watch, "send_preset", side_effect=lambda p, text="": sw_sent.append((p, text)) or {"ok": True}),
            mock.patch.object(poaswap_watch, "notify_process_completed") as m_npc,
        ):
            r_sw = poaswap_watch.process_swaps(q_sw)
        self.assertEqual(r_sw["retired"], 2)
        m_npc.assert_not_called()
        self.assertEqual(len(sw_sent), 1)
        self.assertIn("2 Stacked Swap Order(s) Settled", sw_sent[0][1])
        self.assertIn("3,000,000 POA", sw_sent[0][1])

        t_rl1 = {"offer_id": "ff" + "6" * 62, "stage": "v2_landed", "taker_wallet": "k03", "taker_address": addr3, "taker_receives_poa": "990000.000000", "want_amount": "0.0028", "asset": "SOL", "chain": "solana", "ref": "r6", "auto_resign_attempts": 2, "created_at": now_s - 600}
        t_rl2 = {"offer_id": "ee" + "7" * 62, "stage": "v2_landed", "taker_wallet": "k01", "taker_address": addr1, "taker_receives_poa": "990000.000000", "want_amount": "0.0028", "asset": "SOL", "chain": "solana", "ref": "r7", "auto_resign_attempts": 0, "created_at": now_s - 590}
        q_rl = {"swaps": {}}
        with (
            mock.patch.object(poaswap_exec, "list_sc_takes", return_value=[t_rl1, t_rl2]),
            mock.patch.object(poaswap_exec, "poll_sc_take_v2", return_value={"status": "v2_resign_needed", "error": "missing receipt", "take": t_rl1}),
            mock.patch.object(poaswap_exec, "resign_sc_take_v2", return_value={"ok": False, "code": "RESIGN_FAILED", "http_status": 429, "error": "rate limited"}) as m_rl,
            mock.patch.object(poaswap_exec, "save_sc_take"),
            mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card"),
            mock.patch.object(poaswap_exec, "load_buy_queue", return_value={}),
            mock.patch.object(poaswap_watch, "heal_stale_approvals_and_queue", return_value={"healed": False}),
            mock.patch.object(poaswap_watch, "send_inline") as m_si_rl,
        ):
            rep_rl = poaswap_watch.process_sc_takes(q_rl)
        self.assertEqual(m_rl.call_count, 1)
        self.assertEqual(t_rl1["auto_resign_attempts"], 2)
        self.assertEqual(rep_rl["manual_resign"], 0)
        self.assertGreaterEqual(rep_rl.get("rate_limit_backoff_s", 0), 850)
        self.assertIn("v2_resign_backoff_until", q_rl)
        m_si_rl.assert_not_called()

        rl_txt, _, _ = poaswap_exec.render_sc_takes_progress_card([t_rl1], now_ts=now_s)
        self.assertIn("rate-limited — cooling off", rl_txt)
        self.assertNotIn("— releasing", rl_txt)


if __name__ == "__main__":
    unittest.main()
