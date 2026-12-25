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
            self.assertIn("Swap v1 Paused", txt)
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
        self.assertFalse(ok)
        self.assertIn("SWAPS_UPGRADING_V2", msg)
        self.assertTrue(diag.get("v2_write_ok"))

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


if __name__ == "__main__":
    unittest.main()
