#!/usr/bin/env python3
"""Unit tests for same-origin job URL guards, Idempotency-Key generation, and hosted 202/409 handling."""

import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import poa_confirm
from poa_tx_guard import load_watch_queue, validate_minepoa_job_url
from poaswap_exec import _handle_hosted_response, make_idempotency_key


class TestExecAndGuards(unittest.TestCase):
    def test_same_origin_job_url_validation(self):
        ok, resolved = validate_minepoa_job_url("/api/job/0123456789abcdef0123456789abcdef")
        self.assertTrue(ok)
        self.assertEqual(resolved, "https://minepoa.com/api/job/0123456789abcdef0123456789abcdef")

        ok2, resolved2 = validate_minepoa_job_url("https://minepoa.com/chain/poa-mainnet-1/api/job/abc123")
        self.assertTrue(ok2)
        self.assertTrue(resolved2.startswith("https://minepoa.com/chain/"))

        for bad in (
            "https://evil.example/api/job/123",
            "http://minepoa.com/api/job/123",
            "https://minepoa.com/api/hosted/me",
            "https://user:pass@minepoa.com/api/job/123",
            "/api/job/../hosted/me",
        ):
            ok_b, _ = validate_minepoa_job_url(bad)
            self.assertFalse(ok_b, f"Should reject {bad}")

    def test_idempotency_key_format_and_determinism(self):
        k1 = make_idempotency_key("take", ["main", "f" * 64, "init"])
        k2 = make_idempotency_key("take", ["main", "f" * 64, "init"])
        self.assertEqual(k1, k2)
        self.assertRegex(k1, r"^[A-Za-z0-9._:-]{1,128}$")

    def test_202_job_and_409_durable_handling(self):
        with tempfile.TemporaryDirectory() as td:
            old_env = poa_confirm.os.environ.get("POASWAP_HOME")
            poa_confirm.os.environ["POASWAP_HOME"] = td
            try:
                r202 = _handle_hosted_response(
                    code=202,
                    resp={"job_id": "abcdef1234567890abcdef1234567890", "poll_url": "/api/job/abcdef1234567890abcdef1234567890", "retry_after_seconds": 7},
                    op="hosted_swap_take",
                    account_alias="main",
                    offer_id="a" * 64,
                )
                self.assertTrue(r202["ok"])
                self.assertTrue(r202["queued"])
                # Raw job_id/poll_url must NOT be leaked in reply
                self.assertNotIn("poll_url", r202)
                self.assertNotIn("abcdef1234567890abcdef1234567890", str(r202))
                q = load_watch_queue()
                self.assertIn("abcdef1234567890abcdef1234567890", q["jobs"])

                r409 = _handle_hosted_response(
                    code=409,
                    resp={"error": "durable-in-flight: another take exists"},
                    op="hosted_swap_take",
                    account_alias="main",
                )
                self.assertFalse(r409["ok"])
                self.assertEqual(r409["code"], "DURABLE_IN_FLIGHT")
            finally:
                if old_env is None:
                    poa_confirm.os.environ.pop("POASWAP_HOME", None)
                else:
                    poa_confirm.os.environ["POASWAP_HOME"] = old_env

    def test_watchdog_checkpoint_alert_threshold_90m(self):
        from unittest import mock
        import poaswap_watchdog

        self.assertEqual(poaswap_watchdog.CHECKPOINT_STALL_ALERT_MIN, 90.0)
        st = {"alerts": {}}
        # Default (notify=False) stays silent even at 140m so non-order alerts never spam Telegram
        with mock.patch.object(
            poaswap_watchdog,
            "inspect_checkpoint_health",
            return_value={"verdict": "LAGGING_PAST_NOMINAL", "checkpoint_height": 2816849, "checkpoint_age_min": 140.0},
        ), mock.patch.object(poaswap_watchdog, "send_telegram") as m_tg:
            poaswap_watchdog.check_checkpoint(st)
            m_tg.assert_not_called()

        with mock.patch.object(
            poaswap_watchdog,
            "inspect_checkpoint_health",
            return_value={"verdict": "LAGGING_PAST_NOMINAL", "checkpoint_height": 2816849, "checkpoint_age_min": 52.0},
        ), mock.patch.object(poaswap_watchdog, "send_telegram") as m_tg:
            poaswap_watchdog.check_checkpoint(st, notify=True)
            m_tg.assert_not_called()

        with mock.patch.object(
            poaswap_watchdog,
            "inspect_checkpoint_health",
            return_value={"verdict": "LAGGING_PAST_NOMINAL", "checkpoint_height": 2816849, "checkpoint_age_min": 92.0},
        ), mock.patch.object(poaswap_watchdog, "send_telegram") as m_tg:
            poaswap_watchdog.check_checkpoint(st, notify=True)
            m_tg.assert_called_once()


if __name__ == "__main__":
    unittest.main()
