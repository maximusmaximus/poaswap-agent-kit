#!/usr/bin/env python3
"""Unit tests for the PoA Accounts Tracker client, OPSEC guards, diffing & TG buttons."""

import json
import sys
import tempfile
import unittest
import unittest.mock as mock
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import poa_tracker
from poa_crypto import redact_secrets

try:
    import poaswap_notify as _notify  # type: ignore
except ImportError:
    import poa_notify as _notify  # type: ignore


class TestPoaTracker(unittest.TestCase):
    def test_extract_link_token_and_redaction(self):
        fake_lnk = "poalnk_" + ("a1b2c3d4" * 8)
        fake_ses = "poases_" + ("f0e1d2c3" * 8)
        url = f"https://tracker.example.com/agent#t={fake_lnk}"
        self.assertEqual(poa_tracker.extract_link_token(url), fake_lnk)
        self.assertEqual(poa_tracker.extract_link_token(fake_lnk), fake_lnk)
        with self.assertRaises(ValueError):
            poa_tracker.extract_link_token("https://example.com/no-token")

        mixed = f"link={fake_lnk} session={fake_ses}"
        scrubbed = redact_secrets(mixed)
        self.assertNotIn(fake_lnk, scrubbed)
        self.assertNotIn(fake_ses, scrubbed)
        self.assertIn("poalnk_<REDACTED>", scrubbed)
        self.assertIn("poases_<REDACTED>", scrubbed)

    def test_token_in_url_and_secret_content_blocked(self):
        with self.assertRaises(poa_tracker.TrackerError):
            poa_tracker._raw_http("GET", "/api/agent/accounts?t=poalnk_12345678901234567890", bearer="x")
        with self.assertRaises(ValueError):
            poa_tracker._reject_secret_content("notes", "my key is pk_12345678901234567890")
        with self.assertRaises(ValueError):
            poa_tracker._reject_secret_content("notes", "0x" + ("ab" * 32))

    def test_auto_reexchange_on_401_and_revoked_link_stops(self):
        fake_lnk = "poalnk_" + ("11223344" * 8)
        fake_ses1 = "poases_" + ("55667788" * 8)
        fake_ses2 = "poases_" + ("99aabbcc" * 8)

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            poa_tracker._atomic_write_0600(
                poa_tracker.auth_path(sd),
                {
                    "base_url": "https://tracker.example.com",
                    "link_token": fake_lnk,
                    "access_token": fake_ses1,
                    "expires_at_ts": 9999999999,
                    "scope": "manage",
                },
            )
            calls = []

            def _fake_http(method, path, *, bearer, body=None, timeout=15.0):
                calls.append((method, path, bearer))
                if path == "/api/agent/accounts" and bearer == fake_ses1:
                    return 401, {"error": "expired"}
                if path == "/agent/session" and bearer == fake_lnk:
                    return 200, {"access_token": fake_ses2, "expires_in": 3600, "scope": "manage"}
                if path == "/api/agent/accounts" and bearer == fake_ses2:
                    return 200, {"updated_at": "2026-12-01T00:00:00Z", "accounts": [{"id": "main-treasury", "label": "Main Treasury", "group": "Treasury", "balance": "1000", "core": True}]}
                return 500, {}

            with mock.patch.object(poa_tracker, "_raw_http", side_effect=_fake_http):
                code, resp = poa_tracker.api_call("GET", "/api/agent/accounts", state_dir=sd)
                self.assertEqual(code, 200)
                self.assertEqual(len(resp["accounts"]), 1)
                self.assertEqual(calls[0][2], fake_ses1)
                self.assertEqual(calls[1][1], "/agent/session")
                self.assertEqual(calls[2][2], fake_ses2)

            # Revoked link returns 401 -> stops with LINK_REVOKED_OR_EXPIRED
            with mock.patch.object(poa_tracker, "_raw_http", return_value=(401, {"error": "revoked"})):
                with self.assertRaises(poa_tracker.TrackerError) as ctx:
                    poa_tracker.exchange_session(fake_lnk, state_dir=sd)
                self.assertEqual(ctx.exception.code, "LINK_REVOKED_OR_EXPIRED")

    def test_snapshot_diff_and_cards_hide_main_treasury_address(self):
        prev = {
            "updated_at": "2026-12-01T00:00:00Z",
            "accounts": [
                {"id": "main-treasury", "label": "Main Treasury", "group": "Treasury", "balance": "1000000", "total": 5, "listed": 0, "auctioned": 0, "core": True},
                {"id": "dt1", "label": "DT1", "group": "Domains Testing", "balance": "5000", "total": 9, "listed": 4, "auctioned": 1, "core": True, "prefix": "poa15kUY..."},
            ],
        }
        curr = {
            "updated_at": "2026-12-01T01:00:00Z",
            "accounts": [
                {"id": "main-treasury", "label": "Main Treasury", "group": "Treasury", "balance": "1000000.5", "total": 5, "listed": 0, "auctioned": 0, "core": True},
                {"id": "dt1", "label": "DT1", "group": "Domains Testing", "balance": "5500", "total": 10, "listed": 3, "auctioned": 1, "core": True, "prefix": "poa15kUY..."},
                {"id": "poaswap-1", "label": "POASwap Desk", "group": "POASwap Agent", "balance": "100", "total": 0, "listed": 0, "auctioned": 0, "core": False},
            ],
        }
        d = poa_tracker.diff_snapshots(prev, curr, min_balance_delta_poa=Decimal("100"))
        self.assertTrue(d["has_changes"])
        self.assertEqual(d["added"], ["POASwap Desk"])
        # Main Treasury 0.5 POA dust ignored; DT1 +500 POA & domain/listing change reported
        self.assertEqual(len(d["changes"]), 1)
        self.assertIn("DT1", d["changes"][0])
        self.assertIn("domains 9→10", d["changes"][0])

        card = poa_tracker.format_accounts_card(curr)
        self.assertIn("PoA Accounts Tracker (3 accounts)", card)
        self.assertIn("Main Treasury", card)
        self.assertGreater(poa_tracker._parse_iso_ts("2026-11-30 22:08:05 PST"), 1700000000)
        pst_card = poa_tracker.format_accounts_card({"updated_at": "2026-11-30 22:08:05 PST", "accounts": curr["accounts"]})
        self.assertIn("Snapshot: 2026-11-30 22:08:05 PST", pst_card)
        detail = poa_tracker.format_account_detail_card(curr["accounts"][0])
        self.assertNotIn("Address:", detail)
        self.assertNotIn("Prefix:", detail)

    def test_kitchen_sink_and_tracker_presets_and_picker(self):
        ks_labels = [b["text"] for r in _notify.KITCHEN_SINK_KEYBOARD for b in r]
        self.assertIn("📒 Accounts Tracker", ks_labels)
        self.assertIn("tracker", _notify.PRESETS)
        self.assertIn("confirm-tracker", _notify.PRESETS)

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            (sd / "tracker_snapshot.json").write_text(
                json.dumps(
                    {
                        "updated_at": "2026-12-01T00:00:00Z",
                        "accounts": [
                            {"id": "main-treasury", "label": "Main Treasury", "group": "Treasury"},
                            {"id": "dt1", "label": "DT1", "group": "Domains Testing"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            captured = {}

            def _fake_send(text, **kwargs):
                captured["text"] = text
                captured["markup"] = kwargs.get("reply_markup")
                return {"ok": True, "mocked": True}

            with mock.patch.object(_notify, "send_telegram", side_effect=_fake_send):
                res = _notify.pick_tracker_account_buttons(state_dir=sd, question="📒 Pick account:")
                self.assertTrue(res.get("ok"))
                labels = [b["text"] for r in captured["markup"]["keyboard"] for b in r]
                self.assertIn("📒 Main Treasury (Treasury)", labels)
                self.assertIn("📒 DT1 (Domains Testing)", labels)


if __name__ == "__main__":
    unittest.main()
