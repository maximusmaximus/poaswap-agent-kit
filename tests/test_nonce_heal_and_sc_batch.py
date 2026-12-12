#!/usr/bin/env python3
"""Unit tests for receipt-first nonce resolution, bad-nonce self-heal, dry-run retries, and sc batch commands."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "bin"))

import poa_chain_crypto
import poa_confirm
import poa_crypto
import poa_tx_guard
import poaswap_exec
import poaswap_keys
import poaswap_wallet

PID_A = "a" * 64
PID_B = "b" * 64
TX_OLD = "1" * 64
TX_NEW = "2" * 64


class TestNonceHelpersAndHints(unittest.TestCase):
    def test_extract_bad_nonce_expected_json_and_regex(self) -> None:
        self.assertEqual(
            poa_tx_guard.extract_bad_nonce_expected(
                {"error": "bad nonce 64 (expected 65)", "next_nonce": 65, "hint": "stale nonce"}
            ),
            65,
        )
        self.assertEqual(
            poa_tx_guard.extract_bad_nonce_expected({"error": "bad nonce 64 (expected 67)"}),
            67,
        )
        self.assertEqual(
            poa_tx_guard.extract_bad_nonce_expected({"message": "expected nonce 12"}),
            12,
        )
        self.assertIsNone(poa_tx_guard.extract_bad_nonce_expected({"error": "insufficient balance", "next_nonce": 9}))
        self.assertIsNone(poa_tx_guard.extract_bad_nonce_expected({"error": "bad signature"}))

    def test_local_journal_next_nonce_expires_stale_unseen_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            jdir = poaswap_keys.tx_journal_dir(sd)
            addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
            now = 1_800_000_000
            # Old confirmed nonce 10 always counts
            (jdir / "c.json").write_text(
                json.dumps({"state": "INCLUDED_OPEN_WINDOW", "created_at": now - 7200, "body": {"from": addr, "nonce": 10}})
            )
            # Stale unseen nonce 20 (> 900s old) must expire so it cannot wedge the wallet
            (jdir / "stale.json").write_text(
                json.dumps({"state": "BROADCAST_UNKNOWN", "created_at": now - 3600, "body": {"from": addr, "nonce": 20}})
            )
            self.assertEqual(poa_tx_guard.local_journal_next_nonce(addr, state_dir=sd, now=now), 11)

            # Fresh unseen nonce 12 (<= 900s old) still protects the in-flight slot
            (jdir / "fresh.json").write_text(
                json.dumps({"state": "BROADCAST_UNKNOWN", "created_at": now - 100, "body": {"from": addr, "nonce": 12}})
            )
            self.assertEqual(poa_tx_guard.local_journal_next_nonce(addr, state_dir=sd, now=now), 13)
            self.assertTrue(poa_tx_guard.has_recent_local_nonce(addr, 12, max_age_s=120, state_dir=sd, now=now))
            self.assertFalse(poa_tx_guard.has_recent_local_nonce(addr, 10, max_age_s=120, state_dir=sd, now=now))

    def test_nonce_hint_cache_monotonic_replace_and_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
            now = 1_800_000_000
            poa_tx_guard.record_nonce_hint(addr, 65, state_dir=sd, now=now)
            self.assertEqual(poa_tx_guard.get_nonce_hint(addr, state_dir=sd, now=now + 60), 65)
            poa_tx_guard.record_nonce_hint(addr, 64, replace=False, state_dir=sd, now=now + 61)
            self.assertEqual(poa_tx_guard.get_nonce_hint(addr, state_dir=sd, now=now + 62), 65)
            poa_tx_guard.record_nonce_hint(addr, 64, replace=True, state_dir=sd, now=now + 63)
            self.assertEqual(poa_tx_guard.get_nonce_hint(addr, state_dir=sd, now=now + 64), 64)
            self.assertEqual(poa_tx_guard.get_nonce_hint(addr, max_age_s=300, state_dir=sd, now=now + 1000), 0)


class TestResolveAndNonceHeal(unittest.TestCase):
    def test_fetch_shared_chain_tip_uses_explorer_txs_not_dead_tips(self) -> None:
        seen_urls = []

        def fake_get(url, timeout=12):
            seen_urls.append(url)
            if url.endswith("/api/status"):
                return 200, {"checkpoint": {"cutoff": {"ts": 1_796_870_000}}}, {}
            if url.endswith("/api/explorer/txs"):
                return 200, [{"id": "c" * 64, "final": 0}, {"id": PID_A, "final": 1}, {"id": PID_B, "final": 1}], {}
            return 404, {}, {}

        with mock.patch.object(poaswap_keys, "http_get_json_with_headers", side_effect=fake_get):
            cutoff, parents = poaswap_keys.fetch_shared_chain_tip()
        self.assertEqual(cutoff, 1_796_870_000)
        self.assertEqual(parents, [PID_A, PID_B])
        self.assertFalse(any(u.endswith("/api/tips") for u in seen_urls))

    def test_resolve_tx_params_reads_receipt_when_explorer_omits_nonces(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
            explorer_payload = {
                "address": addr,
                "balance": "400.005000",
                "txs": [
                    {"id": TX_OLD, "from_addr": addr, "ts": 100},
                    {"id": TX_NEW, "from_addr": addr, "ts": 200},
                ],
            }
            with mock.patch.object(poaswap_keys, "http_get_json_with_headers", return_value=(200, explorer_payload, {})), \
                 mock.patch.object(poaswap_keys, "fetch_receipt_guarded", return_value={"ok": True, "receipt": {"next_nonce": 66}}) as m_rcpt:
                nonce, ts, parents = poaswap_keys.resolve_tx_params(addr, state_dir=sd, tip_override=(1000, [PID_A, PID_B]))
            self.assertEqual(nonce, 66)
            self.assertGreaterEqual(ts, 1001)
            self.assertEqual(parents, [PID_A, PID_B])
            m_rcpt.assert_called_once_with(TX_NEW, state_dir=sd)

    def test_submit_dry_retries_timeout_and_honors_long_retry_after(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            body = {"from": "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ", "nonce": 66, "type": "chains-update"}
            with mock.patch.object(
                poaswap_keys,
                "http_request_json",
                side_effect=[(0, {"error": "Read timed out"}, {}), (503, {"error": "busy"}, {}), (200, {"would_accept": True}, {})],
            ) as m_post, mock.patch.object(poaswap_keys.time, "sleep") as m_sleep:
                res = poaswap_keys.submit_ledger_tx(body, PID_A, wallet_alias="k01", dry_endpoint=True, state_dir=sd)
            self.assertTrue(res["ok"])
            self.assertEqual(m_post.call_count, 3)
            self.assertEqual(m_sleep.call_count, 2)

            # Long retry_after_seconds (60s) exits fast without blocking for 60s
            with mock.patch.object(
                poaswap_keys,
                "http_request_json",
                return_value=(503, {"error": "origin busy — retry shortly", "retry_after_seconds": 60}, {}),
            ) as m_post2, mock.patch.object(poaswap_keys.time, "sleep") as m_sleep2:
                res2 = poaswap_keys.submit_ledger_tx(body, PID_A, wallet_alias="k01", dry_endpoint=True, state_dir=sd)
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["retry_after_seconds"], 60)
            m_post2.assert_called_once()
            m_sleep2.assert_not_called()

    def test_submit_live_never_retries_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            body = {"from": "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ", "nonce": 66, "type": "transfer"}
            with mock.patch.object(poaswap_keys, "http_request_json", return_value=(0, {"error": "Read timed out"}, {})) as m_post:
                res = poaswap_keys.submit_ledger_tx(body, PID_A, wallet_alias="k01", dry_endpoint=False, state_dir=sd)
            self.assertFalse(res["ok"])
            self.assertTrue(res["in_flight"])
            self.assertEqual(res["state"], poa_tx_guard.STATE_BROADCAST_UNKNOWN)
            m_post.assert_called_once()

    def test_sign_and_submit_heals_bad_nonce_and_caches_hint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
            seen_pairs = []

            def sign_fn(n, t, ps):
                seen_pairs.append((n, t))
                return {"from": addr, "nonce": n, "ts": t, "type": "chains-update"}, f"{n:064x}"

            responses = [
                (400, {"error": "bad nonce 64 (expected 65)", "next_nonce": 65, "dry": True}, {}),
                (200, {"would_accept": True, "dry": True}, {}),
            ]
            with mock.patch.object(poaswap_keys, "http_request_json", side_effect=responses):
                res, _, _, used_n = poaswap_keys.sign_and_submit_with_nonce_heal(
                    sign_fn,
                    from_address=addr,
                    wallet_alias="k01",
                    initial_nonce=64,
                    initial_ts=1_800_000_000,
                    parents=[PID_A],
                    dry_endpoint=True,
                    state_dir=sd,
                )
            self.assertTrue(res["ok"])
            self.assertEqual(used_n, 65)
            self.assertEqual(res["nonce_used"], 65)
            self.assertEqual(res["nonce_healed_from"], 64)
            self.assertEqual(seen_pairs[0][0], 64)
            self.assertEqual(seen_pairs[1][0], 65)
            self.assertGreater(seen_pairs[1][1], seen_pairs[0][1])
            self.assertEqual(poa_tx_guard.get_nonce_hint(addr, state_dir=sd), 65)

    def test_live_heal_blocks_step_down_when_recent_local_nonce_exists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            addr = "poa1FC8eoCaWNL6tYj8UXvv8k2QwMmT3HE1pFYCKQrQChguJ"
            jdir = poaswap_keys.tx_journal_dir(sd)
            (jdir / "inflight.json").write_text(
                json.dumps({"state": "BROADCAST_UNKNOWN", "created_at": int(time.time()) - 10, "body": {"from": addr, "nonce": 64}})
            )

            def sign_fn(n, t, ps):
                return {"from": addr, "nonce": n, "ts": t, "type": "transfer"}, f"{n:064x}"

            with mock.patch.object(
                poaswap_keys,
                "http_request_json",
                return_value=(400, {"error": "bad nonce 65 (expected 64)", "next_nonce": 64}, {}),
            ) as m_post:
                res, _, _, used_n = poaswap_keys.sign_and_submit_with_nonce_heal(
                    sign_fn,
                    from_address=addr,
                    wallet_alias="k01",
                    initial_nonce=65,
                    initial_ts=int(time.time()),
                    parents=[PID_A],
                    dry_endpoint=False,
                    state_dir=sd,
                )
            self.assertFalse(res["ok"])
            self.assertEqual(used_n, 65)
            m_post.assert_called_once()


class TestScChainsBatchAndNoOrphanTokens(unittest.TestCase):
    def test_failed_sc_chains_update_does_not_mint_confirm_token(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                w = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k01", w)
                args = argparse.Namespace(
                    wallet="k01",
                    chains_json='{"solana":"11111111111111111111111111111111"}',
                    proofs_json=None,
                    nonce=None,
                    dry_run=True,
                    confirm=None,
                    notify=False,
                )
                buf = io.StringIO()
                with mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(1, int(time.time()), [PID_A])), \
                     mock.patch.object(poaswap_keys, "http_request_json", return_value=(400, {"error": "invalid proof"}, {})), \
                     contextlib.redirect_stdout(buf):
                    rc = poaswap_exec.cmd_sc_chains_update(args)
                self.assertEqual(rc, 2)
                out = json.loads(buf.getvalue())
                self.assertFalse(out["ok"])
                self.assertIsNone(out["confirm_token"])
                cdir = Path(td) / "confirm"
                tok_files = [p for p in cdir.glob("*.json") if p.name != "hmac.key"] if cdir.exists() else []
                self.assertEqual(tok_files, [])
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_sc_chains_batch_dry_confirm_and_resume_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                for i in (1, 2):
                    poaswap_keys.save_wallet(f"k0{i}", poa_crypto.generate_poa_wallet())
                    poaswap_wallet.save_crypto_wallet(alias=f"sol-0{i}", chain="solana", kp=poa_chain_crypto.sol_generate_keypair())
                plan = Path(td) / "plan.csv"
                plan.write_text("wallet,crypto_wallet\nk01,sol-01\nk02,sol-02\n", encoding="utf-8")
                st_file = Path(td) / "state.json"

                def fake_post(method, url, body=None, timeout=30.0):
                    tx = body["body"]
                    if "?dry=1" in url and tx["nonce"] == 4:
                        return 400, {"error": "bad nonce 4 (expected 5)", "next_nonce": 5}, {}
                    if "?dry=1" in url:
                        return 200, {"would_accept": True}, {}
                    return 200, {"ok": True, "next_nonce": tx["nonce"] + 1}, {}

                base_args = dict(plan_file=str(plan), state_file=str(st_file), workers=2, delay=0.0, allow_partial=False, notify=False)
                buf_dry = io.StringIO()
                with mock.patch.object(poaswap_exec, "fetch_shared_chain_tip", return_value=(1000, [PID_A, PID_B])) as m_tip, \
                     mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(4, int(time.time()), [PID_A, PID_B])), \
                     mock.patch.object(poaswap_keys, "http_request_json", side_effect=fake_post), \
                     contextlib.redirect_stdout(buf_dry):
                    rc_dry = poaswap_exec.cmd_sc_chains_batch(argparse.Namespace(dry_run=True, confirm=None, **base_args))
                self.assertEqual(rc_dry, 0)
                m_tip.assert_called_once()
                dry_out = json.loads(buf_dry.getvalue())
                self.assertEqual(dry_out["ready"], 2)
                self.assertEqual(dry_out["nonces_healed"], 2)
                tok = dry_out["confirm_token"]
                self.assertTrue(tok and tok.startswith("psw1_"))

                buf_live = io.StringIO()
                with mock.patch.object(poaswap_exec, "fetch_shared_chain_tip", return_value=(1000, [PID_A, PID_B])), \
                     mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(5, int(time.time()), [PID_A, PID_B])), \
                     mock.patch.object(poaswap_keys, "http_request_json", side_effect=fake_post), \
                     contextlib.redirect_stdout(buf_live):
                    rc_live = poaswap_exec.cmd_sc_chains_batch(argparse.Namespace(dry_run=False, confirm=tok, **base_args))
                self.assertEqual(rc_live, 0)
                live_out = json.loads(buf_live.getvalue())
                self.assertEqual(live_out["submitted"], 2)

                # Re-running skips both already-completed wallets without any POST
                buf_res = io.StringIO()
                with mock.patch.object(poaswap_keys, "http_request_json", side_effect=AssertionError("should not post")), \
                     contextlib.redirect_stdout(buf_res):
                    rc_res = poaswap_exec.cmd_sc_chains_batch(argparse.Namespace(dry_run=True, confirm=None, **base_args))
                self.assertEqual(rc_res, 0)
                self.assertEqual(json.loads(buf_res.getvalue())["skipped"], 2)
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_sc_offers_batch_enforces_max_poa_cap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                poaswap_keys.save_wallet("k01", poa_crypto.generate_poa_wallet())
                poaswap_wallet.save_crypto_wallet(alias="sol-01", chain="solana", kp=poa_chain_crypto.sol_generate_keypair())
                plan = Path(td) / "offers.csv"
                plan.write_text("wallet,amount,chain,asset,want_amount,to\nk01,2000,solana,SOL,0.006,sol-01\n", encoding="utf-8")
                args = argparse.Namespace(
                    plan_file=str(plan),
                    max_poa="1500",
                    ttl=86400,
                    state_file=str(Path(td) / "os.json"),
                    workers=1,
                    delay=0.0,
                    dry_run=True,
                    confirm=None,
                    notify=False,
                )
                with self.assertRaises(ValueError) as ctx:
                    poaswap_exec.cmd_sc_offers_batch(args)
                self.assertIn("BATCH_CAP_EXCEEDED", str(ctx.exception))
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env


if __name__ == "__main__":
    unittest.main()
