#!/usr/bin/env python3
"""Unit tests for poaswap_self_update.py, v1.1.25 CLI extras, and proof normalization."""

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

import poaswap_cli
import poaswap_exec
import poaswap_self_update


class TestPoaswapSelfUpdate(unittest.TestCase):
    def test_drift_detection_distinguishes_commit_bump_vs_contract_change(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            snap1 = {
                "fetched_at": 1_800_000_000,
                "origin": "https://poaswap.io",
                "api_version": "1.1.25",
                "commit": "aaa111",
                "route_count": 2,
                "routes": [
                    {"method": "GET", "path": "/book", "summary": "Order book"},
                    {"method": "GET", "path": "/candles", "summary": "Candles"},
                ],
                "route_keys": ["GET /book", "GET /candles"],
                "mcp_tool_count": 2,
                "mcp_tools": ["book", "stats"],
                "openapi_surface_sha256": "surf1",
                "llms_sha256": "llms1",
                "llms_bytes": 100,
                "minepoa": {"engine_sha256": "e" * 64, "params_sha256": "p" * 64, "open_epoch": 183},
            }
            d_first = poaswap_self_update.detect_upstream_drift(snap1, state_dir=sd)
            self.assertTrue(d_first["first_sync"])
            self.assertTrue(d_first["needs_docs_sync"])
            self.assertFalse(d_first["needs_contract_alert"])

            poaswap_self_update._save_snapshot_state(snap1, state_dir=sd)
            # Identical snapshot -> no sync needed
            d_same = poaswap_self_update.detect_upstream_drift(snap1, state_dir=sd)
            self.assertFalse(d_same["needs_docs_sync"])
            self.assertFalse(d_same["needs_contract_alert"])

            # Commit-only bump -> refresh docs quietly, do NOT spam Telegram contract alert
            snap_commit = dict(snap1, commit="bbb222")
            d_com = poaswap_self_update.detect_upstream_drift(snap_commit, state_dir=sd)
            self.assertTrue(d_com["commit_changed"])
            self.assertTrue(d_com["needs_docs_sync"])
            self.assertFalse(d_com["needs_contract_alert"])

            # Added route & MCP tool + version bump -> trigger contract alert
            snap_new = dict(
                snap1,
                api_version="1.1.26",
                commit="ccc333",
                route_count=3,
                route_keys=["GET /book", "GET /candles", "GET /depth"],
                mcp_tool_count=3,
                mcp_tools=["book", "depth", "stats"],
                openapi_surface_sha256="surf2",
            )
            d_new = poaswap_self_update.detect_upstream_drift(snap_new, state_dir=sd)
            self.assertTrue(d_new["api_version_changed"])
            self.assertTrue(d_new["needs_contract_alert"])
            self.assertEqual(d_new["added_routes"], ["GET /depth"])
            self.assertEqual(d_new["added_mcp_tools"], ["depth"])

    def test_render_and_write_upstream_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            sd = Path(td) / "state"
            snap = {
                "fetched_at": 1_800_000_000,
                "origin": "https://poaswap.io",
                "api_version": "1.1.25",
                "commit": "5610a6d9260a",
                "swaps_state": "live",
                "swaps_live": True,
                "open_offer_count": 79,
                "route_count": 1,
                "routes": [{"method": "GET", "path": "/candles", "summary": "OHLCV"}],
                "mcp_tool_count": 2,
                "mcp_tools": ["book", "self_custody_take"],
                "mcp_url": "https://poaswap.io/mcp",
                "llms_sha256": "abc123def456",
                "llms_bytes": 31834,
                "sdk": {"install": {"pip": "pip install poascan", "npm": "npm i @poascan/sdk"}},
            }
            live_p = poaswap_self_update.write_upstream_artifacts(
                snap,
                {"health.json": "{}\n", "llms.txt": "# POASwap\n"},
                repo_root=root,
                state_dir=sd,
                update_baseline=True,
            )
            self.assertTrue(live_p.is_file())
            self.assertTrue((root / "skills" / "poaswap-trade" / "references" / "UPSTREAM_POASWAP_PROTOCOL.md").is_file())
            txt = live_p.read_text(encoding="utf-8")
            self.assertIn("1.1.25", txt)
            self.assertIn("`self_custody_take`", txt)
            self.assertIn("`GET /candles`", txt)
            self.assertIn("pip install poascan", txt)

    def test_edit_safety_blocks_secrets_censored_models_and_sensitive_paths(self) -> None:
        self.assertTrue(poaswap_self_update.is_allowed_edit_path("skills/poaswap-trade/SKILL.md"))
        self.assertTrue(poaswap_self_update.is_allowed_edit_path("bin/poaswap_cli.py"))
        for bad in (".env", "../.env", "bin/poa_confirm.py", "bin/poaswap_exec.py", "bin/poaswap_keys.py", "tests/secret_scan.py"):
            self.assertFalse(poaswap_self_update.is_allowed_edit_path(bad))

        ok1, _ = poaswap_self_update.validate_edit_safety("skills/poaswap-trade/SKILL.md", "a", "switch to gpt-4o")
        self.assertFalse(ok1)
        fake_tok = "poalnk" + "_" + "1234567890abcdef"
        ok2, _ = poaswap_self_update.validate_edit_safety("skills/poaswap-trade/SKILL.md", "a", f"token {fake_tok}")
        self.assertFalse(ok2)
        ok3, _ = poaswap_self_update.validate_edit_safety("bin/poaswap_cli.py", "redact_secrets(x)", "str(x)")
        self.assertFalse(ok3)
        self.assertEqual(poaswap_self_update.DEFAULT_SELF_UPDATE_MODEL, "deepseek-v4-1-flash-1017-uncensored")
        self.assertEqual(poaswap_self_update.DEFAULT_FALLBACK_MODEL, "glm-5-3-flash-uncensored")


class TestProofNormalizationAndZeroDayCli(unittest.TestCase):
    def test_normalize_chains_proofs_accepts_flat_and_nested_sign_poa_owns_dict(self) -> None:
        self.assertIsNone(poaswap_exec._normalize_chains_proofs(None))
        self.assertEqual(poaswap_exec._normalize_chains_proofs({"solana": "sig123"}), {"solana": "sig123"})
        self.assertEqual(
            poaswap_exec._normalize_chains_proofs({"solana": {"message": "poa-owns:poa1abc", "signature": "sig456"}}),
            {"solana": "sig456"},
        )
        with self.assertRaises(ValueError):
            poaswap_exec._normalize_chains_proofs({"solana": {"message": "missing sig"}})

    def test_api_get_rejects_external_urls_and_traversal(self) -> None:
        for bad_path in ("https://evil.example/x", "//evil.example/x", "/../etc/passwd", "candles"):
            args = argparse.Namespace(cmd="api-get", path=bad_path, params_json=None)
            with self.assertRaises(ValueError):
                poaswap_cli.cmd_v1_extras(args)

        buf = io.StringIO()
        with mock.patch.object(poaswap_cli, "rest_get", return_value=(200, {"ok": True})) as m_get, \
             contextlib.redirect_stdout(buf):
            rc = poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="api-get", path="/api/v1/candles", params_json='{"limit":2}'))
        self.assertEqual(rc, 0)
        m_get.assert_called_once_with("/candles", {"limit": 2}, timeout=18.0)

    def test_live_my_swaps_and_batch_cancel_confirm_pending(self) -> None:
        import poa_crypto
        import poa_tx_guard
        import poaswap_keys
        import poaswap_watch

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                w1 = poa_crypto.generate_poa_wallet()
                w2 = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k02", w1, set_default=True)
                poaswap_keys.save_wallet("k03", w2)
                oid1 = "a" * 64
                oid2 = "b" * 64
                live_swaps = [
                    {"offer_id": oid1, "state": "expired", "maker": w1["address"], "poa_locked": "1500.000000", "want": {"chain": "solana", "asset": "SOL", "amount": "0.0000045"}},
                    {"offer_id": oid2, "state": "expired", "maker": w2["address"], "poa_locked": "1500.000000", "want": {"chain": "solana", "asset": "SOL", "amount": "0.0000045"}},
                ]
                poa_tx_guard.enqueue_swap_watch(offer_id=oid1, role="maker", account_alias="k02", pair="SOL-solana", poa_amount="1500", want_summary="0.0000045 SOL")
                poa_tx_guard.enqueue_swap_watch(offer_id=oid2, role="maker", account_alias="k03", pair="SOL-solana", poa_amount="1500", want_summary="0.0000045 SOL")

                # 1. Live my-swaps --card sums exact integer micros across all wallets
                buf_ms = io.StringIO()
                with mock.patch.object(poaswap_cli, "http_request_json", return_value=(200, live_swaps, {})), \
                     mock.patch.object(poaswap_cli, "rest_get", return_value=(200, {"intents": []})), \
                     contextlib.redirect_stdout(buf_ms):
                    rc_ms = poaswap_cli.cmd_my_swaps(argparse.Namespace(card=True))
                self.assertEqual(rc_ms, 0)
                self.assertIn("Expired in Escrow: 2", buf_ms.getvalue())
                self.assertIn("3,000 POA", buf_ms.getvalue())

                # 2. sc-cancels-batch --auto-expired --dry-run --offline-verify --notify stages pending_cancels_batch.json + sends button card
                sent_presets = []
                buf_dry = io.StringIO()
                with mock.patch.object(poaswap_cli, "http_request_json", return_value=(200, live_swaps, {})), \
                     mock.patch.object(poaswap_exec, "fetch_shared_chain_tip", return_value=(0, ["1" * 64])), \
                     mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(5, 1797019000, ["1" * 64])), \
                     mock.patch.object(poaswap_exec, "send_preset", side_effect=lambda p, **kw: sent_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                     contextlib.redirect_stdout(buf_dry):
                    rc_dry = poaswap_exec.cmd_sc_cancels_batch(
                        argparse.Namespace(
                            auto_expired=True,
                            wallets=None,
                            plan_file=None,
                            state_file=str(Path(td) / "cancels_state.json"),
                            workers=2,
                            delay=0.0,
                            allow_partial=False,
                            offline_verify=True,
                            dry_run=True,
                            confirm=None,
                            confirm_pending=False,
                            notify=True,
                        )
                    )
                self.assertEqual(rc_dry, 0)
                self.assertTrue((Path(td) / "pending_cancels_batch.json").is_file())
                self.assertEqual(len(sent_presets), 1)
                self.assertEqual(sent_presets[0][0], "confirm-batch")
                self.assertIn("3,000 POA", sent_presets[0][1])

                # 3. confirm-pending --notify executes WITHOUT raw token in argv and retires watched swaps
                def _fake_submit(sign_fn, **kw):
                    body, txid = sign_fn(kw["initial_nonce"], kw["initial_ts"], kw["parents"])
                    return {"ok": True, "state": poa_tx_guard.STATE_INCLUDED_OPEN_WINDOW, "txid": txid}, body, txid, kw["initial_nonce"]

                buf_go = io.StringIO()
                with mock.patch.object(poaswap_exec, "fetch_shared_chain_tip", return_value=(0, ["1" * 64])), \
                     mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(5, 1797019000, ["1" * 64])), \
                     mock.patch.object(poaswap_exec, "sign_and_submit_with_nonce_heal", side_effect=_fake_submit), \
                     mock.patch.object(poaswap_exec, "notify_process_completed", return_value={"ok": True}), \
                     contextlib.redirect_stdout(buf_go):
                    rc_go = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op=None, delay=0.0, notify=True))
                self.assertEqual(rc_go, 0)
                out_go = json.loads(buf_go.getvalue())
                self.assertEqual(out_go["submitted"], 2)
                self.assertFalse((Path(td) / "pending_cancels_batch.json").exists())
                self.assertEqual(len(poa_tx_guard.load_watch_queue()["swaps"]), 0)

                # 4. Watcher retires PEER_FINAL + >24h stale txs silently and batches expired maker offers into ONE preset card
                q_test = {
                    "items": {
                        "c" * 64: {"txid": "c" * 64, "state": poa_tx_guard.STATE_PEER_FINAL, "notified_peer_final": True, "created_at": 1797019000},
                        "d" * 64: {"txid": "d" * 64, "state": poa_tx_guard.STATE_BROADCAST_UNKNOWN, "created_at": 1000},
                    },
                    "jobs": {},
                    "swaps": {
                        f"maker:{oid1}": {"offer_id": oid1, "role": "maker", "account_alias": "k02", "poa_amount": "1500", "last_stage": "Open", "next_poll_ts": 0},
                        f"maker:{oid2}": {"offer_id": oid2, "role": "maker", "account_alias": "k03", "poa_amount": "1500", "last_stage": "Open", "next_poll_ts": 0},
                    },
                }
                tx_rep = poaswap_watch.process_txs(q_test)
                self.assertEqual(tx_rep["retired"], 2)
                self.assertEqual(len(q_test["items"]), 0)

                exp_cards = []
                with mock.patch.object(poaswap_watch, "_fetch_live_swaps_map", return_value={oid1: live_swaps[0], oid2: live_swaps[1]}), \
                     mock.patch.object(poaswap_watch, "send_preset", side_effect=lambda p, **kw: exp_cards.append((p, kw.get("text", ""))) or {"ok": True}):
                    sw_rep = poaswap_watch.process_swaps(q_test)
                self.assertEqual(sw_rep["retired"], 2)
                self.assertEqual(sw_rep["expired_notified"], 2)
                self.assertEqual(len(exp_cards), 1)
                self.assertEqual(exp_cards[0][0], "expired-offers")
                self.assertIn("3,000 POA", exp_cards[0][1])
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_pending_batch_lists_staged_pointer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                (Path(td) / "pending_chains_batch.json").write_text(
                    json.dumps({"op": "sc_chains_batch", "plan_file": "/p.csv", "ready": 25, "confirm_token": "psw1_abc", "expires_at": 9_999_999_999})
                )
                expired_p = Path(td) / "pending_offers_batch.json"
                expired_p.write_text(
                    json.dumps({"op": "sc_offers_batch", "plan_file": "/old.csv", "ready": 24, "confirm_token": "psw1_old", "expires_at": 1_000})
                )
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="pending-batch"))
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertEqual(out["count"], 1)
                self.assertEqual(out["pruned_expired"], 1)
                self.assertFalse(expired_p.exists())
                self.assertEqual(out["pending"][0]["ready"], 25)
                self.assertFalse(out["pending"][0]["expired"])
                # Never dump raw confirm token in pending-batch listing
                self.assertNotIn("psw1_abc", buf.getvalue())
                self.assertNotIn("psw1_old", buf.getvalue())
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_confirm_min_age_blocks_immediate_self_confirm_without_consuming(self) -> None:
        import poa_confirm

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            b = poa_confirm.canonical_binding(op="sc_chains_update", wallet_alias="k02", actor="poa1abc", target="chains-update")
            minted = poa_confirm.mint_token(b, state_dir=sd, now=2000)
            tok = minted["confirm_token"]

            # Immediate confirmation (< 8s) is rejected WITHOUT consuming the token
            ok_fast, code_fast, _ = poa_confirm.verify_and_consume(tok, b, state_dir=sd, now=2003, min_age_s=8)
            self.assertFalse(ok_fast)
            self.assertEqual(code_fast, "CONFIRM_TOO_FAST")

            # After >= 8s (when user actually taps button), the same token still verifies & consumes cleanly
            ok_ok, code_ok, _ = poa_confirm.verify_and_consume(tok, b, state_dir=sd, now=2009, min_age_s=8)
            self.assertTrue(ok_ok)
            self.assertEqual(code_ok, "OK")

            # Replay after consume fails
            ok_rep, code_rep, _ = poa_confirm.verify_and_consume(tok, b, state_dir=sd, now=2012, min_age_s=8)
            self.assertFalse(ok_rep)
            self.assertEqual(code_rep, "CONFIRM_UNKNOWN")

    def test_sc_chains_update_auto_signs_vault_proof_and_blocks_unverified(self) -> None:
        import poa_chain_crypto
        import poa_crypto
        import poaswap_keys
        import poaswap_wallet

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                w = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k02", w, set_default=True)
                sol_kp = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-02", chain="solana", kp=sol_kp)

                # 1. --crypto-wallet sol-02 auto-signs poa-owns proof and passes dry-run
                seen_bodies = []

                def _fake_submit(sign_fn, **kw):
                    body, txid = sign_fn(kw["initial_nonce"], kw["initial_ts"], kw["parents"])
                    seen_bodies.append(body)
                    return {"ok": True, "http_status": 200, "txid": txid}, body, txid, kw["initial_nonce"]

                buf1 = io.StringIO()
                with mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(5, 1797019000, ["1" * 64])), \
                     mock.patch.object(poaswap_exec, "sign_and_submit_with_nonce_heal", side_effect=_fake_submit), \
                     contextlib.redirect_stdout(buf1):
                    rc1 = poaswap_exec.cmd_sc_chains_update(
                        argparse.Namespace(
                            wallet="k02",
                            crypto_wallet="sol-02",
                            chain=None,
                            chains_json=None,
                            proofs_json=None,
                            allow_unverified=False,
                            nonce=None,
                            dry_run=True,
                            confirm=None,
                            notify=False,
                        )
                    )
                self.assertEqual(rc1, 0)
                out1 = json.loads(buf1.getvalue())
                self.assertTrue(out1["ok"])
                self.assertEqual(out1["verified_proofs"], ["solana"])
                self.assertEqual(out1["chains"]["solana"], sol_kp["address"])
                self.assertTrue(seen_bodies[-1].get("proofs", {}).get("solana"))

                # 2. --chains-json with a vaulted address (no --proofs-json) auto-detects vault wallet & signs poa-owns
                buf2 = io.StringIO()
                with mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(5, 1797019000, ["1" * 64])), \
                     mock.patch.object(poaswap_exec, "sign_and_submit_with_nonce_heal", side_effect=_fake_submit), \
                     contextlib.redirect_stdout(buf2):
                    rc2 = poaswap_exec.cmd_sc_chains_update(
                        argparse.Namespace(
                            wallet="k02",
                            crypto_wallet=None,
                            chain=None,
                            chains_json=json.dumps({"solana": sol_kp["address"]}),
                            proofs_json=None,
                            allow_unverified=False,
                            nonce=None,
                            dry_run=True,
                            confirm=None,
                            notify=False,
                        )
                    )
                self.assertEqual(rc2, 0)
                out2 = json.loads(buf2.getvalue())
                self.assertEqual(out2["auto_signed_proofs"], ["solana:sol-02"])

                # 3. External unvaulted address without --proofs-json fails closed with PROOFS_REQUIRED
                buf3 = io.StringIO()
                with contextlib.redirect_stdout(buf3):
                    rc3 = poaswap_exec.cmd_sc_chains_update(
                        argparse.Namespace(
                            wallet="k02",
                            crypto_wallet=None,
                            chain=None,
                            chains_json='{"solana":"11111111111111111111111111111111"}',
                            proofs_json=None,
                            allow_unverified=False,
                            nonce=None,
                            dry_run=True,
                            confirm=None,
                            notify=False,
                        )
                    )
                self.assertEqual(rc3, 2)
                out3 = json.loads(buf3.getvalue())
                self.assertEqual(out3["code"], "PROOFS_REQUIRED")
                self.assertIsNone(out3["confirm_token"])
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_sc_offer_create_auto_resolves_verified_address_and_rejects_mismatch_or_unverified(self) -> None:
        import poa_chain_crypto
        import poa_crypto
        import poaswap_keys
        import poaswap_wallet

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                w2 = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k02", w2, set_default=True)
                sol1 = poa_chain_crypto.sol_generate_keypair()
                sol2 = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-01", chain="solana", kp=sol1)
                poaswap_wallet.save_crypto_wallet(alias="sol-02", chain="solana", kp=sol2)

                # 1. Wrong --to (sol-01 when k02 is verified for sol-02) -> PAYOUT_ADDRESS_MISMATCH
                buf_mis = io.StringIO()
                with mock.patch.object(
                    poaswap_exec,
                    "resolve_verified_payout_address",
                    return_value={"ok": True, "chain_key": "solana", "addr": sol2["address"], "verified": True, "source": "minepoa"},
                ), contextlib.redirect_stdout(buf_mis):
                    rc_mis = poaswap_exec.cmd_sc_offer_create(
                        argparse.Namespace(
                            wallet="k02", amount="1000", chain="solana", asset="SOL", want_amount="0.0000028",
                            to=sol1["address"], ttl=86400, memo="", nonce=None, dry_run=True, confirm=None, notify=False,
                        )
                    )
                self.assertEqual(rc_mis, 2)
                out_mis = json.loads(buf_mis.getvalue())
                self.assertEqual(out_mis["code"], "PAYOUT_ADDRESS_MISMATCH")
                self.assertEqual(out_mis["verified_crypto_wallet"], "sol-02")

                # 2. Unverified chains-map entry -> CHAINS_NOT_VERIFIED
                buf_unv = io.StringIO()
                with mock.patch.object(
                    poaswap_exec,
                    "resolve_verified_payout_address",
                    return_value={"ok": True, "chain_key": "solana", "addr": sol1["address"], "verified": False, "source": "minepoa"},
                ), contextlib.redirect_stdout(buf_unv):
                    rc_unv = poaswap_exec.cmd_sc_offer_create(
                        argparse.Namespace(
                            wallet="k02", amount="1000", chain="solana", asset="SOL", want_amount="0.0000028",
                            to=None, ttl=86400, memo="", nonce=None, dry_run=True, confirm=None, notify=False,
                        )
                    )
                self.assertEqual(rc_unv, 2)
                self.assertEqual(json.loads(buf_unv.getvalue())["code"], "CHAINS_NOT_VERIFIED")

                # 3. Omitting --to auto-fills verified sol-02 address and passes dry-run
                def _fake_submit(sign_fn, **kw):
                    body, txid = sign_fn(kw["initial_nonce"], kw["initial_ts"], kw["parents"])
                    return {"ok": True, "http_status": 200, "txid": txid}, body, txid, kw["initial_nonce"]

                buf_ok = io.StringIO()
                with mock.patch.object(
                    poaswap_exec,
                    "resolve_verified_payout_address",
                    return_value={"ok": True, "chain_key": "solana", "addr": sol2["address"], "verified": True, "source": "minepoa"},
                ), mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                   mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(5, 1797019000, ["1" * 64])), \
                   mock.patch.object(poaswap_exec, "sign_and_submit_with_nonce_heal", side_effect=_fake_submit), \
                   contextlib.redirect_stdout(buf_ok):
                    rc_ok = poaswap_exec.cmd_sc_offer_create(
                        argparse.Namespace(
                            wallet="k02", amount="1000", chain="solana", asset="SOL", want_amount="0.0000028",
                            to=None, ttl=86400, memo="", nonce=None, dry_run=True, confirm=None, notify=False,
                        )
                    )
                self.assertEqual(rc_ok, 0)
                out_ok = json.loads(buf_ok.getvalue())
                self.assertTrue(out_ok["ok"])
                self.assertEqual(out_ok["want"]["to"], sol2["address"])
                self.assertTrue(str(out_ok["confirm_token"]).startswith("psw1_"))
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_cli_chains_tx_receipt_fx_quote2_trades_cards(self) -> None:
        import poa_chain_crypto
        import poa_crypto
        import poaswap_keys
        import poaswap_wallet

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                w1 = poa_crypto.generate_poa_wallet()
                w2 = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k01", w1, set_default=True)
                poaswap_keys.save_wallet("k02", w2)
                s1 = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-01", chain="solana", kp=s1)

                fake_chains = {
                    w1["address"]: {"solana": {"addr": s1["address"], "verified": True}},
                    w2["address"]: {"solana": {"addr": s1["address"], "verified": False}},
                }
                buf_ch = io.StringIO()
                with mock.patch.object(poaswap_cli, "http_request_json", return_value=(200, fake_chains, {})), \
                     contextlib.redirect_stdout(buf_ch):
                    rc_ch = poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="chains", wallet=None, card=True))
                self.assertEqual(rc_ch, 0)
                self.assertIn("1/2 SOL verified", buf_ch.getvalue())
                self.assertIn("UNVERIFIED", buf_ch.getvalue())

                buf_rx = io.StringIO()
                with mock.patch.object(
                    poaswap_cli,
                    "http_request_json",
                    return_value=(200, {"status": "included", "height": 2423, "final": 1, "atts": 8, "tx": {"type": "chains-update"}}, {}),
                ), contextlib.redirect_stdout(buf_rx):
                    rc_rx = poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="tx-receipt", txid="7" * 64, card=True))
                self.assertEqual(rc_rx, 0)
                self.assertIn("Height: 2423", buf_rx.getvalue())
                self.assertIn("final=1", buf_rx.getvalue())

                for cmd_name, mock_body, ns_kw, needle in (
                    ("fx", {"rate": 148.5, "source": "coingecko", "age_s": 12}, {"card": True}, "148.5"),
                    ("quote2", {"avg_price_per_1m": "0.0028", "levels": [{"offer_id": "a" * 64, "poa": "1000", "want_amount": "0.0000028 SOL"}]}, {"pair": "SOL-solana", "side": "buy", "poa": "1000", "sol": None, "usd": None, "pick": None, "taker": None, "card": True}, "0.0028"),
                    ("trades", {"trades": [{"poa_amount": "1500", "price_per_1m": "0.003", "pair": "SOL-solana"}]}, {"pair": "SOL-solana", "limit": 5, "card": True}, "0.003"),
                ):
                    buf = io.StringIO()
                    with mock.patch.object(poaswap_cli, "rest_get", return_value=(200, mock_body)), \
                         contextlib.redirect_stdout(buf):
                        rc = poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd=cmd_name, **ns_kw))
                    self.assertEqual(rc, 0)
                    self.assertIn(needle, buf.getvalue())
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_coord_req_swap_fill_receipt_verify_and_durable_nonce_primitives(self) -> None:
        import base64
        import struct
        import poa_chain_crypto
        import poa_crypto

        # 1. coord-req signs & verifies cleanly over canonical body
        w = poa_crypto.generate_poa_wallet()
        req = poa_crypto.sign_coord_req(w["privkey"], op="swap-intent", fields={"offer": "a" * 64, "signed_tx": "AQ=="}, ts=1797000000, req_nonce="0" * 32)
        self.assertEqual(req["type"], "coord-req")
        self.assertEqual(req["from"], w["address"])
        unsigned = {k: v for k, v in req.items() if k != "sig"}
        self.assertTrue(poa_crypto.ed25519_verify_b58(w["address"], poa_crypto.canonical_json(unsigned).encode("utf-8"), req["sig"]))

        # 2. swap-fill tx includes proof.recv_sig and self-verifies
        fill_body, fill_txid = poa_crypto.sign_swap_fill_tx(
            w["privkey"], offer_id="a" * 64, chain="solana", ref="ref123", recv_sig="sig456", nonce=3, ts=1797000001, parents=["1" * 64]
        )
        self.assertEqual(fill_body["type"], "swap-fill")
        self.assertEqual(fill_body["proof"]["recv_sig"], "sig456")
        self.assertEqual(len(fill_txid), 64)

        # 3. Offline receipt verification passes for valid Solana Ed25519 & EVM EIP-191 receipts and fails on tamper
        seller_sol = poa_chain_crypto.sol_generate_keypair()
        maker_poa = poa_crypto.generate_poa_wallet()
        rmsg = poa_crypto.build_swap_receipt_msg(
            offer_id="a" * 64, maker=maker_poa["address"], taker=w["address"], poa_amount="1000000",
            want_chain="solana", want_asset="SOL", want_amount="0.003", want_to=seller_sol["address"],
            expires_ts=1797320000, ref="solref999",
        )
        rsig = poa_crypto.b58encode(poa_chain_crypto.sol_sign_bytes(seller_sol["privkey_b58"], rmsg.encode("utf-8")))
        ok_v, _ = poa_crypto.verify_swap_receipt_offline(
            receipt_msg=rmsg, recv_sig=rsig, signer=seller_sol["address"],
            expected_offer="a" * 64, expected_taker=w["address"], expected_ref="solref999",
            expected_want_to=seller_sol["address"], want_chain="solana", expected_maker=maker_poa["address"],
            expected_poa_amount="1000000", expected_want_amount="0.003",
        )
        self.assertTrue(ok_v)
        ok_bad, _ = poa_crypto.verify_swap_receipt_offline(
            receipt_msg=rmsg, recv_sig=rsig, signer=seller_sol["address"],
            expected_offer="b" * 64, expected_taker=w["address"], expected_ref="solref999",
            expected_want_to=seller_sol["address"], want_chain="solana",
        )
        self.assertFalse(ok_bad)

        seller_evm = poa_chain_crypto.evm_generate_keypair()
        rmsg_evm = poa_crypto.build_swap_receipt_msg(
            offer_id="c" * 64, maker=maker_poa["address"], taker=w["address"], poa_amount="500000",
            want_chain="base", want_asset="ETH", want_amount="0.001", want_to=seller_evm["address"],
            expires_ts=1797320000, ref="0x" + "d" * 64,
        )
        rsig_evm = poa_chain_crypto.evm_personal_sign(seller_evm["privkey_hex"], rmsg_evm)
        ok_ev, _ = poa_crypto.verify_swap_receipt_offline(
            receipt_msg=rmsg_evm, recv_sig=rsig_evm, signer=seller_evm["address"],
            expected_offer="c" * 64, expected_taker=w["address"], expected_ref="0x" + "d" * 64,
            expected_want_to=seller_evm["address"], want_chain="base",
        )
        self.assertTrue(ok_ev)

        # 4. Solana durable nonce account parsing & v0 compilation
        auth_kp = poa_chain_crypto.sol_generate_keypair()
        nonce_acc = poa_chain_crypto.sol_derive_with_seed_address(auth_kp["address"], "poaswap-nonce-0")
        fake_hash = bytes([7] * 32)
        raw_nonce = struct.pack("<II", 1, 1) + poa_crypto.b58decode(auth_kp["address"], 32) + fake_hash + struct.pack("<Q", 5000)
        parsed = poa_chain_crypto.sol_parse_nonce_account(raw_nonce)
        self.assertTrue(parsed["initialized"])
        self.assertEqual(parsed["authority"], auth_kp["address"])
        self.assertEqual(parsed["nonce_hash"], poa_crypto.b58encode(fake_hash))
        ix_adv = poa_chain_crypto.sol_ix_advance_nonce_account(nonce_acc, auth_kp["address"])
        ix_xf = poa_chain_crypto.sol_ix_transfer(auth_kp["address"], seller_sol["address"], 3_000_000)
        tx_b, sig_b58, _ = poa_chain_crypto.sol_compile_and_sign_v0(
            fee_payer_seed_b58=auth_kp["privkey_b58"], recent_blockhash_b58=parsed["nonce_hash"], instructions=[ix_adv, ix_xf]
        )
        self.assertTrue(len(tx_b) > 100 and len(sig_b58) > 40)

    def test_sc_swap_take_end_to_end_with_nonce_watcher_and_complete(self) -> None:
        import poa_chain_crypto
        import poa_crypto
        import poa_tx_guard
        import poaswap_keys
        import poaswap_wallet
        import poaswap_watch

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                taker_poa = poa_crypto.generate_poa_wallet()
                maker_poa = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k01", taker_poa, set_default=True)
                sol_vault = poa_chain_crypto.sol_generate_keypair()
                seller_sol = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-main", chain="solana", kp=sol_vault, set_default=True)

                oid = "e" * 64
                live_offer = {
                    "offer_id": oid,
                    "maker": maker_poa["address"],
                    "poa_locked": "1000000.000000",
                    "taker_receives_poa": "990000.000000",
                    "want_chain": "solana",
                    "want_asset": "SOL",
                    "want_amount": "0.003",
                    "want_to": seller_sol["address"],
                    "expires_ts": 1999999999,
                }
                nonce_acc = poa_chain_crypto.sol_derive_with_seed_address(sol_vault["address"], "poaswap-nonce-0")
                nonce_hash = poa_crypto.b58encode(bytes([9] * 32))

                # 1. When durable nonce is NOT initialized, sc-swap-take stages nonce-init automatically!
                sent_presets = []
                buf_ns = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_vault["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value={"slot": 0, "seed": "poaswap-nonce-0", "nonce_account": nonce_acc, "exists": False, "initialized": False, "nonce_hash": None, "lamports": 0}), \
                     mock.patch.object(poaswap_wallet, "sol_rpc", return_value=535600), \
                     mock.patch.object(poaswap_wallet, "send_preset", side_effect=lambda p, **kw: sent_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                     contextlib.redirect_stdout(buf_ns):
                    rc_ns = poaswap_exec.cmd_sc_swap_take(
                        argparse.Namespace(offer=oid, auto=False, pair="SOL-solana", count=1, max_price=None, wallet="k01", from_crypto="sol-main", nonce_slot=None, allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True)
                    )
                self.assertEqual(rc_ns, 2)
                self.assertEqual(json.loads(buf_ns.getvalue())["code"], "NONCE_SETUP_STAGED")
                self.assertTrue((Path(td) / "pending_nonce_init.json").is_file())
                self.assertEqual(sent_presets[-1][0], "confirm-crypto-tx")
                (Path(td) / "pending_nonce_init.json").unlink()

                # 2. With durable nonce initialized, sc-swap-take --dry-run --notify stages pending_sc_take.json + confirm-swap card
                ready_nonce = {"slot": 0, "seed": "poaswap-nonce-0", "nonce_account": nonce_acc, "exists": True, "initialized": True, "nonce_hash": nonce_hash, "lamports": 535600}
                buf_dry = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_vault["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", side_effect=lambda p, **kw: sent_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                     contextlib.redirect_stdout(buf_dry):
                    rc_dry = poaswap_exec.cmd_sc_swap_take(
                        argparse.Namespace(offer=oid, auto=False, pair="SOL-solana", count=1, max_price=None, wallet="k01", from_crypto="sol-main", nonce_slot=None, allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True)
                    )
                self.assertEqual(rc_dry, 0)
                self.assertTrue((Path(td) / "pending_sc_take.json").is_file())
                self.assertEqual(sent_presets[-1][0], "confirm-swap")

                # 3. confirm-pending executes Stage 1: registers coord-req /api/swap-intent WITHOUT broadcasting SOL!
                reg_bodies = []

                def _fake_http(method, url, **kw):
                    if url.endswith("/api/params"):
                        return 200, {"chain_id": "poa-mainnet-1"}, {}
                    if url.endswith("/api/swap-intent"):
                        reg_bodies.append(kw.get("body"))
                        return 200, {"ok": True, "offer": oid, "ref": "solsig_registered_1", "receipt_ready": False, "hold_s": 1800, "grace_s": 1800}, {}
                    return 404, {}, {}

                buf_reg = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_vault["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "rest_post", return_value=(200, {"ok": True})), \
                     mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_http), \
                     mock.patch.object(poaswap_exec, "send_preset", side_effect=lambda p, **kw: sent_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                     mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True, "mocked": True}), \
                     contextlib.redirect_stdout(buf_reg):
                    rc_reg = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op="sc_swap_take", delay=0.0, notify=True))
                self.assertEqual(rc_reg, 0)
                self.assertEqual(len(reg_bodies), 1)
                self.assertEqual(reg_bodies[0]["type"], "coord-req")
                self.assertEqual(reg_bodies[0]["op"], "swap-intent")
                takes = poaswap_exec.list_sc_takes()
                self.assertEqual(len(takes), 1)
                self.assertFalse(takes[0]["broadcast"])
                self.assertEqual(takes[0]["stage"], "awaiting_receipt")

                # 4. Background watcher polls /api/swap-receipt-read, verifies Ed25519 receipt offline, stages pending_sc_complete.json & sends receipt-ready!
                rmsg = poa_crypto.build_swap_receipt_msg(
                    offer_id=oid, maker=maker_poa["address"], taker=taker_poa["address"], poa_amount="1000000",
                    want_chain="solana", want_asset="SOL", want_amount="0.003", want_to=seller_sol["address"],
                    expires_ts=1999999999, ref="solsig_registered_1",
                )
                rsig = poa_crypto.b58encode(poa_chain_crypto.sol_sign_bytes(seller_sol["privkey_b58"], rmsg.encode("utf-8")))
                watch_presets = []
                with mock.patch.object(
                    poaswap_exec,
                    "http_request_json",
                    return_value=(200, {"receipt_ready": True, "recv_sig": rsig, "receipt_msg": rmsg, "signer": seller_sol["address"], "hold_until": 2999999999}, {}),
                ), mock.patch.object(poaswap_watch, "send_preset", side_effect=lambda p, **kw: watch_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                   mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True, "mocked": True}):
                    w_rep = poaswap_watch.process_sc_takes({"swaps": {}})
                self.assertEqual(w_rep["receipt_ready"], 1)
                self.assertEqual(watch_presets[-1][0], "receipt-ready")
                self.assertTrue((Path(td) / "pending_sc_complete.json").is_file())

                # 5. confirm-pending --op sc_take_complete broadcasts SOL tx ONCE & submits swap-fill with proof.recv_sig!
                broadcasts = []
                fill_bodies = []

                def _fake_sol_rpc(method, params, **kw):
                    if method == "sendTransaction":
                        broadcasts.append(params[0])
                        return "solsig_registered_1"
                    if method == "getSignatureStatuses":
                        return {"value": [{"confirmationStatus": "confirmed", "err": None}]}
                    return {}

                def _fake_fill_submit(sign_fn, **kw):
                    body, txid = sign_fn(kw["initial_nonce"], kw["initial_ts"], kw["parents"])
                    fill_bodies.append(body)
                    return {"ok": True, "state": poa_tx_guard.STATE_INCLUDED_OPEN_WINDOW, "txid": txid}, body, txid, kw["initial_nonce"]

                buf_done = io.StringIO()
                with mock.patch.object(poaswap_wallet, "sol_rpc", side_effect=_fake_sol_rpc), \
                     mock.patch.object(poaswap_exec, "resolve_tx_params", return_value=(7, 1797019999, ["2" * 64])), \
                     mock.patch.object(poaswap_exec, "sign_and_submit_with_nonce_heal", side_effect=_fake_fill_submit), \
                     mock.patch.object(poaswap_exec, "notify_process_completed", return_value={"ok": True}), \
                     mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True, "mocked": True}), \
                     mock.patch("time.sleep", return_value=None), \
                     contextlib.redirect_stdout(buf_done):
                    rc_done = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op="sc_take_complete", delay=0.0, notify=True))
                self.assertEqual(rc_done, 0)
                self.assertEqual(len(broadcasts), 1)
                self.assertEqual(len(fill_bodies), 1)
                self.assertEqual(fill_bodies[0]["type"], "swap-fill")
                self.assertEqual(fill_bodies[0]["proof"]["recv_sig"], rsig)
                self.assertEqual(poaswap_exec.list_sc_takes()[0]["stage"], "fill_submitted")
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_inline_action_presets_live_progress_card_and_plugin_callbacks(self) -> None:
        import importlib.util
        import poaswap_notify

        # 1. Action/confirm presets emit inline_keyboard (NOT ReplyKeyboardMarkup), while kitchen-sink keeps persistent ReplyKeyboard
        captured: list = []

        def _fake_send(text, **kw):
            captured.append((text, kw.get("reply_markup")))
            return {"ok": True, "result": {"message_id": 777}}

        with mock.patch.object(poaswap_notify, "send_telegram", side_effect=_fake_send):
            poaswap_notify.send_preset("confirm-swap", text="Buy 1M POA")
            poaswap_notify.send_preset("receipt-ready", text="Receipt verified")
            poaswap_notify.send_preset("swaps", text="Swap actions")
            poaswap_notify.send_preset("kitchen-sink")

        self.assertIn("inline_keyboard", captured[0][1])
        self.assertNotIn("keyboard", captured[0][1])
        self.assertIn("inline_keyboard", captured[1][1])
        self.assertIn("inline_keyboard", captured[2][1])
        self.assertIn("keyboard", captured[3][1])

        # 2. Live Progress Card sends once, then edits in-place with incrementing Check #N
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                poaswap_exec.save_sc_take(
                    {
                        "offer_id": "a" * 64,
                        "ref": "ref111111111111",
                        "stage": "awaiting_receipt",
                        "taker_wallet": "k01",
                        "taker_receives_poa": "990000.000000",
                        "want_amount": "0.003",
                        "asset": "SOL",
                        "nonce_slot": 0,
                        "broadcast": False,
                        "hold_s": 1800,
                        "created_at": 1_800_000_000,
                    }
                )
                edits: list = []
                sends: list = []
                with mock.patch.object(poaswap_exec, "send_inline", side_effect=lambda txt, rows, **kw: sends.append((txt, rows)) or {"ok": True, "result": {"message_id": 901}}), \
                     mock.patch.object(poaswap_exec, "edit_telegram_message", side_effect=lambda mid, txt, **kw: edits.append((mid, txt, kw.get("inline_rows"))) or {"ok": True, "result": {"message_id": mid}}):
                    r1 = poaswap_exec.upsert_sc_takes_progress_card(increment_check=False)
                    r2 = poaswap_exec.upsert_sc_takes_progress_card(increment_check=True)
                    r3 = poaswap_exec.upsert_sc_takes_progress_card(increment_check=True)
                self.assertEqual(r1["message_id"], 901)
                self.assertEqual(len(sends), 1)
                self.assertEqual(len(edits), 2)
                self.assertEqual(edits[-1][0], 901)
                self.assertIn("Check #2", edits[-1][1])
                self.assertEqual(edits[-1][2][0][0]["callback_data"], "psw:takes_poll")

                # 3. poaswap-inline plugin handles psw:cancel & psw:takes_poll cleanly without LLM!
                plug_path = REPO_ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py"
                spec = importlib.util.spec_from_file_location("poaswap_inline_test", plug_path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                res_cancel = mod._execute_psw_action("psw:cancel")
                self.assertTrue(res_cancel["ok"])
                self.assertEqual(res_cancel["mode"], "edit")
                self.assertIn("0 funds spent", res_cancel["text"])

                with mock.patch.object(poaswap_exec, "poll_sc_take_receipt", return_value={"status": "awaiting_receipt"}):
                    res_poll = mod._execute_psw_action("psw:takes_poll", message_id=901)
                self.assertTrue(res_poll["ok"])
                self.assertEqual(res_poll["mode"], "edit")
                self.assertIn("Check #3", res_poll["text"])

                # Verify Hermes 2-arg (app, adapter) factory signature works cleanly
                import inspect
                sig_p = inspect.signature(mod._wire_poaswap_telegram)
                self.assertGreaterEqual(len(sig_p.parameters), 2)
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_maker_responsiveness_scoring_and_price_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                now_s = int(time.time())
                # Record a local recent voided take for maker_voided
                poaswap_exec.save_sc_take(
                    {
                        "offer_id": "1" * 64,
                        "ref": "voidref11111111",
                        "maker": "poa1MakerVoided1111111111111111111111111111111",
                        "stage": "voided",
                        "voided_at": now_s - 600,
                        "taker_wallet": "k01",
                    }
                )
                book_payload = {
                    "pairs": [
                        {
                            "asset": "SOL",
                            "chain": "solana",
                            "asks": [
                                {"id": "a" * 64, "px": 0.0030, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerVoided1111111111111111111111111111111"}, "record": None},
                                {"id": "b" * 64, "px": 0.0031, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerUnresp2222222222222222222222222222222"}, "record": {"filled": 0, "closed": 47, "med_s": None, "thin": False}},
                                {"id": "c" * 64, "px": 0.0032, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerNew3333333333333333333333333333333333"}, "record": None},
                                {"id": "d" * 64, "px": 0.0035, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerFast444444444444444444444444444444444"}, "record": {"filled": 5, "closed": 5, "med_s": 90, "thin": False}},
                                {"id": "e" * 64, "px": 0.0300, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerOutlier555555555555555555555555555555"}, "record": {"filled": 12, "closed": 12, "med_s": 30, "thin": False}},
                            ],
                        }
                    ]
                }

                def _fake_rest_get(path, params=None):
                    if path == "/book":
                        return 200, book_payload
                    if path == "/fills":
                        return 200, {"fills": []}
                    return 404, {}

                with mock.patch.object(poaswap_exec, "rest_get", side_effect=_fake_rest_get), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, {})):
                    # 1. Default fast-maker preference picks fast (0.0035 <= 1.25*0.003) & new (0.0032), refusing 10x outlier!
                    top2 = poaswap_exec._pick_uncontested_book_offers_detailed("SOL-solana", 2)
                    self.assertEqual([r["offer_id"] for r in top2], ["d" * 64, "c" * 64])
                    self.assertIn("🟢 fast", top2[0]["maker_badge"])
                    self.assertIn("🟡 new", top2[1]["maker_badge"])

                    # 2. --cheapest-only picks strictly lowest price while still tagging voided/unresponsive badges
                    cheap2 = poaswap_exec._pick_uncontested_book_offers_detailed("SOL-solana", 2, prefer_fast_makers=False)
                    self.assertEqual([r["offer_id"] for r in cheap2], ["a" * 64, "b" * 64])
                    self.assertIn("🔴 timed out", cheap2[0]["maker_badge"])
                    self.assertIn("🟠 0/47", cheap2[1]["maker_badge"])

                    # 3. --exclude-maker skips excluded fast maker cleanly
                    no_fast = poaswap_exec._pick_uncontested_book_offers_detailed("SOL-solana", 1, exclude_makers={"poa1MakerFast444444444444444444444444444444444"})
                    self.assertEqual(no_fast[0]["offer_id"], "c" * 64)

                # 4. Price guardrail never jumps 10x to an outlier even when floor maker timed out
                extreme_book = {
                    "pairs": [
                        {
                            "asset": "SOL",
                            "chain": "solana",
                            "asks": [
                                {"id": "a" * 64, "px": 0.0030, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerVoided1111111111111111111111111111111"}, "record": None},
                                {"id": "e" * 64, "px": 0.0300, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1MakerOutlier555555555555555555555555555555"}, "record": {"filled": 12, "closed": 12, "med_s": 30, "thin": False}},
                            ],
                        }
                    ]
                }
                with mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, extreme_book) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, {})):
                    guarded = poaswap_exec._pick_uncontested_book_offers_detailed("SOL-solana", 1)
                    self.assertEqual(guarded[0]["offer_id"], "a" * 64)
                    self.assertIn("🔴 timed out", guarded[0]["maker_badge"])
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_multi_wave_buy_queue_lifecycle_and_inline_callbacks(self) -> None:
        import argparse
        import contextlib
        import importlib.util
        import io
        import poa_chain_crypto
        import poa_crypto
        import poaswap_keys
        import poaswap_wallet
        import poaswap_watch

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                taker_poa = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k01", taker_poa, set_default=True)
                buyer_sol = poa_chain_crypto.sol_generate_keypair()
                seller_sol = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-main", chain="solana", kp=buyer_sol, label="SOL Vault", set_default=True)

                o1, o2, o3, o4 = "a" * 64, "b" * 64, "c" * 64, "d" * 64
                book_asks = [
                    {"id": o1, "px": 0.0030, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1FastMkr1111111111111111111111111111111111"}, "record": {"filled": 4, "closed": 4, "med_s": 60, "thin": False}},
                    {"id": o2, "px": 0.0030, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1FastMkr1111111111111111111111111111111111"}, "record": {"filled": 4, "closed": 4, "med_s": 60, "thin": False}},
                    {"id": o3, "px": 0.0031, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1FastMkr2222222222222222222222222222222222"}, "record": {"filled": 2, "closed": 2, "med_s": 120, "thin": False}},
                    {"id": o4, "px": 0.0031, "takeable": True, "payout": {"state": "verified"}, "maker": {"addr": "poa1FastMkr2222222222222222222222222222222222"}, "record": {"filled": 2, "closed": 2, "med_s": 120, "thin": False}},
                ]

                def _inspect_offer(oid):
                    return {
                        "offer_id": oid,
                        "maker": "poa1FastMkr1111111111111111111111111111111111" if oid in (o1, o2) else "poa1FastMkr2222222222222222222222222222222222",
                        "poa_locked": "1000000.000000",
                        "taker_receives_poa": "990000.000000",
                        "want_chain": "solana",
                        "want_asset": "SOL",
                        "want_amount": "0.003",
                        "want_to": seller_sol["address"],
                        "expires_ts": 1999999999,
                    }

                ready_nonce = {"ok": True, "initialized": True, "nonce_account": buyer_sol["address"], "nonce_hash": "11111111111111111111111111111111"}
                sent_presets: list = []
                sent_inlines: list = []

                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, {"pairs": [{"asset": "SOL", "chain": "solana", "asks": book_asks}]}) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", side_effect=_inspect_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": buyer_sol["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", side_effect=lambda p, **kw: sent_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                     mock.patch.object(poaswap_exec, "send_inline", side_effect=lambda txt, rows, **kw: sent_inlines.append((txt, rows)) or {"ok": True, "result": {"message_id": 888}}):

                    # 1. Start 4-ask queue -> immediately stages Wave #1 with confirm-swap-wave & maker speed badge!
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = poaswap_exec.cmd_sc_buy_queue(
                            argparse.Namespace(
                                start=True, status=False, stop=False, target_fills=4, wave_size=2,
                                pair="SOL-solana", max_price=0.004, wallet="k01", from_crypto="sol-main",
                                cheapest_only=False, exclude_maker=None, card=False, notify=True,
                            )
                        )
                    self.assertEqual(rc, 0)
                    self.assertEqual(sent_presets[-1][0], "confirm-swap-wave")
                    self.assertIn("Wave #1 · 0/4 filled", sent_presets[-1][1])
                    self.assertIn("🟢 fast", sent_presets[-1][1])
                    self.assertTrue((Path(td) / "pending_sc_take.json").is_file())

                    # 2. Second check while pending_sc_take exists MUST NOT spam duplicate approval
                    dup = poaswap_exec.maybe_prompt_next_buy_wave(completed_delta=0, notify=True, force_stage=False)
                    self.assertFalse(dup["staged"])
                    self.assertEqual(dup["reason"], "pending_approval_exists")

                    # 3. Complete Wave #1 (2 fills) -> clears pending & automatically stages Wave #2!
                    (Path(td) / "pending_sc_take.json").unlink(missing_ok=True)
                    w2 = poaswap_exec.maybe_prompt_next_buy_wave(completed_delta=2, notify=True, force_stage=True)
                    self.assertTrue(w2["staged"])
                    self.assertEqual(w2["wave"], 2)
                    self.assertIn("Wave #2 · 2/4 filled", sent_presets[-1][1])

                    # 4. Complete Wave #2 (2 more fills) -> 4/4 complete, marks queue inactive & notifies!
                    (Path(td) / "pending_sc_take.json").unlink(missing_ok=True)
                    done = poaswap_exec.maybe_prompt_next_buy_wave(completed_delta=2, notify=True, force_stage=True)
                    self.assertTrue(done.get("completed"))
                    self.assertFalse(poaswap_exec.load_buy_queue()["active"])
                    self.assertIn("Multi-Wave Buy Queue Complete! (4/4", sent_inlines[-1][0])

                    # 5. Watcher auto-stages replacement wave when an awaiting_receipt take voids & sends inline RFQ fallback!
                    void_inlines: list = []
                    poaswap_exec.save_buy_queue({"active": True, "target_fills": 4, "completed_fills": 0, "pair": "SOL-solana", "max_price": 0.004, "wallet": "k01", "from_crypto": "sol-main", "wave_size": 2, "prefer_fast_makers": True, "exclude_makers": [], "last_prompt_at": 0, "waves_staged": 1})
                    poaswap_exec.save_sc_take({"offer_id": o1, "ref": "ref_void_test", "maker": "poa1FastMkr1111111111111111111111111111111111", "stage": "awaiting_receipt", "taker_wallet": "k01", "asset": "SOL", "chain": "solana", "poa_amount": "1000000", "want_amount": "0.003"})
                    with mock.patch.object(poaswap_exec, "http_request_json", return_value=(410, {"reason": "voided"}, {})), \
                         mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True}), \
                         mock.patch.object(poaswap_watch, "send_inline", side_effect=lambda txt, rows, **kw: void_inlines.append((txt, rows)) or {"ok": True}):
                        wrep = poaswap_watch.process_sc_takes({"swaps": {}})
                    self.assertEqual(wrep["voided"], 1)
                    self.assertTrue((wrep.get("wave_queue") or {}).get("staged"))
                    self.assertEqual(wrep["wave_queue"]["offers"], [o3, o4])
                    self.assertTrue(any("psw:stage_rfq:" in b.get("callback_data", "") for row in void_inlines[-1][1] for b in row))

                    # 6. Inline plugin supports psw:queue_pick:8, psw:queue_start:8:0.0045, psw:queue_status & psw:queue_stop!
                    plug_path = REPO_ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py"
                    spec = importlib.util.spec_from_file_location("poaswap_inline_wave_test", plug_path)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    pick_res = mod._execute_psw_action("psw:queue_pick:8")
                    self.assertTrue(pick_res["ok"])
                    self.assertIn("Live floor: 0.003 SOL/1M", pick_res["text"])
                    pick_cbs = [b["callback_data"] for row in pick_res["inline_rows"] for b in row]
                    self.assertIn("psw:queue_start:8:auto", pick_cbs)
                    self.assertIn("psw:queue_start:8:0.0045:skip_afk", pick_cbs)
                    self.assertIn("psw:stage_buy2_skip_afk", pick_cbs)
                    self.assertTrue(any(cb.startswith("psw:stage_rfq:SOL-solana:5000000:") for cb in pick_cbs))

                    (Path(td) / "pending_sc_take.json").unlink(missing_ok=True)
                    start_cap = mod._execute_psw_action("psw:queue_start:8:0.0045")
                    self.assertTrue(start_cap["ok"])
                    self.assertEqual(poaswap_exec.load_buy_queue()["max_price"], 0.0045)

                    st_res = mod._execute_psw_action("psw:queue_status")
                    self.assertTrue(st_res["ok"])
                    self.assertIn("Multi-Wave Buy Queue — Active", st_res["text"])
                    stop_res = mod._execute_psw_action("psw:queue_stop")
                    self.assertTrue(stop_res["ok"])
                    self.assertFalse(poaswap_exec.load_buy_queue()["active"])

                    # 7. 1-tap inline Buy Intent (RFQ) fallback lifecycle: psw:stage_rfq -> pending_intent_post.json -> psw:confirm:key -> POST /intents!
                    draft_body = {
                        "type": "poaswap-intent-v1",
                        "agent": taker_poa["address"],
                        "side": "buy",
                        "pair": "SOL|solana",
                        "size": "2000000",
                        "max_price": "0.0045",
                        "created": 1797117744,
                        "expires": 1797139344,
                        "nonce": "6d40df2238ad",
                    }
                    draft_canon = json.dumps(draft_body, sort_keys=True, separators=(",", ":"))
                    posted_rfqs: list = []

                    def _rfq_rest_get(path, params=None):
                        if path == "/intents/draft":
                            return 200, {"body": draft_body, "canonical": draft_canon, "action_id": "act_rfq_123"}
                        return 200, {"fills": []}

                    def _rfq_rest_post(path, body=None):
                        posted_rfqs.append((path, body))
                        return 201, {"ok": True, "id": "intent_123"}

                    with mock.patch.object(poaswap_exec, "rest_get", side_effect=_rfq_rest_get), \
                         mock.patch.object(poaswap_exec, "rest_post", side_effect=_rfq_rest_post), \
                         mock.patch.object(poaswap_exec, "notify_process_completed", return_value={"ok": True}):
                        rfq_stage = mod._execute_psw_action("psw:stage_rfq:SOL-solana:2000000:0.0045")
                        self.assertTrue(rfq_stage["ok"])
                        self.assertTrue((Path(td) / "pending_intent_post.json").is_file())
                        self.assertEqual(sent_presets[-1][0], "confirm-key")

                        rfq_confirm = mod._execute_psw_action("psw:confirm:key")
                        self.assertTrue(rfq_confirm["ok"])
                        self.assertIn("Buy Intent (RFQ) published", rfq_confirm["text"])
                        self.assertEqual(len(posted_rfqs), 1)
                        self.assertEqual(posted_rfqs[0][0], "/intents")
                        self.assertEqual(posted_rfqs[0][1]["confirm"], "act_rfq_123")
                        self.assertFalse((Path(td) / "pending_intent_post.json").is_file())

                    # 8. Real send_preset("confirm-swap-wave", extra_inline_rows=...) succeeds & appends RFQ row!
                    import poaswap_notify
                    raw_sent: list = []
                    with mock.patch.object(poaswap_notify, "send_telegram", side_effect=lambda txt, **kw: raw_sent.append((txt, kw.get("reply_markup"))) or {"ok": True}):
                        r_wave = poaswap_notify.send_preset(
                            "confirm-swap-wave",
                            text="Wave 1",
                            extra_inline_rows=[[{"text": "📣 Post Buy Intent (RFQ)", "callback_data": "psw:stage_rfq:SOL-solana:2000000:0.0045"}]],
                        )
                    self.assertTrue(r_wave["ok"])
                    all_cbs = [b["callback_data"] for row in raw_sent[-1][1]["inline_keyboard"] for b in row]
                    self.assertIn("psw:confirm:swap", all_cbs)
                    self.assertIn("psw:queue_stop", all_cbs)
                    self.assertIn("psw:stage_rfq:SOL-solana:2000000:0.0045", all_cbs)

                    # 9. Wave anti-spam guard: once Wave #1 was staged (awaiting_user_tap=True), even if pending expires untouched, watcher MUST NOT spam Wave #2..#8!
                    poaswap_exec.save_buy_queue({"active": True, "target_fills": 8, "completed_fills": 0, "pair": "SOL-solana", "max_price": None, "wallet": "k01", "from_crypto": "sol-main", "wave_size": 2, "prefer_fast_makers": True, "exclude_makers": [], "last_prompt_at": 0, "waves_staged": 1, "awaiting_user_tap": True})
                    (Path(td) / "pending_sc_take.json").unlink(missing_ok=True)
                    no_spam = poaswap_exec.maybe_prompt_next_buy_wave(completed_delta=0, notify=True, force_stage=False)
                    self.assertFalse(no_spam["staged"])
                    self.assertEqual(no_spam["reason"], "awaiting_user_tap")
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_inline_button_state_machine_chat_lock_and_cooldown(self) -> None:
        import asyncio
        import importlib.util
        import threading
        import types
        from types import SimpleNamespace

        # Provide minimal telegram stub when python-telegram-bot is not installed (e.g. lean CI)
        injected_tg = []
        try:
            import telegram  # noqa: F401
            import telegram.ext  # noqa: F401
        except ImportError:
            class _FakeStop(Exception):
                pass

            class _FakeBtn:
                def __init__(self, text="", callback_data=None, url=None):
                    self.text = text
                    self.callback_data = callback_data
                    self.url = url

            class _FakeKb:
                def __init__(self, inline_keyboard):
                    self.inline_keyboard = inline_keyboard

            class _FakeCBHandler:
                def __init__(self, callback, pattern=None):
                    self.callback = callback
                    self.pattern = pattern

            tg_mod = types.ModuleType("telegram")
            tg_mod.InlineKeyboardButton = _FakeBtn
            tg_mod.InlineKeyboardMarkup = _FakeKb
            tg_ext = types.ModuleType("telegram.ext")
            tg_ext.ApplicationHandlerStop = _FakeStop
            tg_ext.CallbackQueryHandler = _FakeCBHandler
            sys.modules["telegram"] = tg_mod
            sys.modules["telegram.ext"] = tg_ext
            injected_tg = ["telegram", "telegram.ext"]

        plug_path = REPO_ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py"
        spec = importlib.util.spec_from_file_location("poaswap_inline_fsm_test", plug_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        registered: list = []

        class _FakeApp:
            def add_handler(self, h):
                registered.append(h)

        mod._wire_poaswap_telegram(_FakeApp(), None)
        self.assertEqual(len(registered), 1)
        on_cb = registered[0].callback
        from telegram.ext import ApplicationHandlerStop

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                (Path(td) / "pending_sc_take.json").write_text(
                    json.dumps({"op": "sc_swap_take", "confirm_token": "psw1_" + "a" * 32, "expires_at": int(time.time()) + 900}),
                    encoding="utf-8",
                )
                desc = mod._describe_action("psw:confirm:swap")
                self.assertEqual(desc["short"], "Approving Swap")
                self.assertIn("0 SOL sent yet", desc["working"])
                self.assertTrue(desc["mutating"])

                edits: list = []
                answers: list = []
                replies: list = []

                class _FakeMsg:
                    def __init__(self, cid, mid, text, markup=None):
                        self.chat_id = cid
                        self.message_id = mid
                        self.text = text
                        self.reply_markup = markup

                    async def reply_text(self, text, **kw):
                        replies.append((text, kw.get("reply_markup")))

                class _FakeQuery:
                    def __init__(self, data, msg):
                        self.data = data
                        self.message = msg

                    async def answer(self, text="", **kw):
                        answers.append((self.data, text))

                    async def edit_message_text(self, text, **kw):
                        edits.append((self.message.message_id, text, kw.get("reply_markup")))
                        self.message.text = text

                    async def edit_message_reply_markup(self, **kw):
                        edits.append((self.message.message_id, "<markup>", kw.get("reply_markup")))

                started_ev = threading.Event()
                release_ev = threading.Event()

                def _slow_exec(action, *, message_id=None):
                    if action == "psw:confirm:swap":
                        started_ev.set()
                        release_ev.wait(timeout=3.0)
                        return {
                            "ok": True,
                            "mode": "edit",
                            "preserve_context": True,
                            "toast": "✅ Done!",
                            "text": "✅ Approved (16:05:00) — Registered 2/2 POA buy(s) (0 SOL sent yet).",
                            "inline_rows": None,
                        }
                    return {"ok": True, "mode": "reply", "toast": "Updated", "text": "Book card", "inline_rows": None}

                orig_card = "⚡ Buy 1.98M POA (Safe Receipt-First)\n• Pay: 0.006 SOL\n\nTap ✅ Approve Swap:"
                msg1 = _FakeMsg(123456789, 101, orig_card, markup="ORIG_KB")
                msg2 = _FakeMsg(123456789, 102, "Older card", markup="OLD_KB")

                async def _run_scenario():
                    mod._CHAT_IN_FLIGHT.clear()
                    mod._CHAT_LAST_MUTATION_DONE.clear()
                    upd1 = SimpleNamespace(callback_query=_FakeQuery("psw:confirm:swap", msg1), effective_user=SimpleNamespace(id=123456789), effective_chat=SimpleNamespace(id=123456789))
                    upd_busy = SimpleNamespace(callback_query=_FakeQuery("psw:cancel", msg2), effective_user=SimpleNamespace(id=123456789), effective_chat=SimpleNamespace(id=123456789))
                    upd_noop = SimpleNamespace(callback_query=_FakeQuery("psw:noop", msg1), effective_user=SimpleNamespace(id=123456789), effective_chat=SimpleNamespace(id=123456789))
                    upd_cool = SimpleNamespace(callback_query=_FakeQuery("psw:cancel", msg2), effective_user=SimpleNamespace(id=123456789), effective_chat=SimpleNamespace(id=123456789))

                    async def _call(u):
                        try:
                            await on_cb(u, None)
                        except ApplicationHandlerStop:
                            pass

                    t1 = asyncio.create_task(_call(upd1))
                    for _ in range(50):
                        if started_ev.is_set():
                            break
                        await asyncio.sleep(0.02)
                    self.assertTrue(started_ev.is_set())

                    # 1. While msg1 is running, msg1 MUST have locked pill + in-progress working status!
                    self.assertGreaterEqual(len(edits), 1)
                    self.assertIn("⏳ Approving Swap", edits[0][1])
                    self.assertEqual(edits[0][2].inline_keyboard[0][0].callback_data, "psw:noop")

                    # 2. Tapping a DIFFERENT message's Cancel button in the same chat MUST be blocked!
                    await _call(upd_busy)
                    self.assertTrue(any(d == "psw:cancel" and "Busy" in txt for d, txt in answers))

                    # 3. Tapping the locked psw:noop pill MUST answer cleanly and do nothing!
                    await _call(upd_noop)
                    self.assertTrue(any(d == "psw:noop" and "Still working" in txt for d, txt in answers))

                    # 4. Release first tap -> final edit preserves original summary (without "Tap ✅") + stamps final status!
                    release_ev.set()
                    await t1
                    final_txt = edits[-1][1]
                    self.assertIn("⚡ Buy 1.98M POA", final_txt)
                    self.assertNotIn("Tap ✅ Approve Swap:", final_txt)
                    self.assertIn("✅ Approved (16:05:00) — Registered 2/2 POA buy(s)", final_txt)
                    self.assertIsNone(edits[-1][2])

                    # 5. Immediate mutating tap within 2s cooldown MUST be blocked by post-mutation shield!
                    await _call(upd_cool)
                    self.assertTrue(any(d == "psw:cancel" and "wait 2s" in txt for d, txt in answers))

                    # 6. Double-wiring the same app MUST be idempotent (never registers 2 handlers!)
                    fake_app2 = _FakeApp()
                    mod._wire_poaswap_telegram(fake_app2, None)
                    mod._wire_poaswap_telegram(fake_app2, None)
                    self.assertEqual(len(registered), 2)

                    # 7. Config template & setup script MUST persist poaswap-inline in profile config so deploys never disable it!
                    cfg_txt = (REPO_ROOT / "config" / "config.template.yaml").read_text(encoding="utf-8")
                    self.assertIn("plugins:", cfg_txt)
                    self.assertIn("- poaswap-inline", cfg_txt)
                    setup_txt = (REPO_ROOT / "bin" / "poaswap_agent_setup.sh").read_text(encoding="utf-8")
                    self.assertIn("$PROFILE_DIR/plugins/poaswap-inline", setup_txt)

                    # 8. If BOTH edit_message_text AND reply_text fail (e.g. PTB ConnectError), HTTP send_inline fallback MUST deliver!
                    import poaswap_notify
                    fb_calls: list = []

                    class _BrokenMsg(_FakeMsg):
                        async def reply_text(self, text, **kw):
                            raise RuntimeError("PTB ConnectError")

                    class _BrokenQuery(_FakeQuery):
                        async def edit_message_text(self, text, **kw):
                            raise RuntimeError("PTB ConnectError")

                    mod._CHAT_IN_FLIGHT.clear()
                    mod._CHAT_LAST_MUTATION_DONE.clear()
                    bmsg = _BrokenMsg(123456789, 202, "Card", markup="KB")
                    bupd = SimpleNamespace(callback_query=_BrokenQuery("psw:book", bmsg), effective_user=SimpleNamespace(id=123456789), effective_chat=SimpleNamespace(id=123456789))
                    with mock.patch.object(poaswap_notify, "send_inline", side_effect=lambda txt, rows, **kw: fb_calls.append((txt, rows)) or {"ok": True}):
                        await _call(bupd)
                    self.assertEqual(len(fb_calls), 1)
                    self.assertIn("Book card", fb_calls[0][0])

                with mock.patch.object(mod, "_is_authorized", return_value=True), \
                     mock.patch.object(mod, "_execute_psw_action", side_effect=_slow_exec):
                    asyncio.run(_run_scenario())
            finally:
                mod._CHAT_IN_FLIGHT.clear()
                mod._CHAT_LAST_MUTATION_DONE.clear()
                for mname in injected_tg:
                    sys.modules.pop(mname, None)
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_voided_solana_ref_auto_salt_and_telegram_retry(self) -> None:
        import poa_chain_crypto
        import poa_crypto
        import poaswap_keys
        import poaswap_notify
        import poaswap_wallet

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                taker_poa = poa_crypto.generate_poa_wallet()
                poaswap_keys.save_wallet("k01", taker_poa, set_default=True)
                buyer_sol = poa_chain_crypto.sol_generate_keypair()
                seller_sol = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-main", chain="solana", kp=buyer_sol, label="SOL Vault", set_default=True)
                ready_nonce = {"ok": True, "initialized": True, "nonce_account": buyer_sol["address"], "nonce_hash": poa_crypto.b58encode(bytes([7] * 32))}

                # 1. Verify zero-fee ComputeBudget salt produces a brand-new unique ref on the same nonce!
                with mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce):
                    _, sig_plain, _ = poaswap_wallet.sol_sign_durable_transfer(buyer_sol, seller_sol["address"], 3_000_000, slot=0)
                    _, sig_salted, meta_s = poaswap_wallet.sol_sign_durable_transfer(buyer_sol, seller_sol["address"], 3_000_000, slot=0, compute_unit_limit=209357)
                self.assertNotEqual(sig_plain, sig_salted)
                self.assertEqual(meta_s["compute_unit_limit"], 209357)

                # 2. If minepoa returns HTTP 400 "this payment ref was voided", cmd_sc_swap_take auto-salts & retries cleanly!
                oid = "f" * 64
                live_offer = {
                    "offer_id": oid,
                    "maker": taker_poa["address"],
                    "poa_locked": "1000000.000000",
                    "taker_receives_poa": "990000.000000",
                    "want_chain": "solana",
                    "want_asset": "SOL",
                    "want_amount": "0.003",
                    "want_to": seller_sol["address"],
                    "expires_ts": 1999999999,
                }
                seen_txs: list = []

                def _fake_http(method, url, **kw):
                    if url.endswith("/api/params"):
                        return 200, {"chain_id": "poa-mainnet-1"}, {}
                    if url.endswith("/api/swap-intent"):
                        seen_txs.append((kw.get("body") or {}).get("signed_tx"))
                        if len(seen_txs) == 1:
                            return 400, {"error": "this payment ref was voided (self-custody hold expired); sign a FRESH payment and register that"}, {}
                        return 200, {"ok": True, "offer": oid, "ref": "fresh_salted_ref_1", "receipt_ready": False, "hold_s": 1800, "grace_s": 1800}, {}
                    return 404, {}, {}

                buf_d = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": buyer_sol["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", return_value={"ok": True}), \
                     contextlib.redirect_stdout(buf_d):
                    rc_d = poaswap_exec.cmd_sc_swap_take(
                        argparse.Namespace(offer=oid, auto=False, pair="SOL-solana", count=1, max_price=None, wallet="k01", from_crypto="sol-main", nonce_slot=None, allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True)
                    )
                self.assertEqual(rc_d, 0)
                self.assertTrue(json.loads(buf_d.getvalue())["telegram_sent"])

                buf_c = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": buyer_sol["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "rest_post", return_value=(200, {"ok": True})), \
                     mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_http), \
                     mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True}), \
                     contextlib.redirect_stdout(buf_c):
                    rc_c = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op="sc_swap_take", delay=0.0, notify=True))
                self.assertEqual(rc_c, 0)
                self.assertEqual(len(seen_txs), 2)
                self.assertNotEqual(seen_txs[0], seen_txs[1])

                # 3. send_telegram retries transient ConnectTimeout (HTTP 0) and delivers on attempt #2!
                tg_calls = []

                def _flaky_tg(method, url, **kw):
                    tg_calls.append(url)
                    if len(tg_calls) == 1:
                        return 0, {"error": "ConnectTimeout"}, {}
                    return 200, {"ok": True, "result": {"message_id": 555}}, {}

                with mock.patch.object(poaswap_notify, "http_request_json", side_effect=_flaky_tg), \
                     mock.patch("time.sleep", return_value=None):
                    r_tg = poaswap_notify.send_telegram("Hello", bot_token="123:testtok", chat_id="12345")
                self.assertTrue(r_tg["ok"])
                self.assertEqual(len(tg_calls), 2)
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_offer_inspect_book_fallback_and_minepoa_lapsed_scoring(self) -> None:
        """
        Verify:
        1. `_inspect_live_offer_for_take` falls back cleanly to live poaswap.io `/book` schema
           (`payout.address` and `exp`, NOT broken `payout.to` / `expires_ts`) when minepoa times out.
        2. When BOTH minepoa and `/book` time out, verified `cached_offer` allows confirm-pending to proceed.
        3. Live minepoa `/api/swaps` `takes.lapsed_unsigned > 0` with `released == 0` scores the maker
           as `tier=4` (`🔴 0/N signed (AFK)`) instead of falsely labeling them `🟡 new maker`.
        """
        import poaswap_exec

        oid_afk1 = "1" * 64
        oid_afk2 = "2" * 64
        oid_new = "3" * 64
        afk_maker = "poa1AfkMaker1111111111111111111111111111111111"
        new_maker = "poa1NewMaker2222222222222222222222222222222222"
        sol_dest = "6d7qfHwtHykpjt6M52Z8TNKMrft7e1m7NFdD6cBxiyLv"
        future_exp = int(time.time()) + 86400

        real_book_payload = {
            "pairs": [
                {
                    "asset": "SOL",
                    "chain": "solana",
                    "asks": [
                        {
                            "id": oid_afk1,
                            "poa": 1000000.0,
                            "want": 0.003,
                            "px": 0.003,
                            "exp": future_exp,
                            "takeable": True,
                            "payout": {"state": "verified", "chain": "solana", "address": sol_dest},
                            "maker": {"addr": afk_maker},
                            "record": None,
                        },
                        {
                            "id": oid_afk2,
                            "poa": 1000000.0,
                            "want": 0.003,
                            "px": 0.003,
                            "exp": future_exp,
                            "takeable": True,
                            "payout": {"state": "verified", "chain": "solana", "address": sol_dest},
                            "maker": {"addr": afk_maker},
                            "record": None,
                        },
                        {
                            "id": oid_new,
                            "poa": 1000000.0,
                            "want": 0.0033,
                            "px": 0.0033,
                            "exp": future_exp,
                            "takeable": True,
                            "payout": {"state": "verified", "chain": "solana", "address": sol_dest},
                            "maker": {"addr": new_maker},
                            "record": None,
                        },
                    ],
                }
            ]
        }

        # 1. minepoa returns HTTP 0 (timeout across retries) -> `/book` fallback parses `payout.address` & `exp`!
        with mock.patch.object(poaswap_exec, "http_request_json", return_value=(0, {"error": "ReadTimeout"}, {})), \
             mock.patch.object(poaswap_exec, "rest_get", return_value=(200, real_book_payload)), \
             mock.patch("time.sleep", return_value=None):
            info = poaswap_exec._inspect_live_offer_for_take(oid_afk1)
        self.assertEqual(info["offer_id"], oid_afk1)
        self.assertEqual(info["want_to"], sol_dest)
        self.assertEqual(info["want_amount"], "0.003")
        self.assertEqual(info["poa_locked"], "1000000.000000")
        self.assertEqual(info["taker_receives_poa"], "990000.000000")
        self.assertEqual(info["expires_ts"], future_exp)

        # 2. Both minepoa AND `/book` return HTTP 0 -> verified `cached_offer` fallback succeeds!
        with mock.patch.object(poaswap_exec, "http_request_json", return_value=(0, {"error": "ReadTimeout"}, {})), \
             mock.patch.object(poaswap_exec, "rest_get", return_value=(0, {"error": "ReadTimeout"})), \
             mock.patch("time.sleep", return_value=None):
            cached_res = poaswap_exec._inspect_live_offer_for_take(oid_afk1, cached_offer=info)
        self.assertTrue(cached_res.get("_from_cache"))
        self.assertEqual(cached_res["want_to"], sol_dest)
        self.assertEqual(cached_res["want_amount"], "0.003")

        # 3. Live minepoa `takes.lapsed_unsigned` replaces `🟡 new maker` with `🔴 0/6 signed (AFK)` (tier=4)
        #    and ranks the genuine new maker (`tier=2`, 0.0033 <= 1.25*0.003) ahead of the AFK seller!
        live_swaps_map = {
            oid_afk1: {"offer_id": oid_afk1, "maker": afk_maker, "takes": {"registered": 3, "released": 0, "lapsed_unsigned": 3, "pending": 0}},
            oid_afk2: {"offer_id": oid_afk2, "maker": afk_maker, "takes": {"registered": 3, "released": 0, "lapsed_unsigned": 3, "pending": 0}},
            oid_new: {"offer_id": oid_new, "maker": new_maker, "takes": {"registered": 0, "released": 0, "lapsed_unsigned": 0, "pending": 0}},
        }
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, real_book_payload) if p == "/book" else (200, {"fills": []})), \
                 mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, live_swaps_map)):
                picked = poaswap_exec._pick_uncontested_book_offers_detailed("SOL-solana", 3, state_dir=Path(td))
        self.assertEqual(picked[0]["offer_id"], oid_new)
        self.assertEqual(picked[0]["maker_tier"], 2)
        self.assertEqual(picked[1]["maker_tier"], 4)
        self.assertIn("🔴 0/6 signed (AFK)", picked[1]["maker_badge"])

    def test_swap_intent_3_retries_restage_and_inline_try_again_button(self) -> None:
        """
        Verify:
        1. `POST /api/swap-intent` automatically retries up to 3 times on HTTP 0/503 and succeeds on attempt #3.
        2. When all 3 POST attempts time out (0 SOL sent), `cmd_confirm_pending` returns `UPSTREAM_TIMEOUT`
           with `retry_staged=True` and re-stages `pending_sc_take.json` so 1-tap `🔄 Try Again` works.
        3. `poaswap-inline` auto-retries transient confirm errors up to 3 times, deduplicates
           `UPSTREAM_TIMEOUT: UPSTREAM_TIMEOUT:`, shows `🔄 Try Again` (`psw:confirm:swap`) when pending
           remains alive, and NEVER auto-retries broadcast ops (`sc_take_complete`).
        """
        import argparse
        import contextlib
        import importlib.util
        import io
        import poa_chain_crypto
        import poa_confirm
        import poa_crypto
        import poaswap_exec
        import poaswap_keys
        import poaswap_wallet

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                poa_w = poa_crypto.keypair_from_seed(bytes([0x44] * 32))
                poaswap_keys.save_wallet("k01", poa_w, set_default=True)
                sol_w = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-main", chain="solana", kp=sol_w, label="POASwap SOL Vault", set_default=True)
                seller_sol = poa_chain_crypto.sol_generate_keypair()
                ready_nonce = {
                    "ok": True,
                    "initialized": True,
                    "nonce_account": sol_w["address"],
                    "nonce_hash": poa_crypto.b58encode(bytes([0x55] * 32)),
                    "slot": 0,
                }
                oid = "e" * 64
                live_offer = {
                    "offer_id": oid,
                    "maker": "poa1MakerTest999999999999999999999999999999999",
                    "poa_locked": "1000000.000000",
                    "taker_receives_poa": "990000.000000",
                    "want_chain": "solana",
                    "want_asset": "SOL",
                    "want_amount": "0.003",
                    "want_to": seller_sol["address"],
                    "expires_ts": int(time.time()) + 86400,
                }

                # Stage dry-run & verify cached `offers_info` is persisted inside `pending_sc_take.json`
                buf_d = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_w["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", return_value={"ok": True}), \
                     contextlib.redirect_stdout(buf_d):
                    rc_d = poaswap_exec.cmd_sc_swap_take(
                        argparse.Namespace(offer=oid, auto=False, pair="SOL-solana", count=1, max_price=None, wallet="k01", from_crypto="sol-main", nonce_slot=None, allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True)
                    )
                self.assertEqual(rc_d, 0)
                pend_doc = json.loads((Path(td) / "pending_sc_take.json").read_text(encoding="utf-8"))
                self.assertEqual(len(pend_doc.get("offers_info") or []), 1)
                self.assertEqual(pend_doc["offers_info"][0]["want_to"], seller_sol["address"])

                # 1. All 3 POST /api/swap-intent attempts time out -> re-stages pending_sc_take.json cleanly!
                post_calls = []

                def _always_timeout(method, url, **kw):
                    if url.endswith("/api/params"):
                        return 200, {"chain_id": "poa-mainnet-1"}, {}
                    if url.endswith("/api/swap-intent"):
                        post_calls.append(url)
                        return 0, {"error": "ReadTimeout"}, {}
                    return 404, {}, {}

                buf_fail = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_w["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "rest_post", return_value=(200, {"ok": True})), \
                     mock.patch.object(poaswap_exec, "http_request_json", side_effect=_always_timeout), \
                     mock.patch("time.sleep", return_value=None), \
                     contextlib.redirect_stdout(buf_fail):
                    rc_fail = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op="sc_swap_take", delay=0.0, notify=True))
                self.assertEqual(rc_fail, 2)
                self.assertEqual(len(post_calls), 3)
                fail_j = json.loads(buf_fail.getvalue())
                self.assertEqual(fail_j["code"], "UPSTREAM_TIMEOUT")
                self.assertTrue(fail_j.get("retry_staged"))
                self.assertTrue((Path(td) / "pending_sc_take.json").is_file())

                # 2. Now POST succeeds on attempt #3 (HTTP 0 -> HTTP 503 -> HTTP 200)!
                flaky_posts = []

                def _succeed_on_3rd(method, url, **kw):
                    if url.endswith("/api/params"):
                        return 200, {"chain_id": "poa-mainnet-1"}, {}
                    if url.endswith("/api/swap-intent"):
                        flaky_posts.append(url)
                        if len(flaky_posts) == 1:
                            return 0, {"error": "ReadTimeout"}, {}
                        if len(flaky_posts) == 2:
                            return 503, {"error": "temporarily unavailable"}, {}
                        return 200, {"ok": True, "offer": oid, "ref": "retry3_ref_ok", "receipt_ready": False, "hold_s": 1800, "grace_s": 1800}, {}
                    return 404, {}, {}

                buf_ok = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_w["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "rest_post", return_value=(200, {"ok": True})), \
                     mock.patch.object(poaswap_exec, "http_request_json", side_effect=_succeed_on_3rd), \
                     mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True}), \
                     mock.patch("time.sleep", return_value=None), \
                     contextlib.redirect_stdout(buf_ok):
                    rc_ok = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op="sc_swap_take", delay=0.0, notify=True))
                self.assertEqual(rc_ok, 0)
                self.assertEqual(len(flaky_posts), 3)
                ok_j = json.loads(buf_ok.getvalue())
                self.assertEqual(ok_j["results"][0]["attempts"], 3)

                # 3. Verify `poaswap-inline` 3-retry loop, deduplicated error text, Try Again button, and broadcast safety
                plugin_path = REPO_ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py"
                spec = importlib.util.spec_from_file_location("poaswap_inline_retry_test", plugin_path)
                assert spec and spec.loader
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                # Create an active pending swap pointer
                (Path(td) / "pending_sc_take.json").write_text(
                    json.dumps({"op": "sc_swap_take", "confirm_token": "psw1_" + "a" * 32, "expires_at": int(time.time()) + 600}),
                    encoding="utf-8",
                )

                # 3a. All 3 attempts fail with duplicated UPSTREAM_TIMEOUT prefix -> deduped text + Try Again button!
                inline_calls = []

                def _inline_timeout_all(ns):
                    inline_calls.append(ns.op)
                    print(json.dumps({"ok": False, "code": "UPSTREAM_TIMEOUT", "error": "UPSTREAM_TIMEOUT: minepoa.com timed out checking offer (HTTP 0, 0 funds spent)."}))
                    return 2

                prog_state: dict = {}
                with mock.patch.object(poaswap_exec, "cmd_confirm_pending", side_effect=_inline_timeout_all), \
                     mock.patch.object(mod, "CONFIRM_RETRY_BACKOFFS", (0.0, 0.0)):
                    res_fail = mod._execute_psw_action("psw:confirm:swap", progress_state=prog_state)
                self.assertFalse(res_fail["ok"])
                self.assertEqual(len(inline_calls), 3)
                self.assertNotIn("UPSTREAM_TIMEOUT: UPSTREAM_TIMEOUT:", res_fail["text"])
                self.assertIn("after 3 tries", res_fail["text"])
                self.assertIn("0 funds spent", res_fail["text"])
                self.assertEqual(res_fail["inline_rows"][0][0]["text"], "🔄 Try Again")
                self.assertEqual(res_fail["inline_rows"][0][0]["callback_data"], "psw:confirm:swap")
                self.assertTrue(any("Post Buy Intent" in b["text"] for row in res_fail["inline_rows"] for b in row))

                # 3b. Fails twice then succeeds on 3rd try!
                recover_calls = []

                def _inline_recover_3rd(ns):
                    recover_calls.append(ns.op)
                    if len(recover_calls) < 3:
                        print(json.dumps({"ok": False, "code": "UPSTREAM_TIMEOUT", "error": "minepoa.com timed out (HTTP 0)"}))
                        return 2
                    print(json.dumps({"ok": True, "registered": 2, "total": 2, "receipt_ready_now": 0}))
                    return 0

                with mock.patch.object(poaswap_exec, "cmd_confirm_pending", side_effect=_inline_recover_3rd), \
                     mock.patch.object(mod, "CONFIRM_RETRY_BACKOFFS", (0.0, 0.0)):
                    res_rec = mod._execute_psw_action("psw:confirm:swap")
                self.assertTrue(res_rec["ok"])
                self.assertEqual(len(recover_calls), 3)
                self.assertIn("Registered 2/2", res_rec["text"])

                # 3c. Broadcast op (`sc_take_complete`) NEVER auto-retries!
                (Path(td) / "pending_sc_complete.json").write_text(
                    json.dumps({"op": "sc_take_complete", "confirm_token": "psw1_" + "b" * 32, "expires_at": int(time.time()) + 600}),
                    encoding="utf-8",
                )
                bcast_calls = []

                def _bcast_timeout(ns):
                    bcast_calls.append(ns.op)
                    print(json.dumps({"ok": False, "code": "UPSTREAM_TIMEOUT", "error": "RPC timeout"}))
                    return 2

                with mock.patch.object(poaswap_exec, "cmd_confirm_pending", side_effect=_bcast_timeout), \
                     mock.patch.object(mod, "CONFIRM_RETRY_BACKOFFS", (0.0, 0.0)):
                    mod._execute_psw_action("psw:confirm:sc_take_complete")
                self.assertEqual(len(bcast_calls), 1)
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_skip_afk_button_wave_queue_and_price_picker_seller_ladder(self) -> None:
        """
        Verify:
        1. `render_wave_price_picker` displays each live seller's exact ask price, ask count & AFK badge,
           and offers Skip-AFK Wave Queue buttons (`:skip_afk`) + 1-tap `⏭️ Skip AFK Now (2)`.
        2. `psw:stage_buy2_skip_afk` refuses a surprise 10x price jump (and NEVER picks a 3,333x outlier ahead of
           cheaper asks!), returning `NON_AFK_PRICE_JUMP` with 1-tap RFQ & Wait Queue buttons.
        3. When a reasonably priced non-AFK seller exists (<= 2.5x floor), `psw:stage_buy2_skip_afk` skips AFK
           sellers and immediately stages the non-AFK offers; normal AFK cards show `⏭️ Skip AFK Sellers`.
        4. `psw:queue_start:8:0.0045:skip_afk` persists `skip_afk=True`, displays `🛡️ Skip AFK ON`, stays in
           watching mode while floor sellers are AFK, and auto-stages once a non-AFK ask appears <= 0.0045.
        """
        import argparse
        import contextlib
        import importlib.util
        import io
        import poa_chain_crypto
        import poa_crypto
        import poaswap_exec
        import poaswap_keys
        import poaswap_wallet

        with tempfile.TemporaryDirectory() as td:
            old_env = os.environ.get("POASWAP_HOME")
            os.environ["POASWAP_HOME"] = td
            try:
                poa_w = poa_crypto.keypair_from_seed(bytes([0x66] * 32))
                poaswap_keys.save_wallet("k01", poa_w, set_default=True)
                sol_w = poa_chain_crypto.sol_generate_keypair()
                poaswap_wallet.save_crypto_wallet(alias="sol-main", chain="solana", kp=sol_w, label="SOL Vault", set_default=True)
                seller_sol = poa_chain_crypto.sol_generate_keypair()
                ready_nonce = {
                    "ok": True,
                    "initialized": True,
                    "nonce_account": sol_w["address"],
                    "nonce_hash": poa_crypto.b58encode(bytes([0x77] * 32)),
                    "slot": 0,
                }
                future_exp = int(time.time()) + 86400
                m_afk1 = "poa1AfkFloor1111111111111111111111111111111111"
                m_afk2 = "poa1AfkSecond222222222222222222222222222222222"
                m_jump = "poa1JumpAsk33333333333333333333333333333333333"
                m_wild = "poa1WildOutlier4444444444444444444444444444444"
                m_fair = "poa1FairActive55555555555555555555555555555555"

                o_afk1 = "1" * 64
                o_afk2 = "2" * 64
                o_jump = "3" * 64
                o_wild = "4" * 64
                o_fair = "5" * 64

                def _ask(oid, px, maker, record=None):
                    return {
                        "id": oid,
                        "poa": 1000000.0,
                        "want": px,
                        "px": px,
                        "exp": future_exp,
                        "takeable": True,
                        "payout": {"state": "verified", "chain": "solana", "address": seller_sol["address"]},
                        "maker": {"addr": maker},
                        "record": record,
                    }

                jump_book = {
                    "pairs": [
                        {
                            "asset": "SOL",
                            "chain": "solana",
                            "asks": [
                                _ask(o_afk1, 0.003, m_afk1, None),
                                _ask(o_afk2, 0.004, m_afk2, None),
                                _ask(o_jump, 0.03, m_jump, {"filled": 0, "closed": 2, "med_s": None, "thin": False}),
                                _ask(o_wild, 10.0, m_wild, {"filled": 3, "closed": 3, "med_s": 240, "thin": False}),
                            ],
                        }
                    ]
                }
                jump_swaps = {
                    o_afk1: {"offer_id": o_afk1, "state": "open", "maker": m_afk1, "poa_locked": "1000000", "fee": {"taker_receives_poa": "990000"}, "want": {"chain": "solana", "asset": "SOL", "amount": "0.003", "to": seller_sol["address"]}, "expires_ts": future_exp, "takes": {"registered": 16, "released": 0, "lapsed_unsigned": 16, "pending": 0}},
                    o_afk2: {"offer_id": o_afk2, "state": "open", "maker": m_afk2, "poa_locked": "1000000", "fee": {"taker_receives_poa": "990000"}, "want": {"chain": "solana", "asset": "SOL", "amount": "0.004", "to": seller_sol["address"]}, "expires_ts": future_exp, "takes": {"registered": 2, "released": 0, "lapsed_unsigned": 2, "pending": 0}},
                    o_jump: {"offer_id": o_jump, "state": "open", "maker": m_jump, "poa_locked": "1000000", "fee": {"taker_receives_poa": "990000"}, "want": {"chain": "solana", "asset": "SOL", "amount": "0.03", "to": seller_sol["address"]}, "expires_ts": future_exp, "takes": {"registered": 0, "released": 0, "lapsed_unsigned": 0, "pending": 0}},
                    o_wild: {"offer_id": o_wild, "state": "open", "maker": m_wild, "poa_locked": "1000000", "fee": {"taker_receives_poa": "990000"}, "want": {"chain": "solana", "asset": "SOL", "amount": "10", "to": seller_sol["address"]}, "expires_ts": future_exp, "takes": {"registered": 3, "released": 3, "lapsed_unsigned": 0, "pending": 0}},
                }

                # 1. Wave price picker shows exact per-seller price ladder & AFK badges + Skip-AFK callbacks!
                with mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, jump_book) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, jump_swaps)):
                    ptxt, prows = poaswap_exec.render_wave_price_picker(target_fills=8, pair="SOL-solana")
                self.assertIn("Live Sellers:", ptxt)
                self.assertIn("0.003 SOL/1M (1 ask) · 🔴 0/16 signed (AFK)", ptxt)
                self.assertIn("0.004 SOL/1M (1 ask) · 🔴 0/2 signed (AFK)", ptxt)
                self.assertIn("0.03 SOL/1M (1 ask) · 🟠 0/2 fills", ptxt)
                self.assertIn("10 SOL/1M (1 ask) · 🟢 fast", ptxt)
                flat_cbs = [b["callback_data"] for row in prows for b in row]
                self.assertIn("psw:queue_start:8:0.00375:skip_afk", flat_cbs)
                self.assertIn("psw:queue_start:8:0.0045:skip_afk", flat_cbs)
                self.assertIn("psw:stage_buy2_skip_afk", flat_cbs)

                # Load inline plugin
                plug_path = REPO_ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py"
                spec = importlib.util.spec_from_file_location("poaswap_inline_skip_afk_test", plug_path)
                assert spec and spec.loader
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                # 2. Normal buy card on AFK floor attaches `⏭️ Skip AFK Sellers` + `📣 Post Buy Intent (RFQ)`!
                sent_presets = []
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, jump_book) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, jump_swaps)), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_w["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", side_effect=lambda *a, **kw: sent_presets.append((a, kw)) or {"ok": True}):
                    res_norm = mod._execute_psw_action("psw:stage_buy2")
                self.assertTrue(res_norm["ok"])
                extra_btns = [b["callback_data"] for row in (sent_presets[-1][1].get("extra_inline_rows") or []) for b in row]
                self.assertIn("psw:stage_buy2_skip_afk", extra_btns)
                self.assertTrue(any(cb.startswith("psw:stage_rfq:") for cb in extra_btns))

                # 3. `psw:stage_buy2_skip_afk` refuses 10x jump (0.03 vs 0.003) and NEVER jumps to 10.0 outlier!
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, jump_book) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, jump_swaps)):
                    res_jump = mod._execute_psw_action("psw:stage_buy2_skip_afk")
                self.assertFalse(res_jump["ok"])
                self.assertIn("10.0x", res_jump["text"])
                self.assertIn("0.03 SOL/1M", res_jump["text"])
                jump_cbs = [b["callback_data"] for row in res_jump["inline_rows"] for b in row]
                self.assertIn("psw:queue_start:8:0.0045:skip_afk", jump_cbs)
                self.assertTrue(any(cb.startswith("psw:stage_rfq:") for cb in jump_cbs))

                # 4. Arm Skip-AFK Wave Queue <= 0.0045: stays watching while all <= 0.0045 are AFK!
                (Path(td) / "pending_sc_take.json").unlink(missing_ok=True)
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, jump_book) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, jump_swaps)), \
                     mock.patch.object(poaswap_exec, "send_inline", return_value={"ok": True}):
                    res_arm = mod._execute_psw_action("psw:queue_start:8:0.0045:skip_afk")
                self.assertTrue(res_arm["ok"])
                self.assertIn("Skip AFK ON", res_arm["text"])
                self.assertIn("Watching", res_arm["text"])
                q_saved = poaswap_exec.load_buy_queue()
                self.assertTrue(q_saved["active"])
                self.assertTrue(q_saved["skip_afk"])
                self.assertEqual(q_saved["max_price"], 0.0045)
                q_card_txt, _ = poaswap_exec.render_buy_queue_card(q_saved, [])
                self.assertIn("Skip AFK ON", q_card_txt)

                # 5. Once a fair non-AFK seller posts at 0.0042 (<= 0.0045 and <= 2.5x floor), BOTH
                #    `psw:stage_buy2_skip_afk` AND `maybe_prompt_next_buy_wave` pick them immediately!
                fair_book = {
                    "pairs": [
                        {
                            "asset": "SOL",
                            "chain": "solana",
                            "asks": [
                                _ask(o_afk1, 0.003, m_afk1, None),
                                _ask(o_fair, 0.0042, m_fair, {"filled": 5, "closed": 5, "med_s": 90, "thin": False}),
                            ],
                        }
                    ]
                }
                fair_swaps = dict(jump_swaps)
                fair_swaps[o_fair] = {"offer_id": o_fair, "state": "open", "maker": m_fair, "poa_locked": "1000000", "fee": {"taker_receives_poa": "990000"}, "want": {"chain": "solana", "asset": "SOL", "amount": "0.0042", "to": seller_sol["address"]}, "expires_ts": future_exp, "takes": {"registered": 5, "released": 5, "lapsed_unsigned": 0, "pending": 0}}
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "rest_get", side_effect=lambda p, params=None: (200, fair_book) if p == "/book" else (200, {"fills": []})), \
                     mock.patch.object(poaswap_exec, "_fetch_live_swaps_by_id", return_value=(200, fair_swaps)), \
                     mock.patch.object(poaswap_exec, "resolve_verified_payout_address", return_value={"ok": True, "source": "minepoa_chains", "chain_key": "solana", "addr": sol_w["address"], "verified": True}), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", return_value={"ok": True}):
                    res_fair_stage = poaswap_exec.maybe_prompt_next_buy_wave(notify=True, force_stage=True)
                self.assertTrue(res_fair_stage["staged"])
                self.assertEqual(res_fair_stage["offers"], [o_fair])
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_sync_repo_artifacts_anchors_and_ci_cd_guards(self) -> None:
        """
        Verify CI/CD upstream sync & Raspberry Pi CD rollback/reload guards:
        1. `sync_repo_artifacts` deterministically updates manifest, protocol reference, SKILL.md,
           and SOUL.md anchors while enforcing SOUL.md <= 8500 UTF-8 bytes.
        2. Commit-only upstream redeploy skips writes (`updated=False`) unless `force=True`.
        3. Live repo SOUL.md & SKILL.md have valid UPSTREAM-SYNC anchors and SOUL.md <= 8500 bytes.
        4. `poaswap_autoupdate.sh` enforces bash -n, py_compile, bin/*.py gateway reload, and post-deploy rollback.
        """
        import poaswap_self_update as su

        live_soul = (REPO_ROOT / "SOUL.md").read_text(encoding="utf-8")
        live_skill = (REPO_ROOT / "skills" / "poaswap-trade" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn(su.UPSTREAM_START_TAG, live_soul)
        self.assertIn(su.UPSTREAM_END_TAG, live_soul)
        self.assertIn(su.UPSTREAM_START_TAG, live_skill)
        self.assertIn(su.UPSTREAM_END_TAG, live_skill)
        self.assertLessEqual(len(live_soul.encode("utf-8")), 8500)

        autoupdate_sh = (REPO_ROOT / "bin" / "poaswap_autoupdate.sh").read_text(encoding="utf-8")
        self.assertIn("bash -n", autoupdate_sh)
        self.assertIn("py_compile", autoupdate_sh)
        self.assertIn("bin/.*\\.py$", autoupdate_sh)
        self.assertIn("post_activate_health_check", autoupdate_sh)
        self.assertIn("rollback_to_prev", autoupdate_sh)

        with tempfile.TemporaryDirectory() as td:
            tr = Path(td)
            (tr / "skills" / "poaswap-trade" / "references").mkdir(parents=True)
            (tr / "SOUL.md").write_text(live_soul, encoding="utf-8")
            (tr / "skills" / "poaswap-trade" / "SKILL.md").write_text(live_skill, encoding="utf-8")

            snap1 = {
                "fetched_at": 1797631200,
                "origin": "https://poaswap.io",
                "api_version": "1.1.26",
                "commit": "abcdef1234567890",
                "route_count": 2,
                "routes": [
                    {"method": "GET", "path": "/health", "summary": "Health"},
                    {"method": "GET", "path": "/book", "summary": "Order book"},
                ],
                "route_keys": ["GET /book", "GET /health"],
                "mcp_tool_count": 2,
                "mcp_tools": ["book", "health"],
                "openapi_surface_sha256": "surf_hash_1",
                "llms_sha256": "llms_hash_1",
                "llms_bytes": 32000,
                "minepoa": {"chain_id": "poa-mainnet-1", "open_epoch": 220, "engine_sha256": "e" * 64, "params_sha256": "p" * 64},
            }
            drift1 = su.compute_drift({}, snap1)
            r1 = su.sync_repo_artifacts(snap1, drift1, repo_root=tr, force=False)
            self.assertTrue(r1["updated"])
            self.assertIn("upstream/manifest.json", r1["updated_files"])
            self.assertIn("skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md", r1["updated_files"])
            self.assertIn("skills/poaswap-trade/SKILL.md", r1["updated_files"])
            self.assertIn("SOUL.md", r1["updated_files"])
            updated_soul = (tr / "SOUL.md").read_text(encoding="utf-8")
            self.assertIn("v1.1.26", updated_soul)
            self.assertLessEqual(len(updated_soul.encode("utf-8")), 8500)

            # Commit-only redeploy (same version, surface, llms, pins) skips write unless force=True
            snap2 = dict(snap1)
            snap2["commit"] = "9999998888887777"
            prev_m = su.load_repo_manifest(tr)
            drift2 = su.compute_drift(prev_m, snap2)
            r2 = su.sync_repo_artifacts(snap2, drift2, repo_root=tr, force=False)
            self.assertFalse(r2["updated"])
            r2_force = su.sync_repo_artifacts(snap2, drift2, repo_root=tr, force=True)
            self.assertTrue(r2_force["updated"])
            self.assertEqual(su.load_repo_manifest(tr)["commit"], "999999888888")


if __name__ == "__main__":
    unittest.main()
