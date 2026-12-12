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

    def test_fx_quote2_trades_and_sync_repo_updates_soul_and_skill(self) -> None:
        buf_fx = io.StringIO()
        with mock.patch.object(poaswap_cli, "rest_get", return_value=(200, {"rate": "142.50", "stale": False, "source": "coingecko", "age_s": 12})), \
             contextlib.redirect_stdout(buf_fx):
            self.assertEqual(poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="fx", card=True)), 0)
        self.assertIn("$142.50", buf_fx.getvalue())

        buf_q2 = io.StringIO()
        with mock.patch.object(poaswap_cli, "rest_get", return_value=(200, {"avg_price_per_1m": "0.0030", "price_impact_pct": "0.0", "route": {"levels": [{"offer_id": "a" * 64, "poa": "1500", "want_amount": "0.0000045 SOL"}]}})), \
             contextlib.redirect_stdout(buf_q2):
            self.assertEqual(
                poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="quote2", pair="SOL-solana", side=None, poa="1500", sol=None, usd=None, pick=None, taker=None, card=True)),
                0,
            )
        self.assertIn("0.0030 / 1M POA", buf_q2.getvalue())

        buf_tr = io.StringIO()
        with mock.patch.object(poaswap_cli, "rest_get", return_value=(200, {"trades": [{"poa": "500000", "px": "0.0031", "self_fill": False}]})), \
             contextlib.redirect_stdout(buf_tr):
            self.assertEqual(poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="trades", pair="SOL-solana", limit=5, card=True)), 0)
        self.assertIn("500,000 POA", buf_tr.getvalue())

        # Verify sync_repo_artifacts deterministically updates manifest, protocol ref, SKILL.md & SOUL.md
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "skills" / "poaswap-trade" / "references").mkdir(parents=True)
            (root / "SOUL.md").write_text(
                "# SOUL\n<!-- UPSTREAM-SYNC:START -->\nold\n<!-- UPSTREAM-SYNC:END -->\n",
                encoding="utf-8",
            )
            (root / "skills" / "poaswap-trade" / "SKILL.md").write_text(
                "# Trade\n<!-- UPSTREAM-SYNC:START -->\nold\n<!-- UPSTREAM-SYNC:END -->\n",
                encoding="utf-8",
            )
            snap = {
                "fetched_at": 1_800_000_000,
                "origin": "https://poaswap.io",
                "api_version": "1.1.26",
                "commit": "cafebabe1234",
                "route_count": 3,
                "routes": [
                    {"method": "GET", "path": "/fx", "summary": "SOL/USD rate"},
                    {"method": "GET", "path": "/quote2", "summary": "Best-execution buy quote"},
                    {"method": "GET", "path": "/trades/recent", "summary": "Recent real trades"},
                ],
                "route_keys": ["GET /fx", "GET /quote2", "GET /trades/recent"],
                "mcp_tool_count": 2,
                "mcp_tools": ["book", "self_custody_take"],
                "openapi_surface_sha256": "surf26",
                "llms_sha256": "llms26",
                "llms_bytes": 32000,
                "minepoa": {"engine_sha256": "e" * 64, "params_sha256": "p" * 64, "open_epoch": 191},
            }
            drift = poaswap_self_update.compute_drift({}, snap)
            res = poaswap_self_update.sync_repo_artifacts(snap, drift, repo_root=root)
            self.assertTrue(res["ok"])
            self.assertTrue(res["updated"])
            self.assertIn("upstream/manifest.json", res["updated_files"])
            self.assertIn("SOUL.md", res["updated_files"])
            self.assertIn("skills/poaswap-trade/SKILL.md", res["updated_files"])
            self.assertIn("1.1.26", (root / "SOUL.md").read_text(encoding="utf-8"))
            self.assertIn("81" if False else "1.1.26", (root / "skills" / "poaswap-trade" / "SKILL.md").read_text(encoding="utf-8"))

            # Commit-only redeploy (same contract) must NOT churn tracked files when force=False
            prev_m = poaswap_self_update.load_repo_manifest(root)
            snap2 = dict(snap, commit="deadbeef9999")
            drift2 = poaswap_self_update.compute_drift(prev_m, snap2)
            res2 = poaswap_self_update.sync_repo_artifacts(snap2, drift2, repo_root=root, force=False)
            self.assertFalse(res2["updated"])

            # Adding a new route triggers update to SKILL.md with the added route named!
            snap3 = dict(
                snap2,
                route_count=4,
                routes=snap["routes"] + [{"method": "GET", "path": "/new-route", "summary": "Brand new"}],
                route_keys=snap["route_keys"] + ["GET /new-route"],
                openapi_surface_sha256="surf26b",
            )
            drift3 = poaswap_self_update.compute_drift(prev_m, snap3)
            res3 = poaswap_self_update.sync_repo_artifacts(snap3, drift3, repo_root=root, force=False)
            self.assertTrue(res3["updated"])
            self.assertIn("GET /new-route", (root / "skills" / "poaswap-trade" / "SKILL.md").read_text(encoding="utf-8"))

    def test_confirm_min_age_blocks_immediate_self_confirm_without_consuming(self) -> None:
        import poa_confirm

        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            b = poa_confirm.canonical_binding(op="sc_chains_update", wallet_alias="k02", actor="poa1abc", target="chains-update")
            minted = poa_confirm.mint_token(b, state_dir=sd, now=2000)
            tok = minted["confirm_token"]

            ok_fast, code_fast, _ = poa_confirm.verify_and_consume(tok, b, state_dir=sd, now=2003, min_age_s=8)
            self.assertFalse(ok_fast)
            self.assertEqual(code_fast, "CONFIRM_TOO_FAST")

            ok_ok, code_ok, _ = poa_confirm.verify_and_consume(tok, b, state_dir=sd, now=2009, min_age_s=8)
            self.assertTrue(ok_ok)
            self.assertEqual(code_ok, "OK")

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

    def test_cli_chains_and_tx_receipt_cards(self) -> None:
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
                    return_value=(200, {"status": "included", "height": 2423, "final": 1, "atts": 8}, {}),
                ), contextlib.redirect_stdout(buf_rx):
                    rc_rx = poaswap_cli.cmd_v1_extras(argparse.Namespace(cmd="tx-receipt", txid="7" * 64, card=True))
                self.assertEqual(rc_rx, 0)
                self.assertIn("Height: 2423", buf_rx.getvalue())
                self.assertIn("final=1", buf_rx.getvalue())
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_coord_req_swap_fill_receipt_verify_and_durable_nonce_primitives(self) -> None:
        import struct
        import poa_chain_crypto
        import poa_crypto

        w = poa_crypto.generate_poa_wallet()
        req = poa_crypto.sign_coord_req(w["privkey"], op="swap-intent", fields={"offer": "a" * 64, "signed_tx": "AQ=="}, ts=1797000000, req_nonce="0" * 32)
        self.assertEqual(req["type"], "coord-req")
        unsigned = {k: v for k, v in req.items() if k != "sig"}
        self.assertTrue(poa_crypto.ed25519_verify_b58(w["address"], poa_crypto.canonical_json(unsigned).encode("utf-8"), req["sig"]))

        fill_body, fill_txid = poa_crypto.sign_swap_fill_tx(
            w["privkey"], offer_id="a" * 64, chain="solana", ref="ref123", recv_sig="sig456", nonce=3, ts=1797000001, parents=["1" * 64]
        )
        self.assertEqual(fill_body["type"], "swap-fill")
        self.assertEqual(fill_body["proof"]["recv_sig"], "sig456")
        self.assertEqual(len(fill_txid), 64)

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

        auth_kp = poa_chain_crypto.sol_generate_keypair()
        nonce_acc = poa_chain_crypto.sol_derive_with_seed_address(auth_kp["address"], "poaswap-nonce-0")
        fake_hash = bytes([7] * 32)
        raw_nonce = struct.pack("<II", 1, 1) + poa_crypto.b58decode(auth_kp["address"], 32) + fake_hash + struct.pack("<Q", 5000)
        parsed = poa_chain_crypto.sol_parse_nonce_account(raw_nonce)
        self.assertTrue(parsed["initialized"])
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

                sent_presets = []
                buf_ns = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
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
                (Path(td) / "pending_nonce_init.json").unlink()

                ready_nonce = {"slot": 0, "seed": "poaswap-nonce-0", "nonce_account": nonce_acc, "exists": True, "initialized": True, "nonce_hash": nonce_hash, "lamports": 535600}
                buf_dry = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "send_preset", side_effect=lambda p, **kw: sent_presets.append((p, kw.get("text", ""))) or {"ok": True}), \
                     contextlib.redirect_stdout(buf_dry):
                    rc_dry = poaswap_exec.cmd_sc_swap_take(
                        argparse.Namespace(offer=oid, auto=False, pair="SOL-solana", count=1, max_price=None, wallet="k01", from_crypto="sol-main", nonce_slot=None, allow_recent_blockhash=False, dry_run=True, confirm=None, notify=True)
                    )
                self.assertEqual(rc_dry, 0)

                def _fake_http(method, url, **kw):
                    if url.endswith("/api/params"):
                        return 200, {"chain_id": "poa-mainnet-1"}, {}
                    if url.endswith("/api/swap-intent"):
                        return 200, {"ok": True, "offer": oid, "ref": "solsig_registered_1", "receipt_ready": False, "hold_s": 1800, "grace_s": 1800}, {}
                    return 404, {}, {}

                buf_reg = io.StringIO()
                with mock.patch.object(poaswap_exec, "preflight_write_safety", return_value=(True, "ok", {})), \
                     mock.patch.object(poaswap_exec, "_inspect_live_offer_for_take", return_value=live_offer), \
                     mock.patch.object(poaswap_wallet, "fetch_sol_balances", return_value={"ok": True, "lamports": 58_000_000, "sol": "0.058"}), \
                     mock.patch.object(poaswap_wallet, "sol_fetch_durable_nonce", return_value=ready_nonce), \
                     mock.patch.object(poaswap_exec, "rest_post", return_value=(200, {"ok": True})), \
                     mock.patch.object(poaswap_exec, "http_request_json", side_effect=_fake_http), \
                     mock.patch.object(poaswap_exec, "send_preset", return_value={"ok": True}), \
                     mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True, "mocked": True}), \
                     contextlib.redirect_stdout(buf_reg):
                    rc_reg = poaswap_exec.cmd_confirm_pending(argparse.Namespace(op="sc_swap_take", delay=0.0, notify=True))
                self.assertEqual(rc_reg, 0)

                rmsg = poa_crypto.build_swap_receipt_msg(
                    offer_id=oid, maker=maker_poa["address"], taker=taker_poa["address"], poa_amount="1000000",
                    want_chain="solana", want_asset="SOL", want_amount="0.003", want_to=seller_sol["address"],
                    expires_ts=1999999999, ref="solsig_registered_1",
                )
                rsig = poa_crypto.b58encode(poa_chain_crypto.sol_sign_bytes(seller_sol["privkey_b58"], rmsg.encode("utf-8")))
                with mock.patch.object(
                    poaswap_exec,
                    "http_request_json",
                    return_value=(200, {"receipt_ready": True, "recv_sig": rsig, "receipt_msg": rmsg, "signer": seller_sol["address"], "hold_until": 2999999999}, {}),
                ), mock.patch.object(poaswap_watch, "send_preset", return_value={"ok": True}), \
                   mock.patch.object(poaswap_exec, "upsert_sc_takes_progress_card", return_value={"ok": True, "mocked": True}):
                    w_rep = poaswap_watch.process_sc_takes({"swaps": {}})
                self.assertEqual(w_rep["receipt_ready"], 1)

                def _fake_sol_rpc(method, params, **kw):
                    if method == "sendTransaction":
                        return "solsig_registered_1"
                    if method == "getSignatureStatuses":
                        return {"value": [{"confirmationStatus": "confirmed", "err": None}]}
                    return {}

                def _fake_fill_submit(sign_fn, **kw):
                    body, txid = sign_fn(kw["initial_nonce"], kw["initial_ts"], kw["parents"])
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
                self.assertEqual(poaswap_exec.list_sc_takes()[0]["stage"], "fill_submitted")
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env

    def test_inline_action_presets_live_progress_card_and_plugin_callbacks(self) -> None:
        import importlib.util
        import poaswap_notify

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
                self.assertIn("Check #2", edits[-1][1])

                plug_path = REPO_ROOT / "hermes_plugin" / "poaswap-inline" / "__init__.py"
                spec = importlib.util.spec_from_file_location("poaswap_inline_kit_test", plug_path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                res_cancel = mod._execute_psw_action("psw:cancel")
                self.assertTrue(res_cancel["ok"])
                self.assertIn("0 funds spent", res_cancel["text"])

                with mock.patch.object(poaswap_exec, "poll_sc_take_receipt", return_value={"status": "awaiting_receipt"}):
                    res_poll = mod._execute_psw_action("psw:takes_poll", message_id=901)
                self.assertTrue(res_poll["ok"])
                self.assertIn("Check #3", res_poll["text"])

                import inspect
                sig_p = inspect.signature(mod._wire_poaswap_telegram)
                self.assertGreaterEqual(len(sig_p.parameters), 2)
            finally:
                if old_env is None:
                    os.environ.pop("POASWAP_HOME", None)
                else:
                    os.environ["POASWAP_HOME"] = old_env


if __name__ == "__main__":
    unittest.main()
