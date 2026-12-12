#!/usr/bin/env python3
"""Unit tests for HMAC confirmation tokens, self-custody/hosted vaults, pull-local, and dual-clock balance."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

from poa_confirm import cancel_all, canonical_binding, mint_token, verify_and_consume
from poa_crypto import generate_poa_wallet
from poa_tx_guard import (
    STATE_BROADCAST_UNKNOWN,
    STATE_CHECKPOINT_COVERED,
    STATE_INCLUDED_OPEN_WINDOW,
    STATE_PEER_FINAL,
    STATE_REJECTED_DEFINITIVE,
    classify_tx_state,
    compute_effective_balance,
)
from poaswap_keys import (
    _discover_local_sources,
    load_hosted_account,
    load_wallet,
    save_hosted_account,
    save_wallet,
)


class TestConfirmAndKeys(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sdir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_hmac_confirm_lifecycle(self):
        b = canonical_binding(op="hosted_swap_take", wallet_alias="main", actor="poa1abc", target="f" * 64, amount_micros=500_000_000)
        m = mint_token(b, state_dir=self.sdir, now=1000, ttl_s=120)
        tok = m["confirm_token"]
        self.assertTrue(tok.startswith("psw1_"))

        # Mismatched amount fails closed
        bad_b = canonical_binding(op="hosted_swap_take", wallet_alias="main", actor="poa1abc", target="f" * 64, amount_micros=500_000_001)
        ok, code, _ = verify_and_consume(tok, bad_b, state_dir=self.sdir, now=1010)
        self.assertFalse(ok)
        self.assertEqual(code, "CONFIRM_MISMATCH")

        # Expired fails closed
        ok_exp, code_exp, _ = verify_and_consume(tok, b, state_dir=self.sdir, now=1200)
        self.assertFalse(ok_exp)
        self.assertEqual(code_exp, "CONFIRM_EXPIRED")

        # Valid single-use succeeds once then fails replay
        m2 = mint_token(b, state_dir=self.sdir, now=1000, ttl_s=120)
        ok1, c1, _ = verify_and_consume(m2["confirm_token"], b, state_dir=self.sdir, now=1050)
        self.assertTrue(ok1)
        self.assertEqual(c1, "OK")
        ok2, c2, _ = verify_and_consume(m2["confirm_token"], b, state_dir=self.sdir, now=1051)
        self.assertFalse(ok2)
        self.assertEqual(c2, "CONFIRM_UNKNOWN")

        mint_token(b, state_dir=self.sdir, now=1000, ttl_s=120)
        self.assertEqual(cancel_all(self.sdir), 1)

    def test_self_custody_hosted_and_pull_local(self):
        w = generate_poa_wallet()
        meta = save_wallet("swap1", w, tag="test", set_default=True, state_dir=self.sdir)
        self.assertTrue(meta["is_default"])
        alias, loaded = load_wallet(state_dir=self.sdir)
        self.assertEqual(alias, "swap1")
        self.assertEqual(loaded["address"], w["address"])

        # Hosted account storage
        save_hosted_account("h1", "synthetic_hosted_key_0001", address=w["address"], set_default=True, state_dir=self.sdir)
        ha, hdoc = load_hosted_account(state_dir=self.sdir)
        self.assertEqual(ha, "h1")
        self.assertEqual(hdoc["api_key"], "synthetic_hosted_key_0001")

        # Pull-local discovery
        src_dir = self.sdir / "external_vault"
        src_dir.mkdir()
        w_ext = generate_poa_wallet()
        (src_dir / "ext1.json").write_text(json.dumps(w_ext), encoding="utf-8")
        (src_dir / "key").write_text("synthetic_hosted_key_0002\n", encoding="utf-8")
        found = _discover_local_sources(str(src_dir))
        self.assertEqual(len(found["self_custody"]), 1)
        self.assertEqual(found["self_custody"][0]["address"], w_ext["address"])
        self.assertEqual(len(found["hosted"]), 1)

    def test_dual_clock_balance_and_six_state_tx(self):
        addr = generate_poa_wallet()["address"]
        other = generate_poa_wallet()["address"]
        now_s = 1_800_000_000
        addr_data = {
            "balance": "1000.000000",
            "balance_as_of": {"checkpoint_height": 500},
            "txs": [
                # Covered by checkpoint cutoff -> must NOT double count
                {"id": "1" * 64, "type": "transfer", "from_addr": other, "to_addr": addr, "amount": "500.000000", "atts": 5, "final": 1, "ts": now_s - 2000},
                # Open window final inflow (+200)
                {"id": "2" * 64, "type": "transfer", "from_addr": other, "to_addr": addr, "amount": "200.000000", "atts": 5, "final": 1, "ts": now_s - 100},
                # Open window pending outflow (-50)
                {"id": "3" * 64, "type": "transfer", "from_addr": addr, "to_addr": other, "amount": "50.000000", "atts": 2, "final": 0, "ts": now_s - 30},
            ],
        }
        bal = compute_effective_balance(addr, addr_data, checkpoint_cutoff_ts=now_s - 1500, state_dir=self.sdir)
        self.assertEqual(bal["checkpointed_poa"], "1000.000000")
        self.assertEqual(bal["effective_spendable_poa"], "1150.000000")

        # 6-state transitions
        self.assertEqual(classify_tx_state()["state"], STATE_BROADCAST_UNKNOWN)
        self.assertEqual(classify_tx_state(receipt={"status": "included"})["state"], STATE_INCLUDED_OPEN_WINDOW)
        self.assertEqual(classify_tx_state(addr_tx={"id": "a" * 64, "atts": 5})["state"], STATE_PEER_FINAL)
        self.assertEqual(classify_tx_state(receipt={"status": "included", "checkpoint_covered": True})["state"], STATE_CHECKPOINT_COVERED)
        self.assertEqual(classify_tx_state(receipt={"status": "rejected", "code": "bad_nonce"})["state"], STATE_REJECTED_DEFINITIVE)
        # Never downgrade prior confirmed state during temporary 503
        self.assertEqual(classify_tx_state(prior_state=STATE_PEER_FINAL)["state"], STATE_PEER_FINAL)


if __name__ == "__main__":
    unittest.main()
