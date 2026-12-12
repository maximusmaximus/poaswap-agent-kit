#!/usr/bin/env python3
"""Unit tests for poa_crypto.py and Solana v0 transaction construction."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

from poa_crypto import (
    CryptoError,
    b58decode,
    b58encode,
    build_identity_link_message,
    canonical_json,
    ed25519_verify_b58,
    format_micros_to_poa,
    generate_poa_wallet,
    keypair_from_seed,
    parse_poa_to_micros,
    redact_secrets,
    sign_chains_update_tx,
    sign_identity_link_tx,
    sign_native_transfer,
    sign_ownership_proof,
    sign_poaswap_intent,
    sign_swap_cancel_tx,
    sign_swap_offer_tx,
    verify_ownership_proof,
    verify_wallet_dict,
)
from poaswap_exec import build_unsigned_sol_v0_transfer


class TestCryptoAndSwaps(unittest.TestCase):
    def test_poa_keygen_v1_parity(self):
        seed = bytes(range(32))
        w = keypair_from_seed(seed, created="2026-11-30T00:00:00.000Z")
        self.assertEqual(w["version"], 1)
        self.assertTrue(w["address"].startswith("poa1"))
        self.assertEqual(w["address"], "poa1" + w["pubkey"])
        self.assertEqual(b58decode(w["privkey"], expected_len=32), seed)
        self.assertEqual(verify_wallet_dict(w)["address"], w["address"])

    def test_amounts_integer_micros(self):
        self.assertEqual(parse_poa_to_micros("100"), 100_000_000)
        self.assertEqual(parse_poa_to_micros("100.5"), 100_500_000)
        self.assertEqual(format_micros_to_poa(123_456_789), "123.456789")
        with self.assertRaises(CryptoError):
            parse_poa_to_micros("0")
        with self.assertRaises(CryptoError):
            parse_poa_to_micros("1.1234567")

    def test_swap_offer_and_cancel_signing(self):
        w = generate_poa_wallet()
        parent = "a" * 64
        signed_offer, offer_id = sign_swap_offer_tx(
            w["privkey"],
            amount_poa="1000000",
            chain="solana",
            asset="SOL",
            want_amount="0.03",
            pay_to="7ForAyY3YsVRykrRG11gG4TYdzcLSxAeXw4CJmYvAWph",
            expires_ts=1800003600,
            nonce=1,
            ts=1800000000,
            parents=[parent],
            memo="test-offer",
        )
        self.assertEqual(len(offer_id), 64)
        self.assertEqual(signed_offer["type"], "swap-offer")
        self.assertEqual(signed_offer["amount"], "1000000.000000")
        unsigned = {k: v for k, v in signed_offer.items() if k != "sig"}
        self.assertTrue(ed25519_verify_b58(w["address"], canonical_json(unsigned).encode("utf-8"), signed_offer["sig"]))

        signed_cancel, cancel_id = sign_swap_cancel_tx(
            w["privkey"],
            offer_id=offer_id,
            nonce=2,
            ts=1800004000,
            parents=[offer_id],
        )
        self.assertEqual(len(cancel_id), 64)
        self.assertEqual(signed_cancel["offer"], offer_id)

    def test_chains_update_and_identity_link(self):
        w = generate_poa_wallet()
        msg = build_identity_link_message(
            vault="vault_1234",
            poa=w["address"],
            network="solana",
            addr="7ForAyY3YsVRykrRG11gG4TYdzcLSxAeXw4CJmYvAWph",
        )
        self.assertTrue(msg.startswith("poa-idlink-v1:{"))
        tx_c, tid_c = sign_chains_update_tx(
            w["privkey"],
            chains={"solana": "7ForAyY3YsVRykrRG11gG4TYdzcLSxAeXw4CJmYvAWph", "ethereum": "0x" + "1" * 40},
            nonce=1,
            ts=1800000000,
            parents=[],
        )
        self.assertEqual(len(tid_c), 64)
        self.assertEqual(tx_c["type"], "chains-update")

        tx_l, tid_l = sign_identity_link_tx(
            w["privkey"],
            vault="vault_1234",
            network="solana",
            chain_addr="7ForAyY3YsVRykrRG11gG4TYdzcLSxAeXw4CJmYvAWph",
            link_sig="3" * 80,
            nonce=2,
            ts=1800000010,
            parents=[],
        )
        self.assertEqual(len(tid_l), 64)
        self.assertEqual(tx_l["type"], "identity-link")

    def test_poaswap_intent_signing_and_mismatch_refusal(self):
        w = generate_poa_wallet()
        body = {
            "type": "poaswap-intent-v1",
            "agent": w["address"],
            "side": "buy",
            "pair": "SOL|solana",
            "size": "100000",
            "max_price": "0.02",
            "created": 1800000000,
            "expires": 1800003600,
            "nonce": "abcdef123456",
        }
        canon = canonical_json(body)
        signed = sign_poaswap_intent(w["privkey"], body, expected_canonical=canon)
        self.assertTrue(ed25519_verify_b58(w["address"], canon.encode("utf-8"), signed["sig"]))
        with self.assertRaises(CryptoError):
            sign_poaswap_intent(w["privkey"], body, expected_canonical=canon + " ")

    def test_ownership_proof_and_blind_sign_refusal(self):
        w = generate_poa_wallet()
        env = sign_ownership_proof(w["privkey"], message="Verify POASWAP-AGENT wallet ownership")
        self.assertTrue(verify_ownership_proof(env))
        for bad in ('{"type":"transfer"}', '{"type":"swap-offer"}', "poaswap-intent-v1", "poa-idlink-v1:x", "poa-owns:poa1"):
            with self.assertRaises(CryptoError):
                sign_ownership_proof(w["privkey"], message=bad)

    def test_native_transfer_and_solana_v0_tx(self):
        w1, w2 = generate_poa_wallet(), generate_poa_wallet()
        tx, tid = sign_native_transfer(
            w1["privkey"],
            to_address=w2["address"],
            amount_poa="25.5",
            nonce=1,
            ts=1800000000,
            parents=["b" * 64],
            memo="unit-test",
        )
        self.assertEqual(len(tid), 64)
        self.assertEqual(tx["amount"], "25.500000")

        from_sol = b58encode(bytes([1] * 32))
        to_sol = b58encode(bytes([2] * 32))
        bh = b58encode(bytes([3] * 32))
        raw_tx, raw_msg = build_unsigned_sol_v0_transfer(from_sol, to_sol, 50_000_000, bh)
        self.assertEqual(raw_tx[0], 1)
        self.assertEqual(raw_tx[1:65], b"\x00" * 64)
        self.assertEqual(raw_tx[65:], raw_msg)
        self.assertEqual(raw_msg[0], 0x80)

    def test_redaction(self):
        sample = (
            'pk_1234567890abcdef psk_1234567890abcdef vclm_1234567890abcdef '
            'VENICE_INFERENCE_KEY_AbCdEf1234567890 1234567890:AAFakeTokenValue123456789012345 '
            '{"privkey":"4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi"}'
        )
        red = redact_secrets(sample)
        self.assertNotIn("pk_1234567890abcdef", red)
        self.assertNotIn("psk_1234567890abcdef", red)
        self.assertNotIn("vclm_1234567890abcdef", red)
        self.assertNotIn("VENICE_INFERENCE_KEY_", red)
        self.assertNotIn("AAFakeTokenValue", red)
        self.assertNotIn("4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi", red)

    def test_canonical_json_multiline_lf_values_strict_keys_and_memos(self):
        encoded = canonical_json({"note": "Line 1\n> Quote — ok\nLine 3"})
        self.assertEqual(encoded, '{"note":"Line 1\\n> Quote — ok\\nLine 3"}')
        for bad_val in ("a\r\nb", "a\rb", "a\tb", "a\x00b", "a\ud800b"):
            with self.assertRaises(CryptoError, msg=f"expected rejection for {bad_val!r}"):
                canonical_json({"note": bad_val})
        with self.assertRaises(CryptoError):
            canonical_json({"bad\nkey": "ok"})

        w1, w2 = generate_poa_wallet(), generate_poa_wallet()
        with self.assertRaises(CryptoError):
            sign_native_transfer(
                w1["privkey"],
                to_address=w2["address"],
                amount_poa="1",
                nonce=1,
                ts=1800000000,
                parents=["b" * 64],
                memo="line1\nline2",
            )
        with self.assertRaises(CryptoError):
            sign_swap_offer_tx(
                w1["privkey"],
                amount_poa="100",
                chain="solana",
                asset="SOL",
                want_amount="0.01",
                pay_to="7ForAyY3YsVRykrRG11gG4TYdzcLSxAeXw4CJmYvAWph",
                expires_ts=1800003600,
                nonce=1,
                ts=1800000000,
                parents=["a" * 64],
                memo="line1\nline2",
            )


if __name__ == "__main__":
    unittest.main()
