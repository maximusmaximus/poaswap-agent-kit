#!/usr/bin/env python3
"""Unit tests for exclusive multi-chain crypto wallet, Solana atomic batching, EVM signing, labels & TG buttons."""

import json
import os
import sys
import tempfile
import unittest
import unittest.mock as mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

from poa_chain_crypto import (
    SOL_USDC_MINT,
    _ed25519_is_on_curve,
    evm_address_from_privkey,
    evm_checksum_address,
    evm_encode_erc20_transfer,
    evm_generate_keypair,
    evm_personal_sign,
    evm_sign_eip1559_tx,
    evm_verify_personal_sign,
    rlp_encode,
    sol_associated_token_address,
    sol_compile_and_sign_v0,
    sol_generate_keypair,
    sol_ix_create_ata_idempotent,
    sol_ix_spl_transfer_checked,
    sol_ix_transfer,
    sol_keypair_from_secret,
    sol_verify_bytes,
)
from poa_crypto import b58decode, b58encode, generate_poa_wallet, redact_secrets
import poaswap_batch
import poaswap_keys
import poaswap_notify
import poaswap_wallet


class TestCryptoWalletAndBatch(unittest.TestCase):
    def test_evm_official_vector_personal_sign_and_eip1559(self):
        # Official secp256k1 private key = 1 vector
        priv_one = "0x" + ("00" * 31) + "01"
        addr = evm_address_from_privkey(priv_one)
        self.assertEqual(addr, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf")
        self.assertEqual(evm_checksum_address(addr.lower()), addr)

        # EIP-191 personal_sign for minepoa chains-update
        msg = "poa-owns:poa1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
        sig = evm_personal_sign(priv_one, msg)
        self.assertTrue(sig.startswith("0x") and len(sig) == 132)
        self.assertTrue(evm_verify_personal_sign(addr, msg, sig))
        self.assertFalse(evm_verify_personal_sign(addr, msg + "!", sig))

        # ERC-20 transfer calldata & RLP
        cd = evm_encode_erc20_transfer(addr, 1_500_000)
        self.assertEqual(len(cd), 68)
        self.assertEqual(cd[:4].hex(), "a9059cbb")
        self.assertEqual(rlp_encode(0), b"\x80")
        self.assertEqual(rlp_encode(b"dog"), b"\x83dog")

        # EIP-1559 Type-2 tx signing (Base chainId 8453)
        raw_tx, tx_hash = evm_sign_eip1559_tx(
            priv_one,
            chain_id=8453,
            nonce=7,
            max_priority_fee_wei=100_000_000,
            max_fee_wei=1_000_000_000,
            gas_limit=21000,
            to_address=addr,
            value_wei=10**16,
        )
        self.assertTrue(raw_tx.startswith("0x02"))
        self.assertTrue(tx_hash.startswith("0x") and len(tx_hash) == 66)

    def test_solana_keygen_import_ata_and_atomic_batch_v0(self):
        kp = sol_generate_keypair(bytes([7] * 32))
        self.assertEqual(len(b58decode(kp["address"])), 32)
        # Import from 32-byte seed, 64-byte keypair, and JSON byte array
        self.assertEqual(sol_keypair_from_secret(kp["privkey_b58"])["address"], kp["address"])
        self.assertEqual(sol_keypair_from_secret(kp["keypair_64_b58"])["address"], kp["address"])
        arr_json = json.dumps(list(b58decode(kp["keypair_64_b58"])))
        self.assertEqual(sol_keypair_from_secret(arr_json)["address"], kp["address"])

        # Derived ATA MUST be off the Ed25519 curve (valid Solana PDA)
        ata = sol_associated_token_address(kp["address"], SOL_USDC_MINT)
        self.assertEqual(len(b58decode(ata)), 32)
        self.assertFalse(_ed25519_is_on_curve(b58decode(ata)))

        # Build & sign 5-recipient atomic SOL batch in ONE v0 transaction
        bh = b58encode(bytes([42] * 32))
        recipients = [sol_generate_keypair(bytes([i + 10] * 32))["address"] for i in range(5)]
        ixs = [sol_ix_transfer(kp["address"], r, (i + 1) * 1_000_000) for i, r in enumerate(recipients)]
        raw_tx, sig_b58, msg = sol_compile_and_sign_v0(
            fee_payer_seed_b58=kp["privkey_b58"],
            recent_blockhash_b58=bh,
            instructions=ixs,
        )
        self.assertEqual(raw_tx[0], 1)  # 1 signer signature
        self.assertEqual(msg[0], 0x80)  # v0 versioned message prefix
        self.assertTrue(sol_verify_bytes(kp["address"], msg, b58decode(sig_b58)))

        # Build & sign SPL USDC CreateIdempotent ATA + TransferChecked atomic tx
        spl_ixs = [
            sol_ix_create_ata_idempotent(kp["address"], recipients[0], SOL_USDC_MINT),
            sol_ix_spl_transfer_checked(
                owner_b58=kp["address"],
                dest_owner_b58=recipients[0],
                mint_b58=SOL_USDC_MINT,
                amount_atomic=25_000_000,
                decimals=6,
            ),
        ]
        raw_spl, sig_spl, msg_spl = sol_compile_and_sign_v0(
            fee_payer_seed_b58=kp["privkey_b58"],
            recent_blockhash_b58=bh,
            instructions=spl_ixs,
        )
        self.assertTrue(len(raw_spl) > 120)
        self.assertTrue(sol_verify_bytes(kp["address"], msg_spl, b58decode(sig_spl)))

    def test_exclusive_vault_labels_contacts_and_labeled_picker(self):
        with tempfile.TemporaryDirectory() as td:
            sd = Path(td)
            sol_kp = sol_generate_keypair()
            evm_kp = evm_generate_keypair()
            poa_w = generate_poa_wallet()

            m_sol = poaswap_wallet.save_crypto_wallet(
                alias="sol-main",
                chain="solana",
                kp=sol_kp,
                label="POASwap SOL Vault",
                tag="primary",
                set_default=True,
                state_dir=sd,
            )
            m_evm = poaswap_wallet.save_crypto_wallet(
                alias="evm-main",
                chain="evm",
                kp=evm_kp,
                label="POASwap Base/ETH Vault",
                tag="primary",
                set_default=True,
                state_dir=sd,
            )
            poaswap_keys.save_wallet("poa-main", poa_w, label="POA Main Treasury", set_default=True, state_dir=sd)

            # Lookup by human label WITH spaces works seamlessly
            alias_found, doc_found = poaswap_wallet.load_crypto_wallet("POASwap SOL Vault", chain="solana", state_dir=sd)
            self.assertEqual(alias_found, "sol-main")
            self.assertEqual(doc_found["address"], m_sol["address"])
            self.assertEqual(doc_found["exclusive_agent"], "poaswap")

            # Contact Address Book resolves by alias or human label across Solana, Base, and POA
            ext_sol = sol_generate_keypair()["address"]
            ext_evm = evm_generate_keypair()["address"]
            ext_poa = generate_poa_wallet()["address"]
            poaswap_wallet.save_contacts(
                {
                    "contacts": {
                        "hw-sol": {"alias": "hw-sol", "chain": "solana", "address": ext_sol, "label": "Hardware SOL"},
                        "hw-base": {"alias": "hw-base", "chain": "base", "address": ext_evm, "label": "Hardware Base"},
                        "treasury-poa": {"alias": "treasury-poa", "chain": "poa", "address": ext_poa, "label": "Cold POA Vault"},
                    }
                },
                state_dir=sd,
            )
            r_sol, lbl_sol = poaswap_wallet.resolve_crypto_recipient("Hardware SOL", chain="solana", state_dir=sd)
            self.assertEqual(r_sol, ext_sol)
            self.assertIn("Hardware SOL", lbl_sol)
            r_evm, lbl_evm = poaswap_wallet.resolve_crypto_recipient("hw-base", chain="base", state_dir=sd)
            self.assertEqual(r_evm, ext_evm)
            self.assertIn("Hardware Base", lbl_evm)
            r_poa = poaswap_keys.resolve_address_or_alias("Cold POA Vault", state_dir=sd)
            self.assertEqual(r_poa, ext_poa)

            # Labeled Telegram wallet picker emits icons + human labels + defaults without live Telegram send
            captured = {}
            def _fake_send(text, **kwargs):
                captured["text"] = text
                captured["markup"] = kwargs.get("reply_markup")
                return {"ok": True, "mocked": True}

            with mock.patch.object(poaswap_notify, "send_telegram", side_effect=_fake_send):
                res = poaswap_notify.pick_wallet_buttons(kind="all", state_dir=sd, question="💳 Pick wallet:")
                self.assertTrue(res.get("ok"))
                labels = [b["text"] for r in captured["markup"]["keyboard"] for b in r]
                self.assertTrue(any("◎ POASwap SOL Vault" in x and "★" in x for x in labels))
                self.assertTrue(any("Ξ POASwap Base/ETH Vault" in x and "★" in x for x in labels))
                self.assertTrue(any("🪙 POA Main Treasury" in x and "★" in x for x in labels))

    def test_batch_target_parsing_and_secret_redaction(self):
        targets = poaswap_batch.load_targets(
            None,
            '[{"to":"sol-a","amount":"0.05"},{"to":"sol-b","amount":"0.15"}]',
        )
        self.assertEqual(len(targets), 2)
        self.assertEqual(targets[0]["to"], "sol-a")

        with tempfile.TemporaryDirectory() as td:
            csv_p = Path(td) / "batch.csv"
            csv_p.write_text("to,amount,memo\nsol-a,0.02,payout1\nsol-b,0.03,payout2\n", encoding="utf-8")
            csv_targets = poaswap_batch.load_targets(str(csv_p), None)
            self.assertEqual(len(csv_targets), 2)
            self.assertEqual(csv_targets[1]["memo"], "payout2")

        # Secret redaction scrubs EVM hex & Solana Base58 private keys
        sample = '{"privkey_hex": "0x' + ('ab' * 32) + '", "privkey_b58": "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe6E3AgLr"}'
        scrubbed = redact_secrets(sample)
        self.assertNotIn("abababab", scrubbed)
        self.assertNotIn("5Kd3NBUAdUnhyzen", scrubbed)
        self.assertIn("<REDACTED>", scrubbed)

    def test_wallet_and_batch_presets_registered(self):
        for name in (
            "crypto-wallet",
            "confirm-crypto-tx",
            "confirm-large-crypto-tx",
            "confirm-batch",
            "ask-chain",
            "ask-batch-chain",
        ):
            self.assertIn(name, poaswap_notify.PRESETS)


if __name__ == "__main__":
    unittest.main()
