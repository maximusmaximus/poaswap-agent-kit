#!/usr/bin/env python3
"""Unit tests for Venice uncensored model policy, plan caps, Venice key env updates, and bare post guard."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

from poa_venice_keys import (
    assert_uncensored_model,
    extract_claim_token,
    write_venice_key_to_env,
)
from poaswap_notify import PRESETS, build_question_rows, pick_wallet_buttons, send_preset
from poaswap_planner import validate_swap_plan_caps


class TestPlannerAndVenice(unittest.TestCase):
    def test_uncensored_model_allowlist(self):
        for ok_m in (
            "deepseek-v4-1-flash-1017-uncensored",
            "abliteration-abliterated-model-large-v2",
            "glm-5-3-flash-uncensored",
            "e2ee-deepseek-v4-1-flash-1017-abliterated",
        ):
            self.assertEqual(assert_uncensored_model(ok_m), ok_m)
        for blocked in ("claude-3-5-sonnet", "openai-gpt-6-sol", "gemini-4-neon", "qwen-3-7-max"):
            with self.assertRaises(ValueError):
                assert_uncensored_model(blocked)

    def test_swap_plan_cap_validation(self):
        plan = {
            "title": "3-Rung SOL Ladder",
            "summary": "Split 1M POA across 3 whole offers.",
            "risks": ["Thin liquidity"],
            "steps": [
                {"kind": "offer_create", "pair": "SOL-solana", "target": "rung-1", "estimated_poa": "300000", "estimated_usd": 10},
                {"kind": "offer_create", "pair": "SOL-solana", "target": "rung-2", "estimated_poa": "700000", "estimated_usd": 20},
            ],
        }
        v = validate_swap_plan_caps(plan, max_poa_micros=1_000_000 * 1_000_000, max_usd=50.0)
        self.assertEqual(v["total_poa"], "1000000.000000")
        self.assertEqual(v["total_usd"], 30.0)

        with self.assertRaises(ValueError):
            validate_swap_plan_caps(plan, max_poa_micros=999_999 * 1_000_000)
        with self.assertRaises(ValueError):
            validate_swap_plan_caps(plan, max_poa_micros=2_000_000 * 1_000_000, max_usd=25.0)

    def test_venice_claim_token_parse_and_env_write(self):
        tok = extract_claim_token("https://venice.vmu.cash/claim/vclm_0123456789abcdef0123456789abcdef")
        self.assertEqual(tok, "vclm_0123456789abcdef0123456789abcdef")
        with self.assertRaises(ValueError):
            extract_claim_token("not-a-valid-token")

        with tempfile.TemporaryDirectory() as td:
            env_p = Path(td) / ".env"
            write_venice_key_to_env("VENICE_INFERENCE_KEY_syntheticMainKey123456", slot="main", env_file=env_p)
            write_venice_key_to_env("VENICE_INFERENCE_KEY_syntheticPlanKey123456", slot="planner", env_file=env_p)
            txt = env_p.read_text(encoding="utf-8")
            self.assertIn("VENICE_API_KEY=VENICE_INFERENCE_KEY_syntheticMainKey123456", txt)
            self.assertIn("OPENAI_API_KEY=VENICE_INFERENCE_KEY_syntheticMainKey123456", txt)
            self.assertIn("VENICE_PLANNER_API_KEY=VENICE_INFERENCE_KEY_syntheticPlanKey123456", txt)

    def test_bare_post_orphan_guard(self):
        res = send_preset("post")
        self.assertTrue(res.get("ok"))
        self.assertTrue(res.get("skipped"))

    def test_kitchen_sink_and_question_button_presets(self):
        required_presets = (
            "kitchen-sink",
            "crypto-wallet",
            "swaps",
            "site-tools",
            "keys",
            "intents",
            "confirm-crypto-tx",
            "confirm-large-crypto-tx",
            "confirm-batch",
            "confirm-swap",
            "confirm-spend",
            "confirm-large-spend",
            "confirm-key",
            "confirm-plan",
            "confirm-venice",
            "receipt-ready",
            "ask-chain",
            "ask-batch-chain",
            "ask-pair",
            "ask-side",
            "ask-amount-poa",
            "ask-amount-sol",
            "ask-amount-eth",
            "ask-amount-usdc",
            "ask-ttl",
            "ask-ladder-steps",
            "ask-venice-slot",
            "ask-yes-no",
        )
        for name in required_presets:
            self.assertIn(name, PRESETS, f"Missing preset: {name}")
            default_txt, kb, _, _ = PRESETS[name]
            self.assertTrue(default_txt)
            self.assertTrue(kb and all(isinstance(r, list) and r for r in kb))

        rows = build_question_rows(["SOL-solana", "USDC-solana", "ETH-base"], cols=2, include_cancel=True)
        self.assertEqual(len(rows), 3)
        self.assertEqual([b["text"] for b in rows[0]], ["SOL-solana", "USDC-solana"])
        self.assertEqual([b["text"] for b in rows[1]], ["ETH-base"])
        self.assertEqual([b["text"] for b in rows[2]], ["❌ Cancel", "🏠 Main Menu"])

        # Dynamic wallet picker builds expected fallback options without touching live Telegram API
        import unittest.mock as mock
        import poaswap_notify

        with tempfile.TemporaryDirectory() as td:
            captured = {}
            def _fake_send(text, **kwargs):
                captured["text"] = text
                captured["markup"] = kwargs.get("reply_markup")
                return {"ok": True, "mocked": True}

            with mock.patch.object(poaswap_notify, "send_telegram", side_effect=_fake_send):
                res = pick_wallet_buttons(state_dir=Path(td), question="🔑 Pick signing wallet:")
                self.assertTrue(res.get("ok"))
                self.assertIn("Pick signing wallet", captured["text"])
                labels = [b["text"] for r in captured["markup"]["keyboard"] for b in r]
                self.assertIn("➕ Generate POA Key", labels)
                self.assertIn("📥 Pull / Import Keys", labels)
                self.assertIn("❌ Cancel", labels)

    def test_lean_config_and_compact_soul_anti_burn(self):
        root = Path(__file__).resolve().parent.parent
        cfg = (root / "config" / "config.template.yaml").read_text(encoding="utf-8")
        # Bloated meta-toolsets & eager remote MCP schemas must stay excluded to prevent prompt-token burn
        self.assertNotIn("hermes-cli", cfg)
        self.assertNotIn("hermes-telegram", cfg)
        self.assertNotIn("- browser", cfg)
        self.assertNotIn("code_execution", cfg)
        self.assertNotIn("mcp_servers:", cfg)
        self.assertIn("reasoning_effort: minimal", cfg)
        self.assertIn("max_turns: 10", cfg)
        self.assertIn("threshold_tokens: 80000", cfg)
        self.assertIn("tail_mode: lean", cfg)
        self.assertIn("micro_compact: false", cfg)
        self.assertIn("busy_input_mode: queue", cfg)
        self.assertIn("idle_minutes: 120", cfg)
        soul = (root / "SOUL.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(soul.encode("utf-8")), 8500)
        self.assertIn("no_agent: true", soul)
        self.assertIn("1–4 Short Lines Max", soul)
        self.assertIn("confirm-pending", soul)
        self.assertIn("sc-cancels-batch", soul)


if __name__ == "__main__":
    unittest.main()
