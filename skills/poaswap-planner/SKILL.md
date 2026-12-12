---
name: poaswap-planner
description: "Multi-model uncensored Venice.ai strategy engine for POASWAP-AGENT: flagship complex swap & sell-ladder DAG planning (abliteration-abliterated-model-large-v2), fast cheap ZDR market/book scanning (glm-5-3-flash-uncensored), and Hardware TEE E2EE confidential portfolio risk audits (e2ee-deepseek-v4-1-flash-1017-abliterated)."
---

# `poaswap-planner` — Multi-Model Uncensored Venice Strategy & Intelligence

Use `poaswap_planner.py` so every analytical task runs on the **optimal uncensored Venice model** (zero censored models permitted; hard allowlist rejects censored models with `CENSORED_MODEL_BLOCKED`):

| Task | Model ID | Key Slot | Privacy & Why |
|---|---|---|---|
| **Complex Swap, Ladder & Multi-Offer Strategy (`build`)** | `abliteration-abliterated-model-large-v2` | `planner` (M-tier) | Abliterated GLM-5.3 reasoning flagship; deterministic multi-step DAGs with hard BigInt micro-POA & USD cap guards. Public market/address data only! |
| **Fast Order-Book, Spread & RFQ Scan (`scan`)** | `glm-5-3-flash-uncensored` | `main` (M-tier) | Private ZDR, 1M ctx, `$0.165/$0.55`; fast low-cost market brief. |
| **Confidential Portfolio & Exposure Audit (`audit`)** | `e2ee-deepseek-v4-1-flash-1017-abliterated` | `planner` (M-tier) | Hardware TEE E2EE confidentiality for wallet concentration & vault hygiene review. |

## Core Commands

```bash
# 1. Complex Multi-Step Swap / Sell-Ladder / Cross-Chain Route Plan (abliteration-large-v2)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_planner.py build \
  --goal "Split 3,000,000 POA into a 3-rung SOL ladder above best ask and post a 500,000 POA USDC buy intent" \
  --wallet swap-main \
  --max-poa 3000000 \
  --max-usd 150 \
  --notify

# 2. Fast Order-Book, Spread & RFQ Opportunity Brief (glm-5-3-flash-uncensored)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_planner.py scan --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_planner.py scan --focus "SOL-solana spreads and expiring offers" --card

# 3. Confidential Hardware TEE E2EE Portfolio & Risk Audit (e2ee-deepseek-v4-1-flash-1017-abliterated)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_planner.py audit --card

# 4. Inspect saved plans
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_planner.py list
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_planner.py show --plan-id <splan_...>
```

## Safety Guarantees
1. Private keys NEVER enter LLM prompts — only public `poa1...` addresses, balances, quotes, and order-book rows.
2. `validate_swap_plan_caps()` independently sums every step in integer micros and refuses any plan exceeding `--max-poa` or `--max-usd`.
3. Every built plan mints a `psw1_...` HMAC confirmation token and sends `confirm-plan` buttons before any execution step runs.
