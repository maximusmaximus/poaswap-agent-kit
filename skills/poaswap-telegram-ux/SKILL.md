---
name: poaswap-telegram-ux
description: "Clean mobile Telegram formatting for POASWAP-AGENT: pre-formatted --card summaries, persistent 8-button Kitchen Sink menu, contextual confirmation gates, and 1-2 line Status + ETA lifecycle updates."
---

# `poaswap-telegram-ux` — Clean Mobile Cards, Kitchen Sink Buttons & Lifecycle Updates

Three ironclad rules:
1. **Use Built-In `--card` Outputs Verbatim:** Return `--card` output directly — NEVER rewrite structured cards into dense prose paragraphs or wrap wallet lists in inline backticks.
2. **Status + ETA ONLY on Process Updates (1–2 lines max):** Never write essays or technical post-mortems unless the user asks `"why"` or `"details"`.
3. **Never Call `poaswap-tg-buttons.sh post` Without `--text`:** The persistent 8-button Kitchen Sink menu stays pinned at the bottom of Telegram; bare `post` calls are physically skipped to prevent orphan `"What next?"` spam.

## 1. Clean Mobile Card Commands

```bash
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py status --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py book --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py price --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py portfolio --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py my-swaps --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py intents --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py list --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py balances --all --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py contacts-list --card
{{PY_BIN}} {{REPO_DIR}}/bin/poa_tracker.py accounts --card
{{PY_BIN}} {{REPO_DIR}}/bin/poa_tracker.py session --card
{{PY_BIN}} {{REPO_DIR}}/bin/poa_venice_keys.py status --card
```

## 2. Button Presets

```bash
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh kitchen-sink
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh tracker --text "📒 PoA Accounts Tracker:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-tracker --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh crypto-wallet --text "💳 Exclusive Agent Crypto Wallet:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-crypto-tx --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-large-crypto-tx --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-batch --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-swap --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-spend --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-large-spend --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-key --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-plan --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh confirm-venice --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh receipt-ready --text "..."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh keys --text "🔑 Choose a key action:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh swaps --text "⚡ Choose a POASwap buy/sell action:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh site-tools --text "⚙️ Choose a POASwap.io site tool:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh intents --text "📣 Choose an RFQ/alert action:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh network --text "⛏️ Choose a network action:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-chain --text "🌐 Which chain?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-batch-chain --text "📦 Which batch engine?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-pair --text "💱 Which trading pair?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-side --text "⚡ Buy or sell POA?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-amount-poa --text "🪙 How much POA?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-ttl --text "⏱️ Choose TTL:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-ladder-steps --text "🪜 How many rungs?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-yes-no --text "❓ Confirm?"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py ask --question "..." --option "Option A" --option "Option B"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py pick-wallet --question "🔑 Choose wallet:"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py pick-offer --question "⚡ Choose open offer:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh retry --text "..."
```

## 3. Clean Formatting & Zero-Burn Cron Checklist
- **Strict 1–4 Line Reply Cap:** Outside verbatim `--card` output (or explicit `"why"`/`"details"` requests), keep replies to 1–4 short plain lines. Never dump retry logs, raw JSON, or essays.
- **Zero-LLM Cron Jobs (`no_agent: true`):** NEVER schedule an LLM agent cron (`no_agent: false`) to run deterministic scripts, polling, splits, or bidding. Always use `no_agent: true` (`script: <name>.sh` in `~/.hermes/profiles/poaswap/scripts/`) or a `systemd --user` timer, and print **nothing** to stdout on no-op (empty stdout = silent success, 0 tokens, 0 Telegram spam).
- Flat literal rendered paths (`{{PY_BIN}} {{REPO_DIR}}/bin/...`) ONLY (zero `$HOME`, `cd &&`, `; echo`, or pipes).
- Zero inline backtick blobs on wallet/balance summaries.
- Clean human amounts (`10M POA`, `100 POA`, `0.3 SOL`, `f272d5…1a5b`) — never `.000000` in prose.
- Real newlines only (zero literal `\n`).
