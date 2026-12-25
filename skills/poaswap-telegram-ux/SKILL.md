---
name: poaswap-telegram-ux
description: "Clean mobile Telegram formatting for POASWAP-AGENT: unified Live Status & ETA Board, countdown/progress bars, state-aware inline buttons (psw:*), Kitchen Sink menu, and lifecycle updates."
---

# `poaswap-telegram-ux` — Live Status, ETAs & State-Aware Buttons

Four ironclad rules:
1. **Inline State Buttons, Clean Kitchen Sink:** Approvals, live buy progress, blocked/paused alerts, stale-wave recovery, and direction prompts render **inline (`psw:*`) directly under the message** via `poaswap-inline` — zero double-tap interrupts, zero bottom-menu clutter, zero LLM tokens! The persistent bottom Kitchen Sink (`ReplyKeyboardMarkup`) stays clean for top-level navigation only.
2. **Always Tell User What's Happening + Time Left / ETA:** Include exact countdowns (`expires in 12m (~14:30)`), progress bars (`▓▓░░░░░░ 2/8`), elapsed wait + hold left, and live `/api/v1/timings` medians/p90s (`seller ETA ~2m (p90 38m)`).
3. **In-Place Edits (`editMessageText`):** Both the Live Buy Progress Card and Live Status & ETA Board refresh in-place when tapped (`🔄 Check Now`, `🔄 Live Status`, `🔄 Refresh Status`).
4. **Verbatim `--card` & Zero Bare `post`:** Keep non-card replies to 1–4 plain-English lines. Bare `post` calls without `--text` are physically skipped.

## 1. Live Status, ETA & Stale-Queue Commands (`poaswap_status.py`)

```bash
# Unified Live Status & ETA Board (Swap v1/v2 state, approval countdowns, active buys, txs, jobs, queue)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_status.py board --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_status.py board --notify

# Detect & heal expired pending_*.json pointers or stuck buy_queue awaiting_user_tap flags (0 funds spent)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_status.py check-stale --heal --notify

# Send state-matched inline buttons for approval or direction
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_status.py next-buttons --state auto --notify
```

## 2. State-to-Button Matrix

| State | Button Preset / Key | Inline Actions Provided |
| --- | --- | --- |
| Receipt ready (urgent) | `receipt-ready` | `✅ Complete Swap Take`, `🔄 Live Status`, `❌ Cancel` |
| Pending approval | `approval-needed` / `confirm-*` | `✅ Approve Pending`, `❌ Cancel`, `🔄 Live Status`, `⏭️ Skip AFK Sellers` |
| Waiting on seller receipt | `awaiting-receipt` / `sc-take-progress` | `🔄 Check Now`, `🔄 Live Status`, `📊 Book & Price`, `⏹️ Stop Wave Queue` |
| Tx / 202 job in-flight | `in-flight-watch` | `🔄 Refresh Status`, `🪙 POA Balances`, `💳 Wallet Balances` (DO NOT RESEND) |
| Wave approval expired | `stale-wave` | `⚡ Re-Stage Wave`, `⏭️ Skip AFK Sellers`, `📣 Post Buy Intent (RFQ)`, `⏹️ Stop Wave Queue` |
| Swap v1 paused / v2 live | `swaps-upgrading-v2` | `🔄 Refresh Status`, `📊 Book & Price`, `⏹️ Stop Wave Queue`, `🧭 Other Actions` |
| Upstream paused / busy | `blocked-upstream` | `🔄 Refresh Status`, `📣 Post Buy Intent (RFQ)`, `⏭️ Skip AFK Sellers`, `⏹️ Stop Wave Queue` |
| Transient safe failure | `retry-safe` | `🔄 Refresh & Retry`, `⚡ Buy Best 2 POA`, `⏭️ Skip AFK Sellers`, `📣 Post Buy Intent (RFQ)` |
| Need user direction | `needs-direction` | `⚡ Buy Best 2 POA`, `⏭️ Skip AFK Sellers`, `🔁 Wave Queue (8 asks)`, `📣 Post Buy Intent (RFQ)`, `🧹 Cancel Expired`, `🔄 Live Status` |
| Partial batch outcome | `partial-batch` | `🔄 Refresh Status`, `🧹 Scan Expired Offers`, `📜 My Swaps`, `🪙 POA Balances` |

## 3. Clean Mobile Card Commands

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

## 4. Lifecycle Helpers & Button Presets

```bash
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py awaiting --name "Buy POA" --expires-in "15m" --eta "~2m"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py direction --prompt "Next step?" --context "2 sellers skipped."
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py blocked --name "Buy POA" --code "SWAPS_UPGRADING_V2" --reason "Swap v1 paused while v2 is live."
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh live-status --text "📊 Live Status & ETAs:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh needs-direction --text "🧭 Choose how to proceed:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh blocked-upstream --text "🚧 Upstream paused:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh stale-wave --text "⚠️ Wave expired — choose next step:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh retry-safe --text "⚠️ Transient blip (0 funds spent):"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh kitchen-sink
```

## 5. Formatting & Zero-Burn Cron Checklist
- **Strict 1–4 Line Reply Cap:** Never dump retry logs, raw JSON, or essays.
- **Zero-LLM Cron Jobs (`no_agent: true`):** Deterministic polling/status checks always use `no_agent: true` or `systemd --user` timers with empty stdout on no-op.
- Flat literal paths ONLY (no `$HOME`, `cd &&`, `;`, or pipes).
- Clean human amounts (`10M POA`, `0.3 SOL`, `f272d5…1a5b`), real newlines only (zero literal `\n`).
