---
name: poaswap-kitchen-sink
description: "Interactive Kitchen Sink menus, state-aware inline approval/direction buttons (psw:*), dynamic wallet/offer pickers, and mandatory 2-step approval gates."
---

# `poaswap-kitchen-sink` — Button-First Menus, Direction Prompts & Approval Gates

Always use literal flat paths:
- Buttons: `{{REPO_DIR}}/bin/poaswap-tg-buttons.sh <preset> --text "..."`
- Helpers/pickers: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py ...`
- Live state buttons: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_status.py next-buttons --state <S> --notify`

## 1. Menus, Inline State Presets & Question Presets
- Top-level menus (ReplyKeyboard): `kitchen-sink`, `swaps`, `crypto-wallet`, `tracker`, `site-tools`, `keys`, `intents`, `network`, `expired-offers`.
- Inline state presets (`psw:*` handled natively with zero LLM tokens!): `live-status`, `approval-needed`, `receipt-ready`, `sc-take-progress`, `in-flight-watch`, `stale-wave`, `blocked-upstream`, `needs-direction`, `retry-safe`, `confirm-swap`, `confirm-swap-wave`, `confirm-batch`, `confirm-crypto-tx`, `confirm-key`, `confirm-spend`.
- Question presets (`--text "..."` required): `ask-yes-no`, `ask-chain`, `ask-batch-chain`, `ask-pair`, `ask-side`, `ask-amount-poa`, `ask-amount-sol`, `ask-amount-eth`, `ask-amount-usdc`, `ask-ttl`, `ask-ladder-steps`, `ask-venice-slot`.
- Lifecycle & direction CLI helpers:
  - `poaswap_notify.py awaiting --name "..." --expires-in "15m" --eta "~2m"`
  - `poaswap_notify.py direction --prompt "..." --context "..."`
  - `poaswap_notify.py blocked --name "..." --code "..." --reason "..."`
- Dynamic pickers:
  - `poaswap_notify.py pick-wallet --kind all|crypto|solana|hosted --question "🔑 Pick wallet:"`
  - `poaswap_notify.py pick-offer [--pair SOL-solana] --question "⚡ Pick offer:"`
  - `poaswap_notify.py ask --question "..." --option "A" --option "B"` (auto-appends Cancel + Main Menu).

## 2. Mandatory Button Rules
- **NEVER** end a turn with `"Reply go"` / `"Reply yes"` / text-only questions — ALWAYS send inline state buttons (`needs-direction`, `approval-needed`, `stale-wave`, `blocked-upstream`), `ask-*`, or `--dry-run --notify` FIRST, then reply `Tap a button below.` (<= 1 short line).
- **NEVER** call `post` without `--text`, and NEVER send extra buttons after read-only `--card` taps.
- Every write/spend/cancel runs `--dry-run --notify` (emits inline confirm buttons with expiry countdown + expected ETA) -> execute ONLY after tap (`poaswap_exec.py confirm-pending --notify`).
- On `❌ Cancel`: run `poa_confirm.py cancel-all`, reply `Cancelled — 0 funds spent.`, restore `kitchen-sink`.
