---
name: poaswap-kitchen-sink
description: "Interactive Kitchen Sink menus, button-driven multiple-choice questions, dynamic wallet/offer pickers, and mandatory 2-step approval button gates."
---

# `poaswap-kitchen-sink` — Button-First Menus & Approval Gates

Always use literal flat paths:
- Buttons: `{{REPO_DIR}}/bin/poaswap-tg-buttons.sh <preset> --text "..."`
- Pickers/custom: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py ...`

## 1. Menus & Question Presets
- Menus: `kitchen-sink`, `swaps`, `crypto-wallet`, `tracker`, `site-tools`, `keys`, `intents`, `network`, `expired-offers`.
- Question presets (`--text "..."` required): `ask-yes-no`, `ask-chain`, `ask-batch-chain`, `ask-pair`, `ask-side`, `ask-amount-poa`, `ask-amount-sol`, `ask-amount-eth`, `ask-amount-usdc`, `ask-ttl`, `ask-ladder-steps`, `ask-venice-slot`.
- Dynamic pickers:
  - `poaswap_notify.py pick-wallet --kind all|crypto|solana|hosted --question "🔑 Pick wallet:"`
  - `poaswap_notify.py pick-offer [--pair SOL-solana] --question "⚡ Pick offer:"`
  - `poaswap_notify.py ask --question "..." --option "A" --option "B"` (auto-appends Cancel + Main Menu).

## 2. Mandatory Button Rules
- **NEVER** end a turn with `"Reply go"` / `"Reply yes"` / text-only questions — ALWAYS send `ask-yes-no`, `ask-*`, or `--dry-run --notify` buttons first, then reply `Tap a button below.` (<= 1 short line).
- **NEVER** call `post` without `--text`, and NEVER send extra buttons after read-only `--card` taps (Kitchen Sink stays pinned).
- Every write/spend/cancel runs `--dry-run --notify` (emits `confirm-batch` / `confirm-swap` / `confirm-spend` / `confirm-crypto-tx` / `confirm-key` / `confirm-plan` / `confirm-tracker` / `confirm-venice`) -> execute ONLY after tap (`poaswap_exec.py confirm-pending --notify` for batches; `--confirm <psw1_...> --notify` for singles).
- On `❌ Cancel`: run `poa_confirm.py cancel-all`, reply `Cancelled — 0 funds spent.`, restore `kitchen-sink`.
