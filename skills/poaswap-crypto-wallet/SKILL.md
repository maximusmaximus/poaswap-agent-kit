---
name: poaswap-crypto-wallet
description: "Exclusive self-custody multi-chain crypto wallet (Solana SOL/SPL USDC + Base/Ethereum ETH/ERC-20 USDC), human-friendly wallet labels, labeled Address Book, seamless atomic Solana & monotonic POA/EVM batch transfers, and mandatory Telegram button approvals exclusively for POASWAP-AGENT."
---

# `poaswap-crypto-wallet` — Exclusive Agent Crypto Wallet, Labels & Seamless Batching

This wallet vault (`~/.poaswap/crypto-wallets/`, `0700`/`0600`) belongs **EXCLUSIVELY to `POASWAP-AGENT`**. NEVER share its private keys with other agents, NEVER pass private keys on CLI argv, and NEVER echo `privkey_b58`, `privkey_hex`, or `keypair_64_b58` in chat.

It replaces clunky `cast` / `solana-cli` workflows with two zero-dependency built-in CLIs (`poaswap_wallet.py` and `poaswap_batch.py`) featuring **human labels**, **labeled Address Book contacts**, **atomic Solana batching**, **monotonic-nonce POA/EVM batching**, and **mandatory Telegram button approvals** on every send or signing action.

---

## 1. Initialize, Create, Label & Inspect Exclusive Agent Wallets

```bash
# Initialize default isolated bundle (sol-main "POASwap SOL Vault" + evm-main "POASwap Base/ETH Vault")
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py init-bundle --notify

# Clean mobile cards (send verbatim!)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py list --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py balances --all --card

# Create additional labeled Solana or EVM (Base/Ethereum) wallets
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py create --chain solana --alias sol-trading --label "SOL Active Desk" --tag trading --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py create --chain evm --alias evm-base --label "Base USDC Vault" --tag treasury --notify

# Label, tag, rename, or switch default wallet (also supported on POA keys via poaswap_keys.py label!)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py label --alias sol-main --label "SOL Primary Vault" --tag primary
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py set-default --alias sol-main
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_keys.py label --alias <poa_alias> --label "POA Main Treasury" --tag treasury

# Saved Labeled Address Book (~/.poaswap/contacts.json — usable as --to on any send or batch!)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py contacts-add --alias ledger-sol --chain solana --address <SOL_ADDR> --label "My Hardware SOL"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py contacts-list --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py contacts-remove --alias ledger-sol
```

---

## 2. Single-Tx Transfers (Solana SOL / SPL USDC & Base/Ethereum ETH / ERC-20)

**NON-NEGOTIABLE GATE:** Always use button pickers when missing chain, wallet, or amount (`ask-chain`, `pick-wallet --kind solana`, `ask-amount-sol`), ALWAYS run `--dry-run --notify` first, wait for the user to tap `✅ Approve Crypto Tx` (or `✅ Approve Full Tx` / `🧪 Send Tiny Probe First` on large transfers `>= 1.0 SOL` or `>= 0.25 ETH`), and ONLY THEN run with `--confirm <psw1_...> --notify`.

Destinations (`--to`) accept **raw addresses**, **wallet aliases**, **human labels**, OR **Address Book contact labels**.

```bash
# Native SOL transfer (dry-run -> button approval -> confirm)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-sol --from sol-main --to <addr_or_label> --amount 0.1 --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-sol --from sol-main --to <addr_or_label> --amount 0.1 --confirm <psw1_...> --notify

# Solana SPL USDC (default mint; auto-creates recipient ATA idempotently!)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-spl --from sol-main --to <addr_or_label> --amount 25 --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-spl --from sol-main --to <addr_or_label> --amount 25 --confirm <psw1_...> --notify

# Base or Ethereum native ETH (EIP-1559 Type-2)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-eth --chain base --from evm-main --to <0x_or_label> --amount 0.05 --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-eth --chain base --from evm-main --to <0x_or_label> --amount 0.05 --confirm <psw1_...> --notify

# Base or Ethereum ERC-20 USDC (default USDC contract per chain)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-erc20 --chain base --from evm-main --to <0x_or_label> --amount 50 --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py send-erc20 --chain base --from evm-main --to <0x_or_label> --amount 50 --confirm <psw1_...> --notify
```

---

## 3. POASwap Durable Nonces, Coordinated Signing & Chain-Ownership Proofs

```bash
# Inspect or initialize 1..2 Solana durable nonce slots (one-time ~0.00054 SOL refundable rent/slot so POA buy txs never expire!)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py nonce-status --alias sol-main --card
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py nonce-init --alias sol-main --slots 2 --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py nonce-withdraw --alias sol-main --slot 0 --dry-run --notify

# Sign SOL buy-leg WITHOUT broadcasting (prefer `poaswap_exec.py sc-swap-take` for full coordinated POA buys!)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py sign-swap-sol --from sol-main --to <seller_sol> --amount 0.03 --dry-run --notify

# Sign exact `poa-owns:<poa1_address>` proof (Ed25519 for Solana or EIP-191 for Base/ETH) for minepoa chains-update
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py sign-poa-owns --alias sol-main --poa <poa1_addr> --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_wallet.py sign-poa-owns --alias evm-main --poa <poa1_addr> --dry-run --notify
```

---

## 4. Seamless Multi-Chain Batch Transfers (`poaswap_batch.py`)

Every batch enforces a hard total cap (`--max-sol`, `--max-poa`, or `--max-eth`), resolves labels/contacts automatically, emits a single Telegram approval card (`confirm-batch`: `✅ Approve Batch` | `❌ Cancel`), and tracks progress/ETA.

- **Solana Atomic Batch (`sol-batch`):** Packs up to **12 recipients into ONE atomic Solana v0 transaction** (~0.000005 SOL total fee per wave!) and splits >12 into automatic waves.
- **POA Monotonic Split (`poa-split`):** Monotonic in-memory nonces (zero stale-nonce 400s), durable local journal, and automatic enrollment in `poaswap-watch.timer`.
- **POA Multi-Wallet Sweep (`poa-sweep`):** Consolidates spendable POA from multiple vaulted wallets into one destination (optional `--leave-poa`).
- **EVM Monotonic Batch (`evm-batch`):** Sequential monotonic EIP-1559 nonces on Base or Ethereum.

```bash
# Solana Atomic Batch (JSON array or CSV/JSON file of [{"to":"label_or_addr","amount":"0.05"}, ...])
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_batch.py sol-batch --from sol-main --targets-json '[{"to":"sol-a","amount":"0.02"},{"to":"sol-b","amount":"0.03"}]' --max-sol 0.1 --dry-run --notify
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_batch.py sol-batch --from sol-main --targets-json '[{"to":"sol-a","amount":"0.02"},{"to":"sol-b","amount":"0.03"}]' --max-sol 0.1 --confirm <psw1_...> --notify

# POA Batch Split (monotonic nonces)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_batch.py poa-split --from <alias> --targets-file {{STATE_DIR}}/plans/split.json --max-poa 5000 --dry-run --notify

# POA Multi-Wallet Sweep
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_batch.py poa-sweep --from-wallets w1,w2,w3 --to <target_label_or_poa1> --leave-poa 1 --max-poa 10000 --dry-run --notify

# EVM Batch ETH (Base or Ethereum)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_batch.py evm-batch --chain base --from evm-main --targets-file {{STATE_DIR}}/plans/evm.json --max-eth 0.1 --dry-run --notify

# Check live batch progress & ETA
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_batch.py status --card
```

---

## 5. Interactive Wallet & Batch Button Menus / Pickers

```bash
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh crypto-wallet --text "💳 Exclusive Agent Crypto Wallet — choose an action:"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-chain --text "🌐 Which chain?"
{{REPO_DIR}}/bin/poaswap-tg-buttons.sh ask-batch-chain --text "📦 Which batch engine?"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py pick-wallet --kind crypto --question "💳 Pick an agent crypto wallet:"
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_notify.py pick-wallet --kind all --question "🏷️ Pick a wallet to label or inspect:"
```
