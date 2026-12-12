---
name: poaswap-trade
description: "Operate poaswap.io order book, quotes, best-execution quote2, FX, real trades, routes, ladders, RFQ buy intents, minepoa.com self-custody/hosted swaps, batch cancels/offers/chains, Emblem withdrawals, and zero-day MCP/REST calls."
---

# `poaswap-trade` — POASwap Order Book, Batches & Settlement

<!-- UPSTREAM-SYNC:START -->
> **Synced Upstream (`poaswap.io`):** `v1.1.25` (`b1ae3bfefc7c`) · **81 REST routes** · **43 MCP tools** · synced `2026-12-12`
<!-- UPSTREAM-SYNC:END -->

Prefix all Python commands with `{{PY_BIN}} {{REPO_DIR}}/bin/`.

## 1. Read Market, Live Orders & Zero-Day MCP/REST (`poaswap_cli.py`)
- Core cards: `status --card`, `book [--pair SOL-solana] --card`, `price --card`, `fx --card`, `trades [--pair SOL-solana] --card`, `stats --card`, `intents --card`, `my-swaps --card` (live `minepoa.com/api/swaps`), `chains [--wallet <alias>] --card` (live `minepoa.com/api/chains`), `tx-receipt --txid <id> --card`.
- Quotes/routing: `quote --pair <P> --side buy|sell --amount <A> --card`, `quote2 --pair SOL-solana --poa <N> [--pick best_offer] --card`, `route --poa <N> --card`, `ladder --pair <P> --poa <N> --steps 3 --start <S> --end <E> --card`, `payout-check --agent <poa1> --chain solana`.
- Inspect/v1.1.25+: `check --offer <id> --card`, `offer-status --offer-id <id> --card`, `maker --agent <poa1> --card`, `candles --pair <P> --interval 1h --card`, `fills --card`, `timings --card`, `incidents --card`, `market-alert-now --card`, `pending-batch`, `limits`.
- Zero-day live `poaswap.io` access (see auto-synced `references/LIVE_UPSTREAM.md` & `references/UPSTREAM_POASWAP_PROTOCOL.md`): `mcp-tools`, `mcp-call --tool <name> --args-json '{}'`, `api-get --path /<route> [--params-json '{}']`.

## 2. Batch Self-Custody Operations (`poaswap_exec.py` — 1-Tap Approval!)
- **Cancel all expired offers:** `poaswap_exec.py sc-cancels-batch --auto-expired --dry-run --notify` (add `--offline-verify` only if `minepoa.com /api/submit?dry=1` times out; `--wallets k02,k03` optional).
- **Create batch offers:** `poaswap_exec.py sc-offers-batch --plan-file <csv> --max-poa <cap> --dry-run --notify`.
- **Update batch chain links:** `poaswap_exec.py sc-chains-batch --plan-file <csv> --dry-run --notify`.
- **On `✅ Approve Batch` (ONE call!):** `poaswap_exec.py confirm-pending --notify`.

## 3. Single Hosted / Self-Custody Swaps, Intents & Emblem (`poaswap_exec.py`)
Always run `--dry-run --notify` -> wait for button tap -> `--confirm <psw1_...> --notify`:
- Hosted: `offer-create`, `offer-cancel --offer <id>`, `swap-take --offer <id>` (receipt-before-broadcast; Stage 2 uses `--resume-receipt` ONLY after `receipt_ready: true`), `pending-receipts`, `swap-receipt --offer <id> --ref <ref>`.
- Self-custody single: `sc-offer-create --wallet <alias> ...` (OMIT `--to` to auto-use that wallet's verified `minepoa.com/api/chains` payout address!), `sc-offer-cancel --wallet <alias> --offer <id>`, `sc-chains-update --wallet <alias> --crypto-wallet <sol_alias> --dry-run --notify` (auto-signs `poa-owns` ownership proof; blocks unverified overwrites).
- RFQ intents: `intent-post --wallet <alias> --pair <P> --size <N> --max-price <M> --ttl 3600`, `intent-cancel --wallet <alias> --intent-id <id>`.
- Emblem SOL: `emblem-info`, `emblem-withdraw-sol --lamports <N> --to <sol_addr>`.
- Pairing/webhooks (`poaswap_cli.py`): `pair --code <6CHAR>`, `page-save-wallet`, `page-send`, `relay-quote`, `webhook-add`, `alert-add`.

## Safety Rules
- **NEVER PAY FIRST** (receipt-before-broadcast only). Never resubmit `pending_receipt`, `409 durable-in-flight`, or `202` queued jobs (never print `job_id`/`poll_url`).
