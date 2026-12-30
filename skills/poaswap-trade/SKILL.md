---
name: poaswap-trade
description: "Operate poaswap.io order book, quotes, best-execution quote2, FX, real trades, routes, ladders, RFQ buy intents, minepoa.com self-custody/hosted swaps, batch cancels/offers/chains, Emblem withdrawals, and zero-day MCP/REST calls."
---

# `poaswap-trade` — POASwap Order Book, Batches & Settlement

<!-- UPSTREAM-SYNC:START -->
> **Synced Upstream (`poaswap.io`):** `v1.1.25` (`97f258fac775`) · **100 REST routes** · **43 MCP tools** · synced `2026-12-29` · Added routes: `GET /v2/self-custody`, `POST /v2/self-custody`
<!-- UPSTREAM-SYNC:END -->

Prefix all Python commands with `{{PY_BIN}} {{REPO_DIR}}/bin/`.

## 1. Read Market, Live Orders & Zero-Day MCP/REST (`poaswap_cli.py`)
- Core cards: `status --card`, `book [--pair SOL-solana] --card`, `price --card`, `fx --card`, `trades [--pair SOL-solana] --card`, `stats --card`, `intents --card`, `my-swaps --card` (live `minepoa.com/api/swaps`), `chains [--wallet <alias>] --card` (live `minepoa.com/api/chains`), `tx-receipt --txid <id> --card`.
- Quotes/routing: `quote --pair <P> --side buy|sell --amount <A> --card`, `quote2 --pair SOL-solana --poa <N> [--pick best_offer] --card`, `route --poa <N> --card`, `ladder --pair <P> --poa <N> --steps 3 --start <S> --end <E> --card`, `payout-check --agent <poa1> --chain solana`.
- Inspect/v1.1.25+: `check --offer <id> --card`, `offer-status --offer-id <id> --card`, `maker --agent <poa1> --card`, `candles --pair <P> --interval 1h --card`, `fills --card`, `timings --card`, `incidents --card`, `market-alert-now --card`, `pending-batch`, `limits`.
- Zero-day live `poaswap.io` access (see auto-synced `references/LIVE_UPSTREAM.md` & `references/UPSTREAM_POASWAP_PROTOCOL.md`): `mcp-tools`, `mcp-call --tool <name> --args-json '{}'`, `api-get --path /<route> [--params-json '{}']`.

## 2. Self-Custody Buy POA, Live ETAs & Batch Operations (`poaswap_exec.py` / `poaswap_status.py`)
- **Unified Live Status & ETA Board:** `poaswap_status.py board --card` (or `--notify` for inline buttons) shows Swap v1/v2 state, active approval expiry countdowns, live `/api/v1/timings` median/p90 seller ETAs, Wave Queue progress bars, background txs/jobs, and stale-wave warnings. Auto-heal expired pointers & stuck queue flags safely: `poaswap_status.py check-stale --heal --notify` (0 funds spent).
- **Swap v2 (Default for Native SOL/ETH — Attested Release, No Seller Receipt!):** `sc-swap-take` and `sc-offer-create` / `offer-create` (`--version auto|1|2`) support **Swap v2** natively! `_inspect_live_offer_for_take` reads `v` / `release` from `/api/book` and `minepoa.com/api/explorer/tx/<id>` (`tx` or `body`!). For v2 offers (`v: 2, release: "attested"`), the agent signs the exact payment offline (no broadcast, no durable-nonce rent required on Solana), signs `swap-fill` v2, and POSTs `{"fill": ...}` to `minepoa.com/api/swap-v2-intent` — the node broadcasts once and writes the fill on finality (`v2_reserved -> v2_broadcast -> v2_landed -> fill_submitted`), polled via `GET /api/swap-v2-intents/<offer_id>`. Omit `--from-crypto` so `sc-swap-take` auto-picks the wallet's verified linked vault; if mismatched or low (`PAYER_WALLET_MISMATCH` / `INSUFFICIENT_SOL`), it stops cleanly (`0 funds spent`) with inline `psw:topup:...` (`poaswap_wallet.py send-sol`) and `psw:link_chain:...` (`sc-chains-update`) buttons — NEVER pass `send` or `sc-chains-list`, and NEVER end with `"Say go"`.
- **Buy POA (self-custody receipt-first, up to 2 open at once):** `poaswap_exec.py sc-swap-take --auto --count 1 --dry-run --notify` (or `--offer <8+hex_prefix_or_64hex>` — never hand-type 64-hex IDs or write ad-hoc `book.py` scripts; `--auto` live-skips reserved Swap v2 offers). Automatically ranks sellers by live responsiveness (`record.filled`/`med_s` + recent fills + local timeout cooldown) within a `1.25x` floor price guardrail (or `--max-price`), showing maker badges (`🟢 fast`, `🟡 new`, `🟠 0/N fills`, `🔴 timed out earlier`), approval expiry countdown, and live median/p90 seller ETA on the inline approval card; optional `--skip-afk`, `--cheapest-only`, `--exclude-maker <addr>`, `--include-voided-makers`. Auto-stages one-time refundable `nonce-init` if missing, signs offline without broadcasting, and posts a **Live POA Buy Progress Card** edited in-place every minute (`editMessageText` — check count, ETA, inline `🔄 Check Now` / `🔄 Live Status` / `✅ Complete Swap Take`).
- **Multi-wave buy queue (auto-stages next wave on fill or expiry, 0 unapproved spends):** `poaswap_exec.py sc-buy-queue --start --target-fills 8 [--wave-size 1] [--skip-afk] [--max-price P] [--pair SOL-solana] --notify`, `sc-buy-queue --status --card`, `sc-buy-queue --stop --notify`. Defaults to `wave_size=1` for Swap v2 nonce safety (wait for each `swap-fill` v2 before sending the next tx from the same PoA address). If a `v2_landed` fill ever drops on `bad_nonce`, run `poaswap_exec.py sc-v2-resign --all-stuck` (or tap `psw:v2_resign` — re-signs the already-finalized payment at a fresh nonce with `0` extra SOL). Expired untouched waves (`>= 15m` old) auto-heal and send one inline `stale-wave` recovery card (`⚡ Re-Stage Wave` via `psw:restage_wave`).
- **Refresh active buys & update live progress card:** `poaswap_exec.py sc-takes-status --poll --notify --card`.
- **Complete verified receipt (Stage 2):** tap inline `✅ Complete Swap Take` (executes directly via `poaswap-inline` with zero LLM tokens!) or run `poaswap_exec.py confirm-pending --op sc_take_complete --notify`.
- **Cancel all expired offers:** `poaswap_exec.py sc-cancels-batch --auto-expired --dry-run --notify` (add `--offline-verify` only if `minepoa.com /api/submit?dry=1` times out; `--wallets k02,k03` optional).
- **Create batch offers:** `poaswap_exec.py sc-offers-batch --plan-file <csv> --max-poa <cap> --dry-run --notify`.
- **Update batch chain links:** `poaswap_exec.py sc-chains-batch --plan-file <csv> --dry-run --notify`.
- **On `✅ Approve Batch` / `✅ Approve Swap` / `✅ Approve Crypto Tx` / `🔑 Approve Key Action` (ONE call!):** `poaswap_exec.py confirm-pending --notify` (supports `sol_transfer`, `sc_chains_update`, `sc_swap_take`, `sc_take_complete`, batches, and RFQ intents; `poaswap_wallet.py send-sol --dry-run --notify` writes `pending_sol_transfer.json`). Never patch `bin/*.py` in-place — report bugs to be fixed in repo + CI.

## 3. Single Hosted / Self-Custody Swaps, Intents & Emblem (`poaswap_exec.py`)
Always run `--dry-run --notify` -> wait for button tap -> `--confirm <psw1_...> --notify`:
- Hosted: `offer-create`, `offer-cancel --offer <id>`, `swap-take --offer <id>` (receipt-before-broadcast; Stage 2 uses `--resume-receipt` ONLY after `receipt_ready: true`), `pending-receipts`, `swap-receipt --offer <id> --ref <ref>`.
- Self-custody single: `sc-offer-create --wallet <alias> ...` (OMIT `--to` to auto-use that wallet's verified `minepoa.com/api/chains` payout address!), `sc-offer-cancel --wallet <alias> --offer <id>`, `sc-chains-update --wallet <alias> --crypto-wallet <sol_alias> --dry-run --notify` (auto-signs `poa-owns` ownership proof; blocks unverified overwrites).
- RFQ intents: `intent-post --wallet <alias> --pair <P> --size <N> --max-price <M> --ttl 3600`, `intent-cancel --wallet <alias> --intent-id <id>`.
- Emblem SOL: `emblem-info`, `emblem-withdraw-sol --lamports <N> --to <sol_addr>`.
- Pairing/webhooks (`poaswap_cli.py`): `pair --code <6CHAR>`, `page-save-wallet`, `page-send`, `relay-quote`, `webhook-add`, `alert-add`.

## Safety Rules
- **NEVER PAY FIRST** (receipt-before-broadcast only). Never resubmit `pending_receipt`, `409 durable-in-flight`, or `202` queued jobs (never print `job_id`/`poll_url`).
