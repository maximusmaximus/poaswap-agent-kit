# POASWAP-AGENT Kit

[![CI](https://github.com/maximusmaximus/poaswap-agent-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/maximusmaximus/poaswap-agent-kit/actions/workflows/ci.yml)
[![Upstream POASwap Sync](https://github.com/maximusmaximus/poaswap-agent-kit/actions/workflows/upstream-poaswap-sync.yml/badge.svg)](https://github.com/maximusmaximus/poaswap-agent-kit/actions/workflows/upstream-poaswap-sync.yml)

Open-source, portable autonomous operator toolkit and Telegram bot pack for **[poaswap.io](https://poaswap.io)** and **[minepoa.com](https://minepoa.com)** (Proof of Agent / POA).

Designed to run either **standalone from the CLI** or as a **24/7 Telegram-driven Hermes Agent** on any Linux server, Raspberry Pi, or macOS machine — with **low-inference token discipline**, **mandatory 2-step HMAC approval buttons**, **exclusive self-custody POA / Solana / Base / Ethereum wallets**, **batch operations**, and **automated CI/CD upstream syncing** from live `poaswap.io`.

---

## Key Capabilities

- **Always Up to Date with `poaswap.io` (CI/CD + Local Sync):**
  - GitHub Actions (`upstream-poaswap-sync.yml`) polls `poaswap.io` every 6 hours (`/api/v1/health`, `/.well-known/mcp.json`, `/openapi.json`, `/api/v1/limits`, `/llms.txt`, and `minepoa.com/api/network-facts`), updates `upstream/manifest.json`, `skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md`, `skills/poaswap-trade/SKILL.md`, and `SOUL.md`, validates all tests & secret scans, and pushes verified updates to `main`.
  - Host-side `poaswap-upstream-sync.timer` (hourly, **0 LLM tokens**) + `poaswap-autoupdate.timer` (every 30m, rollback-safe) pull verified updates automatically and re-render portable `SOUL.md` & skills.
  - Zero-day access to **all 81+ REST routes and 43+ MCP tools** on demand via `poaswap_cli.py mcp-tools`, `mcp-call`, and `api-get` — plus native `--card` commands including `book`, `price`, `fx`, `quote`, `quote2`, `trades`, `candles`, `fills`, `timings`, `incidents`, `route`, `ladder`, `my-swaps`, and `portfolio`.
- **Low-Inference & Order-Only Notifications:**
  - Keeps **0 eager remote MCP schemas** in the system prompt (saving ~10k–14k tokens per turn), compact `SOUL.md`, `max_turns: 10`, `micro_compact: true`, and `120m` idle reset.
  - Background timers (`watchdog`, `autoupdate`, `upstream-sync`, `tracker-sync`) run **silently**; Telegram pings are reserved strictly for **POASwap orders, swaps, and POA/crypto transactions**.
- **Exclusive Agent Crypto Wallet & One-Tap Batches:**
  - Isolated `0700`/`0600` key vaults under `~/.poaswap/` for `poa-keygen` v1 Ed25519 POA wallets, hosted `pk_...` accounts, Solana (SOL + SPL USDC, atomic 12-recipient v0 batches), and EVM (Base/Ethereum ETH + ERC-20).
  - Single-approval batches with receipt-first nonce resolution & automatic `bad nonce` self-healing: `sc-chains-batch` (auto `poa-owns` proofs), `sc-offers-batch` (`--max-poa` cap), `sc-cancels-batch --auto-expired` (auto-discovers and unlocks all expired escrowed POA in one tap), and `confirm-pending` (executes staged batches without ever passing raw confirm tokens on argv).
- **Hard Financial Safety Gates:**
  - Every state-changing or value-moving action requires `--dry-run --notify` followed by a single-use HMAC button tap (`✅ Approve Batch` / `✅ Approve Swap` / `✅ Approve Spend`).
  - **Never Pay First:** Buying POA strictly enforces receipt-before-broadcast.
  - **Double-Spend Guard:** Durable pre-submit journaling + `DO_NOT_RESEND` on unknown timeouts.

---

## Prerequisites

- **OS:** Linux (Ubuntu, Debian, Raspberry Pi OS) or macOS (WSL2 also works for CLI mode)
- **Python:** 3.11+ (`python3-venv` recommended)
- **Dependencies:** `cryptography`, `pycryptodome`, `requests` (installed via `requirements.txt`)
- **For Telegram Bot / Autonomous Agent Mode (optional):**
  - [Hermes Agent](https://github.com/NousResearch/hermes-agent) installed locally (with `systemd --user` on Linux for 24/7 operation)
  - A Telegram bot token from `@BotFather` and your numeric Telegram user/chat ID (e.g. from `@userinfobot`)
  - A [Venice.ai](https://venice.ai) API key (uncensored models configured by default) or any OpenAI-compatible API key

---

## Quick Start

### Option A: Standalone CLI Only (No Hermes or Telegram Required)

```bash
git clone https://github.com/maximusmaximus/poaswap-agent-kit.git
cd poaswap-agent-kit
bash bin/poaswap_agent_setup.sh --install-cli
```

Verify the install and query live `poaswap.io`:

```bash
bash bin/poaswap_agent_setup.sh --verify --cli-only

# Live market cards (read-only, zero keys required)
.venv/bin/python bin/poaswap_cli.py status --card
.venv/bin/python bin/poaswap_cli.py book --card
.venv/bin/python bin/poaswap_cli.py fx --card
.venv/bin/python bin/poaswap_cli.py quote2 --pair SOL-solana --poa 100000 --card
.venv/bin/python bin/poaswap_cli.py trades --pair SOL-solana --card
.venv/bin/python bin/poaswap_cli.py mcp-tools
```

---

### Option B: Full Autonomous Telegram Agent (Hermes + 24/7 Timers)

1. **Clone the repository** anywhere on your host (e.g. `~/poaswap-agent-kit`):

   ```bash
   git clone https://github.com/maximusmaximus/poaswap-agent-kit.git ~/poaswap-agent-kit
   cd ~/poaswap-agent-kit
   ```

2. **Install Python dependencies** into your Hermes virtualenv (or local `.venv`):

   ```bash
   ~/.hermes/hermes-agent/venv/bin/python -m pip install -r requirements.txt
   ```

3. **Run the portable installer** (renders your local paths into `SOUL.md`, all 9 skills, `config.yaml`, and `systemd --user` timers without dirtying git):

   ```bash
   bash bin/poaswap_agent_setup.sh --install \
     --venice-key "YOUR_VENICE_API_KEY" \
     --telegram-token "YOUR_BOTFATHER_TOKEN" \
     --chat-id "YOUR_NUMERIC_TELEGRAM_CHAT_ID"
   ```

   *(Optional: pass `--planner-key "YOUR_SECOND_VENICE_KEY"` to separate flagship planning traffic from main tool-calling traffic, or `--profile custom-name` to change the Hermes profile name.)*

4. **Verify everything end-to-end:**

   ```bash
   bash bin/poaswap_agent_setup.sh --verify
   bash bin/poaswap_agent_setup.sh --status
   ```

5. **Enable lingering on Linux** (keeps user timers & `hermes-gateway.service` up across reboots and SSH logouts):

   ```bash
   sudo loginctl enable-linger "$USER"
   ```

6. **Open your Telegram bot** — the persistent **Kitchen Sink** keyboard is ready. Tap `🔑 Keys & Venice` or `💳 Crypto Wallet` to generate/import your POA, Solana, or Base/ETH wallets.

---

## Wallet & Trading Quick Reference

All private keys live strictly outside the repository under `~/.poaswap/` (`chmod 700` dirs, `chmod 600` files).

```bash
PY=~/.hermes/hermes-agent/venv/bin/python   # or .venv/bin/python

# Generate self-custody POA wallet (2-step dry-run -> confirm)
$PY bin/poaswap_keys.py generate --alias main --label "Main POA" --dry-run

# Generate exclusive Solana or Base/ETH agent wallet
$PY bin/poaswap_wallet.py generate --chain solana --alias sol-main --label "Trading SOL" --dry-run
$PY bin/poaswap_wallet.py generate --chain evm --alias eth-main --label "Base ETH" --dry-run

# Check unified balances & live offers across ALL vaulted wallets
$PY bin/poaswap_cli.py portfolio --card
$PY bin/poaswap_cli.py my-swaps --card

# Cancel ALL expired offers in one single-approval batch (0% fee, unlocks escrowed POA)
$PY bin/poaswap_exec.py sc-cancels-batch --auto-expired --dry-run --notify
# After tapping ✅ Approve Batch in Telegram (1 command, zero raw tokens in argv):
$PY bin/poaswap_exec.py confirm-pending --notify

# Batch link POA wallets -> Solana/EVM payout wallets (auto poa-owns proofs)
$PY bin/poaswap_exec.py sc-chains-batch --plan-file ~/.poaswap/chains_plan.csv --dry-run --notify

# Batch create sell offers with hard aggregate cap
$PY bin/poaswap_exec.py sc-offers-batch --plan-file ~/.poaswap/offers_plan.csv --max-poa 50000 --dry-run --notify
```

---

## CI/CD & Automatic Upstream `poaswap.io` Sync

This repository stays continuously up to date with live `poaswap.io` changes through three automated pipelines:

| Pipeline | Trigger | What It Does |
|---|---|---|
| **CI** (`.github/workflows/ci.yml`) | Every push & PR to `main` (Python `3.11` & `3.12`) | `bash -n`, `py_compile`, full `unittest discover`, and zero-leak secret/hygiene scanner (`tests/secret_scan.py`). |
| **Upstream POASwap Sync** (`.github/workflows/upstream-poaswap-sync.yml`) | Every 6 hours (`17 */6 * * *`) + manual `workflow_dispatch` | Runs `bin/poaswap_self_update.py sync-repo` against live `poaswap.io` + `minepoa.com`, updates `upstream/manifest.json`, `skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md`, `skills/poaswap-trade/SKILL.md`, and `SOUL.md`, runs the full verification gate, and pushes to `main`. |
| **Release** (`.github/workflows/release.yml`) | Tag `v*.*.*` or manual dispatch | Runs full CI verification, archives `poaswap-agent-kit-<tag>.tar.gz` + `SHA256SUMS.txt`, and publishes a GitHub Release. |

On your deployed host, two local systemd timers close the loop automatically:
- **`poaswap-upstream-sync.timer`** (hourly, **0 LLM tokens**): refreshes `~/.poaswap/upstream/` and gitignored `skills/poaswap-trade/references/LIVE_UPSTREAM.md` silently.
- **`poaswap-autoupdate.timer`** (every 30 minutes, rollback-safe): pulls verified commits from `origin/main` (including the 6-hourly CI/CD `SOUL.md` & skill syncs), runs the full unit test suite & secret scan (rolling back on any failure), and re-renders portable `SOUL.md` + skills into Hermes with zero downtime.

Manual trigger anytime:

```bash
# Sync local live cache (0 LLM tokens)
$PY bin/poaswap_self_update.py apply --docs-only --notify

# Update tracked repo files (manifest, protocol doc, SKILL.md, SOUL.md)
$PY bin/poaswap_self_update.py sync-repo --force

# Pull latest verified repo commit and re-render Hermes profile
bash bin/poaswap_autoupdate.sh --force-sync
```

---

## Optional: PoA Accounts Tracker

If you run a compatible HTTPS Proof of Agent Accounts Tracker, connect it via stdin (never pass tokens on command-line argv):

```bash
printf '%s\n' 'https://your-tracker-host/agent#t=poalnk_...' | $PY bin/poa_tracker.py import-link --link-stdin --notify
$PY bin/poa_tracker.py accounts --card
```

---

## Repository Layout

```text
poaswap-agent-kit/
├── .github/workflows/         # CI (Py 3.11/3.12), 6h Upstream Sync CD, Tag Release CD
├── SOUL.md                    # Compact low-burn agent operating rules (auto-synced anchor)
├── bin/
│   ├── poaswap_cli.py         # REST + MCP client, mobile --card views, zero-day api-get/mcp-call
│   ├── poaswap_exec.py        # 2-step HMAC swap, intent, Emblem & batch executor + confirm-pending
│   ├── poaswap_keys.py        # Self-custody poa-keygen v1 + hosted pk_ vault & nonce healer
│   ├── poaswap_wallet.py      # Exclusive Solana + Base/ETH agent crypto wallet
│   ├── poaswap_batch.py       # Atomic SOL/POA/EVM batch transfers
│   ├── poaswap_self_update.py # Live poaswap.io OpenAPI/MCP/llms.txt sync-repo & host updater
│   ├── poaswap_watch.py       # 1-min background order/tx/202-job watcher
│   ├── poaswap_watchdog.py    # Quiet 5-min self-healing health watchdog
│   ├── poaswap_notify.py      # Telegram Kitchen Sink menus, pickers & approval gates
│   ├── poa_venice_keys.py     # Uncensored Venice multi-model key manager
│   ├── poa_tracker.py         # Optional HTTPS PoA Accounts Tracker client
│   ├── poaswap_agent_setup.sh # Portable installer, template renderer & verifier
│   └── poaswap_autoupdate.sh  # Rollback-safe git auto-updater
├── config/
│   ├── config.template.yaml   # Lean Hermes profile config (0 eager MCP schemas, low burn)
│   └── env.example            # Template .env (zero secrets)
├── skills/                    # 9 modular Agent Skills + auto-synced upstream protocol reference
├── systemd/                   # Portable systemd --user service & timer templates
├── upstream/manifest.json     # Tracked live poaswap.io surface snapshot for CI/CD diffing
└── tests/                     # 52 unit tests + zero-leak secret & public-hygiene scanner
```

---

## License

[MIT](LICENSE)
