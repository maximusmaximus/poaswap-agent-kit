---
name: poaswap-keys
description: "Hold, generate, import, pull, and manage self-custody Proof of Agent Ed25519 keys (poa-keygen v1), hosted/AgentConnect pk_ keys & vault linking, native POA transfers, and uncensored Venice.ai API keys."
---

# `poaswap-keys` — Self-Custody POA Vault, Hosted Keys & Venice Key Manager

Prefix commands with `{{PY_BIN}} {{REPO_DIR}}/bin/`:

## 1. Self-Custody POA Wallets (`poaswap_keys.py`)
- `list --card`, `balance [--wallet <alias>] --card`, `checkpoint-health --card`, `generate --alias <name> [--label "..."] --dry-run --notify`, `label --wallet <alias> --label "..."`.
- `pull-local [--source <dir>] --dry-run --notify`: import existing `poa-keygen` v1 wallets into `{{STATE_DIR}}/wallets/` (`0600`).
- `transfer --wallet <alias> --to <poa1_or_label> --amount <POA> --dry-run --notify` (`>= 5,000 POA` offers a 0.1 POA probe first; 6-state `DO_NOT_RESEND` journal + auto bad-nonce heal).

## 2. Hosted / AgentConnect Accounts (`poaswap_keys.py`)
- `hosted-import --alias <name> --key-stdin --dry-run --notify` (NEVER pass `pk_...` on argv!), `hosted-me [--account <alias>] --card`, `hosted-link-auto [--account <alias>] --dry-run --notify`.

## 3. Venice.ai Uncensored API Keys (`poa_venice_keys.py`)
- `status --card`, `list-models --card`, `test --model deepseek-v4-1-flash-1017-uncensored`.
- Optional allocation claims (when `VENICE_CLAIM_ENDPOINTS` is set): `inspect --token <vclm_...>`, `claim --token <vclm_...> --slot main|planner --dry-run --notify`.
- Standard setup: set `VENICE_API_KEY` (and optional `VENICE_PLANNER_API_KEY`) directly in `~/.hermes/profiles/poaswap/.env` (`0600`).
