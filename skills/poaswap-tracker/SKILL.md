---
name: poaswap-tracker
description: "Follow, refresh, and manage a Proof of Agent Accounts Tracker instance (balances, domains, listings, auctions, ATP-20/721 tokens, notes, tags, and directory sync) via Bearer-only session auth and Telegram buttons."
---

# `poaswap-tracker` — Proof of Agent Accounts Tracker (Optional)

Connects `POASWAP-AGENT` to any compatible HTTPS Proof of Agent Accounts Tracker (`POA_TRACKER_URL`, or auto-detected when importing an `https://<host>/agent#t=poalnk_...` link) with strict OPSEC, automatic 1-hour session exchange, silent periodic refresh (`poaswap-tracker-sync.timer`), and Kitchen Sink buttons.

Prefix commands with `{{PY_BIN}} {{REPO_DIR}}/bin/poa_tracker.py`:
- Read: `accounts --card`, `accounts --group <G> --card`, `account --id <id_or_label> --card`, `session --card`, `refresh-status --card`, `refresh --notify`.
- Connect via stdin/file ONLY (NEVER put `#t=poalnk_...` in argv or logs): `import-link --link-stdin --notify` or `import-link --link-file <path> --notify`.
- Directory writes (2-step HMAC button gate): `add`, `update`, `remove`, `sync-local` (`--dry-run --notify` -> `--confirm <psw1_...> --notify`).

## OPSEC Rules
- HTTPS only; refuses ALL HTTP redirects so Bearer tokens never leak.
- Never place `poalnk_...` or `poases_...` in URLs, query strings, logs, or chat replies.
- Never submit private keys, seed phrases, or `Main Treasury` raw addresses to the tracker.
