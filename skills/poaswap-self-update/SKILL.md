---
name: poaswap-self-update
description: "Automatically pull and apply live upstream poaswap.io OpenAPI, MCP tools, llms.txt, and minepoa protocol updates into the repo, SOUL.md, and skills (0 LLM tokens on routine syncs), plus rollback-safe git self-updates."
---

# `poaswap-self-update` — Live Upstream `poaswap.io` & Repo Auto-Sync

`POASWAP-AGENT` stays continuously aligned with live `https://poaswap.io` at two levels:
1. **GitHub Actions CD (`upstream-poaswap-sync.yml` every 6h):** runs `sync-repo` to update `upstream/manifest.json`, `skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md`, `skills/poaswap-trade/SKILL.md`, and `SOUL.md`, gates through full `unittest` + `secret_scan.py`, and pushes cleanly to `main`.
2. **Host-side timers (`poaswap-upstream-sync.timer` hourly + `poaswap-autoupdate.timer` every 15m):** pulls live specs into `{{STATE_DIR}}/upstream/` and `LIVE_UPSTREAM.md` (0 Venice tokens) and pulls verified repo updates with syntax/test/secret gates, gateway restart on Python changes, `poa.mjs` cache refresh, automatic rollback, and `last_deploy.json` status tracking.

## Commands (Flat Literal Paths)

```bash
# Check live poaswap.io health, OpenAPI routes, MCP tools & llms.txt for drift (0 LLM tokens)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_self_update.py check

# Refresh local upstream cache & LIVE_UPSTREAM.md immediately (0 LLM tokens)
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_self_update.py apply --docs-only --notify

# Deterministically update tracked repo manifest, UPSTREAM_POASWAP_PROTOCOL.md, SKILL.md & SOUL.md
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_self_update.py sync-repo

# Compact Telegram status card of the last synced poaswap.io version/surface
{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_self_update.py summary --card

# Rollback-safe git update (pulls origin/main, runs unit tests + secret scan, re-renders SOUL & skills)
/usr/bin/bash {{REPO_DIR}}/bin/poaswap_autoupdate.sh --force-sync
```

## Safety Invariants
- Routine syncs spend **0 LLM tokens** and stay silent in Telegram unless manually triggered.
- Optional `--allow-inference` only uses uncensored Venice flash models (`deepseek-v4-1-flash-1017-uncensored`, fallback `glm-5-3-flash-uncensored`), restricts edits to non-signing paths, blocks censored models/secrets/guard removals, and rolls back automatically if `py_compile`, `unittest`, or `secret_scan.py` fails.
