# Security Policy

## Vault & Key Isolation
- All private keys (`poa-keygen` v1 Ed25519 wallets, Solana Ed25519 keypairs, Base/Ethereum secp256k1 keys, hosted `pk_...` keys, HMAC confirm secrets, and tracker session tokens) live exclusively outside the repository in `~/.poaswap/` (`0700` dirs / `0600` files) and `~/.hermes/profiles/<profile>/.env` (`0600`).
- **Never commit** `.env`, wallet JSONs, key dumps, Telegram bot tokens, Venice keys, or confirm tokens. CI runs `tests/secret_scan.py` on every push and pull request and fails closed on any match.

## Financial Safety Gates
- **2-Step HMAC Approval Gate:** Every transfer, batch, offer, cancel, buy take, RFQ intent, vault link, and Emblem withdrawal requires `--dry-run --notify` followed by an explicit user tap (`confirm-pending` or single-use `psw1_...` HMAC token bound to the exact operation parameters).
- **Never Pay First:** Buying POA strictly enforces receipt-before-broadcast.
- **Double-Spend Protection:** Native POA transactions are durably journaled before network submission; unknown timeouts never auto-rebroadcast (`DO_NOT_RESEND`).

## Reporting Vulnerabilities
Please open a private GitHub Security Advisory on this repository rather than posting exploit details in public issues.
