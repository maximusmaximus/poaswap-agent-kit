#!/usr/bin/env python3
"""Zero-leak secret & public-hygiene scanner — blocks secrets, private keys, and personal/private host leaks."""

import re
import sys
from pathlib import Path

SECRET_PATTERNS = [
    ("VENICE_KEY", re.compile(r"VENICE_(?:ADMIN|INFERENCE)_KEY_[A-Za-z0-9_-]{12,}")),
    ("VENICE_CLAIM_TOKEN", re.compile(r"\bvclm_[A-Za-z0-9_-]{16,}\b")),
    ("POA_HOSTED_KEY", re.compile(r"\bpk_[A-Za-z0-9_-]{16,}\b")),
    ("POASWAP_SECRET_KEY", re.compile(r"\bpsk_[A-Za-z0-9_-]{16,}\b")),
    ("POA_TRACKER_LINK_TOKEN", re.compile(r"\bpoalnk_[A-Za-z0-9_-]{16,}\b")),
    ("POA_TRACKER_SESSION_TOKEN", re.compile(r"\bpoases_[A-Za-z0-9_-]{16,}\b")),
    ("TG_BOT_TOKEN", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("OPENSSH_KEY", re.compile(r"BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY")),
    ("WALLET_PRIVKEY", re.compile(r'"privkey(?:_b58|_hex)?"\s*:\s*"[0-9A-Za-z]{32,}"')),
    ("SOL_KEYPAIR_64", re.compile(r'"keypair_64_b58"\s*:\s*"[1-9A-HJ-NP-Za-km-z]{60,}"')),
]

HYGIENE_PATTERNS = [
    ("PRIVATE_TAILSCALE_HOST", re.compile(r"\.ts\.net\b", re.IGNORECASE)),
    ("HARDCODED_PRIVATE_HOME", re.compile(r"/home/raspiverse\b")),
    ("PRIVATE_TAILSCALE_IP", re.compile(r"\b100\.(?:125\.60\.37|78\.180\.98)\b")),
]

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
SECRET_SKIP_FILES = {
    "secret_scan.py",
    "test_crypto_and_swaps.py",
    "test_planner_and_venice.py",
    "test_crypto_wallet_and_batch.py",
    "test_tracker.py",
}


def scan_repo(root: Path) -> int:
    hits = []
    for p in root.rglob("*"):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        check_secrets = p.name not in SECRET_SKIP_FILES
        check_hygiene = p.name != "secret_scan.py"
        for idx, line in enumerate(text.splitlines(), start=1):
            if "REPLACE_ME" in line or "<REDACTED" in line:
                continue
            if check_secrets:
                for label, rx in SECRET_PATTERNS:
                    if rx.search(line):
                        hits.append(f"{p.relative_to(root)}:{idx} [{label}]")
            if check_hygiene:
                for label, rx in HYGIENE_PATTERNS:
                    if rx.search(line):
                        hits.append(f"{p.relative_to(root)}:{idx} [{label}]")
    if hits:
        print("SECRET / HYGIENE SCAN FAILED:")
        for h in hits:
            print("  -", h)
        return 1
    print(f"SECRET & HYGIENE SCAN PASSED ({root})")
    return 0


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    sys.exit(scan_repo(target))
