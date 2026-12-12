#!/usr/bin/env python3
"""
poa_tracker.py — Secure Client, Directory Manager & Periodic Sync Engine for
any compatible Proof of Agent Accounts Tracker deployment.

Security & Protocol Rules (NON-NEGOTIABLE):
- Base URL: configured via `POA_TRACKER_URL` env var or auto-extracted from the imported HTTPS link (HTTPS only).
- Refuses ALL HTTP redirects (equivalent to `curl --max-redirs 0`) so Bearer tokens never leak.
- Sends `Authorization: Bearer <token>` header ONLY — NEVER puts any token in URL/query/path.
- Stores link & session tokens ONLY in `0600` `<state_dir>/tracker_auth.json` — NEVER printed or logged.
- Automatically exchanges `poalnk_...` -> short-lived `poases_...` (~1h) via POST /agent/session
  and re-exchanges on expiry or HTTP 401; if exchange returns 401, stops cleanly (`LINK_REVOKED_OR_EXPIRED`).
- NEVER asks for, stores, or submits private keys, seed phrases, or the Main Treasury address.
- Tracker API is read + directory metadata + read-only collector refresh ONLY (never moves funds).
- All directory writes (`add`, `update`, `remove`, `sync-local`) require HMAC `--dry-run --notify`
  -> button confirmation (`confirm-tracker`) -> `--confirm <token>`.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import canonical_binding, get_state_dir, mint_token, verify_and_consume
from poa_crypto import redact_secrets, validate_poa_address
from poa_http import format_poa_human, short_id

try:
    from poaswap_notify import (  # type: ignore
        notify_process_completed,
        notify_process_failed,
        send_preset,
    )
    AGENT_KIND = "poaswap"
except ImportError:
    from poa_notify import (  # type: ignore
        notify_process_completed,
        notify_process_failed,
        send_preset,
    )
    AGENT_KIND = "poa-agent"

DEFAULT_TRACKER_URL = ""
LINK_TOKEN_RE = re.compile(r"\b(poalnk_[A-Za-z0-9_-]{20,})\b")
SESSION_TOKEN_RE = re.compile(r"\b(poases_[A-Za-z0-9_-]{20,})\b")
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"\bpk_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bpsk_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bpoalnk_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bpoases_[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bVENICE_[A-Z_]*[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"BEGIN (?:OPENSSH|RSA|EC|PRIVATE) KEY", re.IGNORECASE),
    re.compile(r'"privkey(?:_hex|_b58)?"\s*:', re.IGNORECASE),
    re.compile(r"\b0x[0-9a-fA-F]{64}\b"),
)


class TrackerError(RuntimeError):
    def __init__(self, code: str, message: str, http_status: int = 0):
        super().__init__(message)
        self.code = code
        self.http_status = http_status


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"REDIRECT_REFUSED: Tracker refused HTTP {code} redirect per security policy.",
            headers,
            fp,
        )


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def tracker_base_url(state_dir: Optional[Path] = None) -> str:
    url = os.environ.get("POA_TRACKER_URL", DEFAULT_TRACKER_URL).strip().rstrip("/")
    if not url:
        p = auth_path(state_dir)
        if p.exists():
            try:
                url = str(json.loads(p.read_text(encoding="utf-8")).get("base_url") or "").strip().rstrip("/")
            except Exception:
                url = ""
    if not url:
        raise TrackerError(
            "TRACKER_URL_NOT_CONFIGURED",
            "Set POA_TRACKER_URL=https://<your-tracker-host> or import a full https://<host>/agent#t=poalnk_... link.",
        )
    if not url.startswith("https://"):
        raise TrackerError("INSECURE_URL", "Tracker URL must use HTTPS.")
    return url


def auth_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "tracker_auth.json"


def snapshot_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "tracker_snapshot.json"


def sync_state_path(state_dir: Optional[Path] = None) -> Path:
    return (state_dir or get_state_dir()) / "tracker_sync_state.json"


def _atomic_write_0600(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".trk_{os.getpid()}_{secrets.token_hex(4)}.json"
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def scrub_tracker_tokens(text: str) -> str:
    s = redact_secrets(text or "")
    s = LINK_TOKEN_RE.sub("poalnk_<REDACTED>", s)
    s = SESSION_TOKEN_RE.sub("poases_<REDACTED>", s)
    return s


def extract_link_token(raw_input: str) -> str:
    """Extract `poalnk_...` from full `#t=...` link or bare token string."""
    s = (raw_input or "").strip()
    if "#t=" in s:
        frag = s.split("#t=", 1)[1].strip()
        frag = frag.split("&", 1)[0].split()[0].strip()
        s = frag
    m = LINK_TOKEN_RE.search(s)
    if not m:
        raise ValueError("Invalid tracker link/token. Expected URL with #t=poalnk_... or bare poalnk_... token.")
    return m.group(1)


def _reject_secret_content(label: str, value: str) -> None:
    if not value:
        return
    for rx in FORBIDDEN_SECRET_PATTERNS:
        if rx.search(value):
            raise ValueError(f"Refused to send sensitive key/token material in tracker field '{label}'.")


def _parse_iso_ts(iso_str: Optional[str]) -> int:
    if not iso_str or not isinstance(iso_str, str):
        return 0
    try:
        s = iso_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        elif s.endswith(" UTC"):
            s = s[:-4] + "+00:00"
        elif s.endswith(" PST"):
            s = s[:-4] + "-08:00"
        elif s.endswith(" PDT"):
            s = s[:-4] + "-07:00"
        return int(datetime.datetime.fromisoformat(s).timestamp())
    except Exception:
        return 0


def _raw_http(
    method: str,
    path: str,
    *,
    bearer: str,
    body: Optional[Dict[str, Any]] = None,
    timeout: float = 15.0,
) -> Tuple[int, Any]:
    if not path.startswith("/"):
        raise ValueError("Tracker path must start with '/'")
    if "poalnk_" in path or "poases_" in path:
        raise TrackerError("TOKEN_IN_URL_FORBIDDEN", "Never place tracker tokens in a URL or query string.")
    url = tracker_base_url() + path
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {
        "Authorization": f"Bearer {bearer}",
        "Accept": "application/json",
        "User-Agent": f"poa-agent-tracker/{AGENT_KIND}/1.0",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return int(resp.status), json.loads(raw) if raw.strip() else {}
            except Exception:
                return int(resp.status), {"raw": scrub_tracker_tokens(raw[:400])}
    except urllib.error.HTTPError as e:
        raw = ""
        try:
            raw = e.read().decode("utf-8", errors="replace")
        except Exception:
            raw = str(e)
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"error": scrub_tracker_tokens(raw[:300])}
        return int(e.code), parsed
    except Exception as e:
        return 0, {"error": scrub_tracker_tokens(str(e)[:300])}


def load_auth(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = auth_path(state_dir)
    if not p.exists():
        raise TrackerError(
            "TRACKER_NOT_CONFIGURED",
            "Tracker link not configured yet. Import with `poa_tracker.py import-link --link-stdin`.",
        )
    doc = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not doc.get("link_token"):
        raise TrackerError("TRACKER_AUTH_CORRUPT", "Tracker auth file is missing link_token.")
    return doc


def exchange_session(link_token: str, *, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Exchange `poalnk_...` for a short-lived `poases_...` access_token (0600 persisted)."""
    code, resp = _raw_http("POST", "/agent/session", bearer=link_token)
    if code == 401:
        raise TrackerError(
            "LINK_REVOKED_OR_EXPIRED",
            "Tracker link token was rejected (HTTP 401 — revoked or expired). Stop and request a fresh tracker link.",
            http_status=401,
        )
    if code != 200 or not isinstance(resp, dict) or not resp.get("access_token"):
        raise TrackerError(
            "SESSION_EXCHANGE_FAILED",
            f"Tracker session exchange failed (HTTP {code}): {scrub_tracker_tokens(str(resp)[:200])}",
            http_status=code,
        )
    now_s = int(time.time())
    exp_ts = _parse_iso_ts(resp.get("expires_at")) or (now_s + int(resp.get("expires_in") or 3600))
    doc = {
        "version": 1,
        "base_url": tracker_base_url(state_dir),
        "link_token": link_token,
        "access_token": str(resp["access_token"]),
        "expires_at": resp.get("expires_at"),
        "expires_at_ts": exp_ts,
        "scope": str(resp.get("scope") or "read"),
        "scope_description": str(resp.get("scope_description") or ""),
        "link": resp.get("link") or {},
        "updated_at": now_s,
    }
    _atomic_write_0600(auth_path(state_dir), doc)
    return doc


def get_valid_session(*, force_refresh: bool = False, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    doc = load_auth(state_dir)
    now_s = int(time.time())
    if not force_refresh and doc.get("access_token") and int(doc.get("expires_at_ts") or 0) > now_s + 120:
        return doc
    return exchange_session(doc["link_token"], state_dir=state_dir)


def api_call(
    method: str,
    path: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    state_dir: Optional[Path] = None,
) -> Tuple[int, Any]:
    """Authenticated Tracker API call with single automatic 401 session re-exchange."""
    sess = get_valid_session(state_dir=state_dir)
    code, resp = _raw_http(method, path, bearer=sess["access_token"], body=body)
    if code == 401:
        sess = exchange_session(sess["link_token"], state_dir=state_dir)
        code, resp = _raw_http(method, path, bearer=sess["access_token"], body=body)
    return code, resp


# ── Snapshot Caching, Resolution & Diffing ───────────────────────────────────


def load_cached_snapshot(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = snapshot_path(state_dir)
    if p.exists():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("accounts"), list):
                return d
        except Exception:
            pass
    return {"updated_at": None, "fetched_at": 0, "accounts": []}


def fetch_and_cache_accounts(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    code, resp = api_call("GET", "/api/agent/accounts", state_dir=state_dir)
    if code != 200 or not isinstance(resp, dict) or not isinstance(resp.get("accounts"), list):
        raise TrackerError(
            "ACCOUNTS_FETCH_FAILED",
            f"GET /api/agent/accounts failed (HTTP {code}): {scrub_tracker_tokens(str(resp)[:200])}",
            http_status=code,
        )
    snap = {
        "updated_at": resp.get("updated_at"),
        "fetched_at": int(time.time()),
        "accounts": resp["accounts"],
    }
    _atomic_write_0600(snapshot_path(state_dir), snap)
    return snap


def resolve_account_entry(query: str, accounts: List[Dict[str, Any]]) -> Dict[str, Any]:
    q = (query or "").strip()
    ql = q.lower()
    for a in accounts:
        if str(a.get("id") or "") == q or str(a.get("id") or "").lower() == ql:
            return a
    for a in accounts:
        if str(a.get("label") or "").lower() == ql:
            return a
    for a in accounts:
        if ql and (ql in str(a.get("label") or "").lower() or ql in str(a.get("id") or "").lower()):
            return a
    raise ValueError(f"Tracked account '{q}' not found.")


def _dec(val: Any) -> Decimal:
    try:
        return Decimal(str(val or "0").strip().replace(",", ""))
    except Exception:
        return Decimal("0")


def diff_snapshots(
    prev: Dict[str, Any],
    curr: Dict[str, Any],
    *,
    min_balance_delta_poa: Decimal = Decimal("100"),
) -> Dict[str, Any]:
    """Compute concise, meaningful changes between two tracker snapshots (zero dust spam)."""
    p_map = {str(a.get("id")): a for a in prev.get("accounts") or [] if isinstance(a, dict) and a.get("id")}
    c_map = {str(a.get("id")): a for a in curr.get("accounts") or [] if isinstance(a, dict) and a.get("id")}

    added = [c_map[k].get("label") or k for k in sorted(set(c_map) - set(p_map))]
    removed = [p_map[k].get("label") or k for k in sorted(set(p_map) - set(c_map))]
    changes: List[str] = []

    for k in sorted(set(p_map) & set(c_map)):
        pa, ca = p_map[k], c_map[k]
        lbl = str(ca.get("label") or k)
        d_bal = _dec(ca.get("balance")) - _dec(pa.get("balance"))
        parts: List[str] = []
        if abs(d_bal) >= min_balance_delta_poa:
            sign = "+" if d_bal > 0 else "-"
            parts.append(f"{sign}{format_poa_human(str(abs(d_bal)))} POA")
        for fld, tag in (("total", "domains"), ("listed", "listed"), ("auctioned", "auctions")):
            pv, cv = int(pa.get(fld) or 0), int(ca.get(fld) or 0)
            if pv != cv:
                parts.append(f"{tag} {pv}→{cv}")
        if parts:
            changes.append(f"{lbl}: " + " · ".join(parts))

    return {
        "has_changes": bool(added or removed or changes),
        "added": added,
        "removed": removed,
        "changes": changes,
        "prev_updated_at": prev.get("updated_at"),
        "curr_updated_at": curr.get("updated_at"),
    }


def _load_local_public_poa_wallets(state_dir: Optional[Path] = None) -> List[Dict[str, str]]:
    """Read local public `poa1...` addresses & labels ONLY — NEVER reads private keys."""
    sd = state_dir or get_state_dir()
    out: List[Dict[str, str]] = []
    seen_addrs = set()
    idx_p = sd / "wallets" / "index.json"
    if idx_p.exists():
        try:
            d = json.loads(idx_p.read_text(encoding="utf-8"))
            for alias, meta in sorted((d.get("wallets") or {}).items()):
                addr = str(meta.get("address") or "").strip()
                if addr.startswith("poa1") and addr not in seen_addrs:
                    seen_addrs.add(addr)
                    out.append(
                        {
                            "alias": alias,
                            "label": str(meta.get("label") or alias).strip(),
                            "address": addr,
                            "kind": "self-custody",
                        }
                    )
        except Exception:
            pass
    hidx_p = sd / "hosted" / "index.json"
    if hidx_p.exists():
        try:
            d = json.loads(hidx_p.read_text(encoding="utf-8"))
            for alias, meta in sorted((d.get("accounts") or {}).items()):
                addr = str(meta.get("address") or "").strip()
                if addr.startswith("poa1") and addr not in seen_addrs:
                    seen_addrs.add(addr)
                    out.append(
                        {
                            "alias": alias,
                            "label": str(meta.get("name") or alias).strip(),
                            "address": addr,
                            "kind": "hosted",
                        }
                    )
        except Exception:
            pass
    return out


# ── Clean Mobile Card Formatters ─────────────────────────────────────────────


def format_accounts_card(snap: Dict[str, Any], *, group_filter: Optional[str] = None, search: Optional[str] = None) -> str:
    accounts = list(snap.get("accounts") or [])
    if group_filter:
        gf = group_filter.strip().lower()
        accounts = [a for a in accounts if str(a.get("group") or "").lower() == gf]
    if search:
        sq = search.strip().lower()
        accounts = [
            a
            for a in accounts
            if sq in str(a.get("label") or "").lower()
            or sq in str(a.get("id") or "").lower()
            or sq in str(a.get("group") or "").lower()
            or sq in str(a.get("notes") or "").lower()
            or any(sq in str(t).lower() for t in (a.get("tags") or []))
            or sq in str(a.get("primary") or "").lower()
        ]

    total_poa = sum((_dec(a.get("balance")) for a in accounts), Decimal("0"))
    total_dom = sum(int(a.get("total") or 0) for a in accounts)
    total_listed = sum(int(a.get("listed") or 0) for a in accounts)
    total_auc = sum(int(a.get("auctioned") or 0) for a in accounts)
    upd = str(snap.get("updated_at") or "unknown")
    upd_short = (upd[:16].replace("T", " ") + " UTC") if (len(upd) >= 16 and upd[10:11] == "T") else upd

    lines = [
        f"📒 PoA Accounts Tracker ({len(accounts)} accounts)",
        f"• Total Tracked: {format_poa_human(str(total_poa))} POA · {total_dom} domains ({total_listed} listed · {total_auc} auctions)",
        f"• Snapshot: {upd_short}",
    ]

    groups: Dict[str, List[Dict[str, Any]]] = {}
    for a in accounts:
        g = str(a.get("group") or "Ungrouped")
        groups.setdefault(g, []).append(a)

    for gname, gitems in groups.items():
        g_poa = sum((_dec(x.get("balance")) for x in gitems), Decimal("0"))
        g_dom = sum(int(x.get("total") or 0) for x in gitems)
        g_list = sum(int(x.get("listed") or 0) for x in gitems)
        g_auc = sum(int(x.get("auctioned") or 0) for x in gitems)
        lines.append(f"\n{gname} ({len(gitems)} · {format_poa_human(str(g_poa))} POA · {g_dom} dom):")
        if len(gitems) <= 6 or group_filter or search:
            for x in gitems[:10]:
                lbl = str(x.get("label") or x.get("id"))
                bal = format_poa_human(str(x.get("balance") or "0"))
                prim = f" · {x['primary']}" if x.get("primary") else ""
                extras = []
                if int(x.get("total") or 0):
                    extras.append(f"{x['total']}d")
                if int(x.get("listed") or 0):
                    extras.append(f"{x['listed']}L")
                if int(x.get("auctioned") or 0):
                    extras.append(f"{x['auctioned']}A")
                ext_s = (" · " + "/".join(extras)) if extras else ""
                lines.append(f"• {lbl}: {bal} POA{prim}{ext_s}")
            if len(gitems) > 10:
                lines.append(f"• +{len(gitems) - 10} more in {gname}")
        else:
            # Compact rollup for large groups (e.g. Minting 1..10)
            top = sorted(gitems, key=lambda r: _dec(r.get("balance")), reverse=True)[:3]
            top_s = ", ".join(f"{x.get('label')} {format_poa_human(str(x.get('balance') or '0'))}" for x in top)
            lines.append(f"• Top: {top_s} (+{len(gitems) - len(top)} more)")
            if g_list or g_auc:
                lines.append(f"• Market: {g_list} listed · {g_auc} auctions")

    if not accounts:
        lines.append("• No matching tracked accounts.")
    return "\n".join(lines)


def format_account_detail_card(a: Dict[str, Any]) -> str:
    lbl = str(a.get("label") or a.get("id"))
    grp = str(a.get("group") or "Ungrouped")
    core_tag = " [core]" if a.get("core") else " [agent]"
    bal = format_poa_human(str(a.get("balance") or "0"))
    lines = [
        f"📒 {lbl}{core_tag} · {grp}",
        f"• Balance: {bal} POA" + (f" · Primary: {a['primary']}" if a.get("primary") else ""),
    ]
    # Main Treasury's address is always hidden; only show prefix/address when present & non-core treasury
    if a.get("id") != "main-treasury" and lbl.lower() != "main treasury":
        if a.get("address"):
            lines.append(f"• Address: {short_id(str(a['address']), 10, 6)}")
        elif a.get("prefix"):
            lines.append(f"• Prefix: {a['prefix']}")
    doms = a.get("domains") if isinstance(a.get("domains"), dict) else {}
    reg = doms.get("regular") or []
    prem = doms.get("premium") or []
    subs = doms.get("subnames") or []
    lines.append(
        f"• Domains: {int(a.get('total') or 0)} ({len(reg)} reg · {len(prem)} prem · {len(subs)} sub)"
    )
    if reg or prem or subs:
        sample = list(prem)[:4] + list(reg)[:8] + list(subs)[:4]
        more = max(0, (len(reg) + len(prem) + len(subs)) - len(sample))
        lines.append("  " + ", ".join(sample) + (f" (+{more} more)" if more else ""))
    listings = a.get("listings") or []
    auctions = a.get("auctions") or []
    if listings or auctions:
        lines.append(f"• Market: {len(listings)} listed · {len(auctions)} auctions")
        for li in listings[:5]:
            lines.append(f"  List {li.get('name')}: {format_poa_human(str(li.get('price') or 0))} POA ({li.get('status')})")
        for au in auctions[:5]:
            lines.append(f"  Auction {au.get('name')}: {format_poa_human(str(au.get('reserve') or au.get('high_bid') or 0))} POA")
    atp20 = a.get("atp20") or []
    atp721 = a.get("atp721") or []
    if atp20 or atp721:
        lines.append(f"• Tokens: {len(atp20)} ATP-20 · {len(atp721)} ATP-721")
    tags = a.get("tags") or []
    if tags:
        lines.append("• Tags: " + ", ".join(str(t) for t in tags))
    if a.get("notes"):
        lines.append(f"• Notes: {str(a['notes'])[:200]}")
    return "\n".join(lines)


# ── CLI Commands ─────────────────────────────────────────────────────────────


def cmd_import_link(args: argparse.Namespace) -> int:
    if args.link_file:
        raw = Path(args.link_file).expanduser().read_text(encoding="utf-8").strip()
    elif args.link_stdin:
        raw = sys.stdin.read().strip()
    else:
        raise ValueError("Provide --link-file <path> or --link-stdin (NEVER pass tracker link/token on argv).")
    raw_s = (raw or "").strip()
    if raw_s.startswith("https://") and not os.environ.get("POA_TRACKER_URL"):
        parsed_u = urllib.parse.urlparse(raw_s.split("#", 1)[0])
        if parsed_u.scheme == "https" and parsed_u.netloc:
            os.environ["POA_TRACKER_URL"] = f"https://{parsed_u.netloc}"
    link_tok = extract_link_token(raw_s)
    sess = exchange_session(link_tok)
    if os.environ.get("POA_TRACKER_URL"):
        sess["base_url"] = os.environ["POA_TRACKER_URL"].strip().rstrip("/")
        _atomic_write_0600(auth_path(), sess)
    snap = fetch_and_cache_accounts()
    out = {
        "ok": True,
        "agent": AGENT_KIND,
        "scope": sess["scope"],
        "scope_description": sess["scope_description"],
        "link": sess["link"],
        "session_expires_at": sess["expires_at"],
        "tracked_accounts_count": len(snap["accounts"]),
        "snapshot_updated_at": snap["updated_at"],
    }
    print(json.dumps(out, indent=2))
    if args.notify:
        notify_process_completed(
            "Connected PoA Accounts Tracker",
            summary=f"scope={sess['scope']} · {len(snap['accounts'])} accounts synced",
            preset="tracker",
        )
    return 0


def cmd_session(args: argparse.Namespace) -> int:
    code, desc = api_call("GET", "/agent/session")
    if code != 200 or not isinstance(desc, dict):
        raise TrackerError("SESSION_CHECK_FAILED", f"HTTP {code}: {scrub_tracker_tokens(str(desc)[:200])}", code)
    snap = load_cached_snapshot()
    if args.card:
        lnk = desc.get("link") or {}
        lines = [
            "🩺 PoA Accounts Tracker Session",
            f"• Scope: {desc.get('scope')} ({lnk.get('label') or 'agent link'})",
            f"• Link Expires: {str(lnk.get('expires_at') or '?')[:16].replace('T', ' ')} UTC",
            f"• Session Expires: {str(desc.get('expires_at') or '?')[:16].replace('T', ' ')} UTC",
            f"• Cached Snapshot: {len(snap.get('accounts') or [])} accounts ({str(snap.get('updated_at') or 'none')[:16].replace('T', ' ')})",
        ]
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "session": desc, "cached_accounts": len(snap.get("accounts") or [])}, indent=2))
    return 0


def cmd_accounts(args: argparse.Namespace) -> int:
    snap = load_cached_snapshot() if args.cached and snapshot_path().exists() else fetch_and_cache_accounts()
    if args.card:
        print(format_accounts_card(snap, group_filter=args.group, search=args.search))
        return 0
    items = snap["accounts"]
    if args.group:
        items = [a for a in items if str(a.get("group") or "").lower() == args.group.strip().lower()]
    if args.core_only:
        items = [a for a in items if a.get("core")]
    print(json.dumps({"ok": True, "updated_at": snap["updated_at"], "count": len(items), "accounts": items}, indent=2))
    return 0


def cmd_account(args: argparse.Namespace) -> int:
    snap = fetch_and_cache_accounts()
    entry = resolve_account_entry(args.id, snap["accounts"])
    aid = str(entry["id"])
    code, detail = api_call("GET", f"/api/agent/accounts/{urllib.parse.quote(aid, safe='')}")
    item = detail.get("account") if isinstance(detail, dict) and isinstance(detail.get("account"), dict) else (detail if code == 200 and isinstance(detail, dict) and detail.get("id") else entry)
    if args.card:
        print(format_account_detail_card(item))
        return 0
    print(json.dumps({"ok": True, "account": item}, indent=2))
    return 0


def cmd_refresh_status(args: argparse.Namespace) -> int:
    code, data = api_call("GET", "/api/agent/refresh")
    snap = load_cached_snapshot()
    if code != 200:
        raise TrackerError("REFRESH_STATUS_FAILED", f"HTTP {code}: {scrub_tracker_tokens(str(data)[:200])}", code)
    if args.card:
        req_at = (data or {}).get("requested_at") or "none"
        req_by = (data or {}).get("requested_by") or "—"
        upd = snap.get("updated_at") or "unknown"
        print(
            f"🔄 Tracker Refresh Status\n"
            f"• Last Request: {req_at} (by {req_by})\n"
            f"• Last Snapshot: {upd}"
        )
        return 0
    print(json.dumps({"ok": True, "refresh": data, "snapshot_updated_at": snap.get("updated_at")}, indent=2))
    return 0


def cmd_refresh(args: argparse.Namespace) -> int:
    code, data = api_call("POST", "/api/agent/refresh", body={})
    ok = code in (200, 201, 202)
    out = {"ok": ok, "http_status": code, "refresh": data}
    print(json.dumps(out, indent=2))
    if args.notify:
        if ok:
            notify_process_completed(
                "Queued Tracker Snapshot Refresh",
                summary="Read-only collector refresh requested (0 funds touched)",
                preset="tracker",
            )
        else:
            notify_process_failed("Tracker Refresh", error_code=f"HTTP_{code}", reason=scrub_tracker_tokens(str(data)[:180]))
    return 0 if ok else 2


def _parse_tags(tags_csv: Optional[str]) -> Optional[List[str]]:
    if tags_csv is None:
        return None
    tags = [t.strip()[:32] for t in tags_csv.split(",") if t.strip()]
    if len(tags) > 16:
        raise ValueError("Tracker allows at most 16 tags (each <= 32 chars).")
    for t in tags:
        _reject_secret_content("tags", t)
    return tags


def cmd_add(args: argparse.Namespace) -> int:
    label = (args.label or "").strip()
    if not label or len(label) > 80:
        raise ValueError("label is required and must be 1..80 chars.")
    if label.lower() == "main treasury":
        raise ValueError("Cannot add duplicate Main Treasury entry.")
    _reject_secret_content("label", label)
    body: Dict[str, Any] = {"label": label}
    if args.group:
        if len(args.group.strip()) > 40:
            raise ValueError("group must be <= 40 chars.")
        _reject_secret_content("group", args.group)
        body["group"] = args.group.strip()
    if args.notes is not None:
        if len(args.notes) > 2000:
            raise ValueError("notes must be <= 2000 chars.")
        _reject_secret_content("notes", args.notes)
        body["notes"] = args.notes
    tags = _parse_tags(args.tags)
    if tags is not None:
        body["tags"] = tags
    if args.address:
        body["address"] = validate_poa_address(args.address.strip())

    binding = canonical_binding(
        op="tracker_add_account",
        wallet_alias=AGENT_KIND,
        actor="tracker",
        target=label,
        params=body,
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Add tracker entry '{label}'")
        print(json.dumps({"ok": True, "dry_run": True, "payload": body, "confirm_token": tok["confirm_token"], "expires_at": tok["expires_at"]}, indent=2))
        if args.notify:
            addr_s = f"\n• Address: {short_id(body['address'], 8, 5)}" if body.get("address") else ""
            send_preset(
                "confirm-tracker",
                text=f"➕ Add Tracker Entry (Dry Run)\n• Label: {label}\n• Group: {body.get('group', '—')}{addr_s}\n\nTap Approve Tracker Update:",
            )
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    hc, resp = api_call("POST", "/api/agent/accounts", body=body)
    success = hc in (200, 201)
    print(json.dumps({"ok": success, "http_status": hc, "result": resp}, indent=2))
    if args.notify:
        if success:
            notify_process_completed(f"Added Tracker Entry ({label})", summary=body.get("group", ""), preset="tracker")
        else:
            notify_process_failed(f"Add Tracker Entry ({label})", error_code=f"HTTP_{hc}", reason=scrub_tracker_tokens(str(resp)[:180]))
    return 0 if success else 2


def cmd_update(args: argparse.Namespace) -> int:
    snap = fetch_and_cache_accounts()
    entry = resolve_account_entry(args.id, snap["accounts"])
    aid = str(entry["id"])
    is_core = bool(entry.get("core"))
    body: Dict[str, Any] = {}
    if args.label is not None:
        if is_core:
            raise ValueError(f"Core wallet '{entry.get('label')}' allows group, notes, and tags updates ONLY (not label).")
        if not args.label.strip() or len(args.label.strip()) > 80:
            raise ValueError("label must be 1..80 chars.")
        _reject_secret_content("label", args.label)
        body["label"] = args.label.strip()
    if args.address is not None:
        if is_core:
            raise ValueError(f"Core wallet '{entry.get('label')}' allows group, notes, and tags updates ONLY (not address).")
        body["address"] = validate_poa_address(args.address.strip())
    if args.group is not None:
        if len(args.group.strip()) > 40:
            raise ValueError("group must be <= 40 chars.")
        _reject_secret_content("group", args.group)
        body["group"] = args.group.strip()
    if args.notes is not None:
        if len(args.notes) > 2000:
            raise ValueError("notes must be <= 2000 chars.")
        _reject_secret_content("notes", args.notes)
        body["notes"] = args.notes
    tags = _parse_tags(args.tags)
    if tags is not None:
        body["tags"] = tags
    if not body:
        raise ValueError("Provide at least one field to update (--group, --notes, --tags, or for non-core: --label, --address).")

    binding = canonical_binding(
        op="tracker_update_account",
        wallet_alias=AGENT_KIND,
        actor="tracker",
        target=aid,
        params=body,
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Update tracker entry '{entry.get('label')}'")
        print(json.dumps({"ok": True, "dry_run": True, "id": aid, "label": entry.get("label"), "core": is_core, "patch": body, "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset(
                "confirm-tracker",
                text=f"✏️ Update Tracker Entry (Dry Run)\n• Account: {entry.get('label')} ({aid})\n• Fields: {', '.join(sorted(body.keys()))}\n\nTap Approve Tracker Update:",
            )
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    hc, resp = api_call("PATCH", f"/api/agent/accounts/{urllib.parse.quote(aid, safe='')}", body=body)
    success = hc == 200
    print(json.dumps({"ok": success, "http_status": hc, "result": resp}, indent=2))
    if args.notify:
        if success:
            notify_process_completed(f"Updated Tracker Entry ({entry.get('label')})", summary=", ".join(sorted(body.keys())), preset="tracker")
        else:
            notify_process_failed(f"Update Tracker Entry ({entry.get('label')})", error_code=f"HTTP_{hc}", reason=scrub_tracker_tokens(str(resp)[:180]))
    return 0 if success else 2


def cmd_remove(args: argparse.Namespace) -> int:
    snap = fetch_and_cache_accounts()
    entry = resolve_account_entry(args.id, snap["accounts"])
    aid = str(entry["id"])
    if entry.get("core"):
        raise ValueError(f"Core wallet '{entry.get('label')}' cannot be removed from the tracker.")
    binding = canonical_binding(op="tracker_remove_account", wallet_alias=AGENT_KIND, actor="tracker", target=aid)
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Remove tracker entry '{entry.get('label')}'")
        print(json.dumps({"ok": True, "dry_run": True, "id": aid, "label": entry.get("label"), "confirm_token": tok["confirm_token"]}, indent=2))
        if args.notify:
            send_preset("confirm-tracker", text=f"🗑️ Remove Tracker Entry (Dry Run)\n• Account: {entry.get('label')} ({aid})\n\nTap Approve Tracker Update:")
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2
    hc, resp = api_call("DELETE", f"/api/agent/accounts/{urllib.parse.quote(aid, safe='')}")
    success = hc in (200, 204)
    print(json.dumps({"ok": success, "http_status": hc, "result": resp}, indent=2))
    if args.notify:
        if success:
            notify_process_completed(f"Removed Tracker Entry ({entry.get('label')})", preset="tracker")
        else:
            notify_process_failed(f"Remove Tracker Entry ({entry.get('label')})", error_code=f"HTTP_{hc}", reason=scrub_tracker_tokens(str(resp)[:180]))
    return 0 if success else 2


def cmd_sync_local(args: argparse.Namespace) -> int:
    """Compare local public `poa1...` wallets against tracker directory and optionally register untracked ones."""
    snap = fetch_and_cache_accounts()
    local_wallets = _load_local_public_poa_wallets()
    existing = snap["accounts"]

    def _is_tracked(w: Dict[str, str]) -> bool:
        addr = w["address"]
        lbl_l = w["label"].lower()
        alias_l = w["alias"].lower()
        for a in existing:
            if a.get("address") == addr:
                return True
            pref = str(a.get("prefix") or "").rstrip(".")
            if pref and len(pref) >= 10 and addr.startswith(pref):
                return True
            al = str(a.get("label") or "").lower()
            aid = str(a.get("id") or "").lower()
            if al in (lbl_l, alias_l) or aid in (lbl_l, alias_l):
                return True
        return False

    already = [w for w in local_wallets if _is_tracked(w)]
    to_add = [w for w in local_wallets if not _is_tracked(w)]
    default_group = args.group or ("POASwap Agent" if AGENT_KIND == "poaswap" else "PoA Domains")

    binding = canonical_binding(
        op="tracker_sync_local",
        wallet_alias=AGENT_KIND,
        actor="tracker",
        target=f"{len(to_add)}_wallets",
        params={"group": default_group, "addrs": sorted(w["address"] for w in to_add)},
    )
    if args.dry_run or not args.confirm:
        tok = mint_token(binding, summary=f"Register {len(to_add)} local public POA wallet(s) in tracker") if to_add else None
        out = {
            "ok": True,
            "dry_run": True,
            "agent": AGENT_KIND,
            "tracked_total": len(existing),
            "local_public_wallets": len(local_wallets),
            "already_tracked": len(already),
            "to_add_count": len(to_add),
            "group": default_group,
            "to_add": [{"label": w["label"], "alias": w["alias"], "address": short_id(w["address"], 8, 5)} for w in to_add],
            "confirm_token": tok["confirm_token"] if tok else None,
        }
        print(json.dumps(out, indent=2))
        if args.notify:
            if not to_add:
                send_preset(
                    "tracker",
                    text=f"✅ Tracker Directory In Sync\n• All {len(local_wallets)} local public POA wallet(s) are already tracked ({len(existing)} total in tracker).",
                )
            else:
                preview = ", ".join(w["label"] for w in to_add[:6]) + (f" (+{len(to_add) - 6} more)" if len(to_add) > 6 else "")
                send_preset(
                    "confirm-tracker",
                    text=(
                        f"🔁 Sync Local Wallets → Tracker (Dry Run)\n"
                        f"• Add {len(to_add)} public poa1 entry(ies) under '{default_group}'\n"
                        f"• Wallets: {preview}\n"
                        f"• Public addresses ONLY (0 private keys ever sent)\n\n"
                        f"Tap Approve Tracker Update:"
                    ),
                )
        return 0

    if not to_add:
        print(json.dumps({"ok": True, "added": 0, "note": "Already in sync."}, indent=2))
        return 0
    ok, code, msg = verify_and_consume(args.confirm, binding)
    if not ok:
        print(json.dumps({"ok": False, "code": code, "error": msg}, indent=2))
        return 2

    added = []
    errors = []
    for i, w in enumerate(to_add):
        if i > 0:
            time.sleep(1.2)  # Gentle rate limit (<60 req/min)
        payload = {
            "label": w["label"][:80],
            "group": default_group[:40],
            "address": w["address"],
            "tags": [AGENT_KIND, w["kind"]],
            "notes": f"Added by {AGENT_KIND} agent (alias: {w['alias']})",
        }
        hc, resp = api_call("POST", "/api/agent/accounts", body=payload)
        if hc in (200, 201):
            added.append({"label": w["label"], "address": short_id(w["address"], 8, 5)})
        else:
            errors.append({"label": w["label"], "http_status": hc, "error": scrub_tracker_tokens(str(resp)[:120])})

    # Queue collector refresh once after adding directory entries
    if added:
        api_call("POST", "/api/agent/refresh", body={})

    print(json.dumps({"ok": len(errors) == 0, "added_count": len(added), "added": added, "errors": errors}, indent=2))
    if args.notify:
        notify_process_completed(
            f"Synced {len(added)} Wallets to Tracker",
            summary=f"Group: {default_group}" + (f" · {len(errors)} error(s)" if errors else " · Refresh queued"),
            preset="tracker",
        )
    return 0 if not errors else 2


def cmd_poll_update(args: argparse.Namespace) -> int:
    """Periodic background job: fetch fresh tracker snapshot, optionally refresh if stale, alert ONLY on changes or auth expiry."""
    if not auth_path().exists():
        print(json.dumps({"ok": True, "skipped": True, "reason": "tracker_auth.json not configured yet"}))
        return 0

    prev = load_cached_snapshot()
    try:
        curr = fetch_and_cache_accounts()
    except TrackerError as e:
        if e.code == "LINK_REVOKED_OR_EXPIRED":
            if not args.no_notify:
                send_preset(
                    "tracker",
                    text="⚠️ PoA Accounts Tracker Link Expired / Revoked (HTTP 401)\n• Please send a fresh private tracker link so I can reconnect.",
                )
        print(json.dumps({"ok": False, "code": e.code, "error": scrub_tracker_tokens(str(e))}, indent=2))
        return 2

    refresh_requested = False
    if args.refresh_if_stale_min > 0:
        upd_ts = _parse_iso_ts(curr.get("updated_at"))
        age_min = (int(time.time()) - upd_ts) / 60.0 if upd_ts > 0 else 9999.0
        if age_min >= float(args.refresh_if_stale_min):
            rc, rinfo = api_call("GET", "/api/agent/refresh")
            req_ts = _parse_iso_ts((rinfo or {}).get("requested_at")) if rc == 200 and isinstance(rinfo, dict) else 0
            # Only request a refresh if no refresh was requested in the last 30 min
            if int(time.time()) - req_ts >= 1800:
                pc, _ = api_call("POST", "/api/agent/refresh", body={})
                refresh_requested = pc in (200, 201, 202)

    had_baseline = bool(prev.get("accounts"))
    diff = diff_snapshots(prev, curr, min_balance_delta_poa=Decimal(str(args.min_delta_poa))) if had_baseline else {"has_changes": False, "added": [], "removed": [], "changes": []}
    _atomic_write_0600(
        sync_state_path(),
        {
            "last_poll_ts": int(time.time()),
            "snapshot_updated_at": curr.get("updated_at"),
            "account_count": len(curr.get("accounts") or []),
            "refresh_requested": refresh_requested,
            "had_changes": diff["has_changes"],
        },
    )

    if diff["has_changes"] and not args.no_notify:
        lines = ["📒 Accounts Tracker Update"]
        if diff["added"]:
            lines.append("• Added: " + ", ".join(diff["added"][:5]))
        if diff["removed"]:
            lines.append("• Removed: " + ", ".join(diff["removed"][:5]))
        for ch in diff["changes"][:6]:
            lines.append(f"• {ch}")
        if len(diff["changes"]) > 6:
            lines.append(f"• +{len(diff['changes']) - 6} more account changes")
        send_preset("tracker", text="\n".join(lines), silent=True)

    print(
        json.dumps(
            {
                "ok": True,
                "agent": AGENT_KIND,
                "accounts": len(curr["accounts"]),
                "snapshot_updated_at": curr.get("updated_at"),
                "refresh_requested": refresh_requested,
                "diff": diff,
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="PoA Accounts Tracker CLI & Periodic Sync")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_il = sub.add_parser("import-link", help="Import tracker #t=poalnk_... link via file or stdin (NEVER argv)")
    p_il.add_argument("--link-file", default=None)
    p_il.add_argument("--link-stdin", action="store_true")
    p_il.add_argument("--notify", action="store_true")

    p_se = sub.add_parser("session", help="Inspect active tracker session, scope & expiry")
    p_se.add_argument("--card", action="store_true")

    p_ac = sub.add_parser("accounts", help="List tracked accounts (balances, domains, listings, auctions, tokens)")
    p_ac.add_argument("--group", default=None)
    p_ac.add_argument("--search", default=None)
    p_ac.add_argument("--core-only", action="store_true")
    p_ac.add_argument("--cached", action="store_true")
    p_ac.add_argument("--card", action="store_true")

    p_one = sub.add_parser("account", help="Inspect one tracked account by id or label")
    p_one.add_argument("--id", required=True)
    p_one.add_argument("--card", action="store_true")

    p_rs = sub.add_parser("refresh-status", help="Check last tracker snapshot refresh status")
    p_rs.add_argument("--card", action="store_true")

    p_rf = sub.add_parser("refresh", help="Request a read-only tracker snapshot refresh")
    p_rf.add_argument("--notify", action="store_true")

    p_ad = sub.add_parser("add", help="Add a directory entry (dry-run -> confirm)")
    p_ad.add_argument("--label", required=True)
    p_ad.add_argument("--group", default=None)
    p_ad.add_argument("--address", default=None)
    p_ad.add_argument("--notes", default=None)
    p_ad.add_argument("--tags", default=None)
    p_ad.add_argument("--dry-run", action="store_true")
    p_ad.add_argument("--confirm", default=None)
    p_ad.add_argument("--notify", action="store_true")

    p_up = sub.add_parser("update", help="Update tracker entry (core wallets: group/notes/tags only)")
    p_up.add_argument("--id", required=True)
    p_up.add_argument("--label", default=None)
    p_up.add_argument("--group", default=None)
    p_up.add_argument("--address", default=None)
    p_up.add_argument("--notes", default=None)
    p_up.add_argument("--tags", default=None)
    p_up.add_argument("--dry-run", action="store_true")
    p_up.add_argument("--confirm", default=None)
    p_up.add_argument("--notify", action="store_true")

    p_rm = sub.add_parser("remove", help="Remove an agent-added tracker entry (core wallets blocked)")
    p_rm.add_argument("--id", required=True)
    p_rm.add_argument("--dry-run", action="store_true")
    p_rm.add_argument("--confirm", default=None)
    p_rm.add_argument("--notify", action="store_true")

    p_sy = sub.add_parser("sync-local", help="Reconcile local public poa1 wallets with tracker directory")
    p_sy.add_argument("--group", default=None)
    p_sy.add_argument("--dry-run", action="store_true")
    p_sy.add_argument("--confirm", default=None)
    p_sy.add_argument("--notify", action="store_true")

    p_pu = sub.add_parser("poll-update", help="Background periodic tracker pull, staleness refresh & diff notifier")
    p_pu.add_argument("--refresh-if-stale-min", type=int, default=0)
    p_pu.add_argument("--min-delta-poa", default="100")
    p_pu.add_argument("--no-notify", action="store_true")

    args = parser.parse_args()
    dispatch = {
        "import-link": cmd_import_link,
        "session": cmd_session,
        "accounts": cmd_accounts,
        "account": cmd_account,
        "refresh-status": cmd_refresh_status,
        "refresh": cmd_refresh,
        "add": cmd_add,
        "update": cmd_update,
        "remove": cmd_remove,
        "sync-local": cmd_sync_local,
        "poll-update": cmd_poll_update,
    }
    try:
        return dispatch[args.cmd](args)
    except TrackerError as e:
        print(json.dumps({"ok": False, "code": e.code, "http_status": e.http_status, "error": scrub_tracker_tokens(str(e))}, indent=2))
        return 2
    except Exception as e:
        print(json.dumps({"ok": False, "error": scrub_tracker_tokens(str(e))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
