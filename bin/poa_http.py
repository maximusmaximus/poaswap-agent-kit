#!/usr/bin/env python3
"""
poa_http.py — Fast IPv4-First Pooled HTTP Client & Clean Mobile Telegram Display Formatters.

Eliminates Raspberry Pi IPv6 blackhole ConnectTimeout stalls and repeated TLS handshakes,
and formats POA, crypto, USD, ETAs, short IDs, and wallet groups cleanly for Telegram mobile.
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import threading
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_crypto import redact_secrets

DEFAULT_USER_AGENT = "poaswap-agent/1.0"
_FORCE_IPV4 = os.environ.get("POA_FORCE_IPV4", "1").strip().lower() not in ("0", "false", "no")

_ORIG_GETADDRINFO = socket.getaddrinfo
_IPV4_PATCHED = False
_PATCH_LOCK = threading.Lock()


def enable_ipv4_first() -> None:
    """Prefer IPv4 addresses first (with IPv6 fallback only if no IPv4 exists)."""
    global _IPV4_PATCHED
    if not _FORCE_IPV4:
        return
    with _PATCH_LOCK:
        if _IPV4_PATCHED:
            return

        def _ipv4_first_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            if family == socket.AF_INET6:
                return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)
            res = _ORIG_GETADDRINFO(host, port, family, type, proto, flags)
            v4 = [r for r in res if r[0] == socket.AF_INET]
            return v4 if v4 else res

        socket.getaddrinfo = _ipv4_first_getaddrinfo  # type: ignore[assignment]
        _IPV4_PATCHED = True


enable_ipv4_first()

try:
    import requests as _requests  # type: ignore
    from requests.adapters import HTTPAdapter as _HTTPAdapter  # type: ignore
except Exception:
    _requests = None
    _HTTPAdapter = None

_THREAD_LOCAL = threading.local()


def get_session() -> Any:
    """Return a thread-local pooled requests.Session."""
    if _requests is None:
        return None
    s = getattr(_THREAD_LOCAL, "session", None)
    if s is None:
        s = _requests.Session()
        adapter = _HTTPAdapter(pool_connections=16, pool_maxsize=16, max_retries=0)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.headers.update({"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"})
        _THREAD_LOCAL.session = s
    return s


def http_request_json(
    method: str,
    url: str,
    *,
    body: Optional[Dict[str, Any]] = None,
    raw_data: Optional[bytes] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 12.0,
    allow_redirects: bool = True,
) -> Tuple[int, Any, Dict[str, str]]:
    """
    Pooled IPv4-first HTTP JSON request returning `(status_code, parsed_json_or_dict, lower_headers)`.
    Returns status `0` on transport/timeout error (never raises).
    Supports `allow_redirects=False` (critical when polling minepoa.com /api/job with Bearer auth!).
    """
    hdrs: Dict[str, str] = {"Accept": "application/json", "User-Agent": DEFAULT_USER_AGENT}
    if headers:
        hdrs.update(headers)
    payload: Optional[bytes] = raw_data
    if body is not None:
        hdrs.setdefault("Content-Type", "application/json")
        payload = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    sess = get_session()
    if sess is not None:
        try:
            resp = sess.request(
                method.upper(),
                url,
                data=payload,
                headers=hdrs,
                timeout=(min(5.0, float(timeout)), float(timeout)),
                allow_redirects=allow_redirects,
            )
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            txt = resp.text or ""
            if txt.strip():
                try:
                    parsed = json.loads(txt)
                except Exception:
                    parsed = {"raw": redact_secrets(txt[:500])}
            else:
                parsed = {}
            return resp.status_code, parsed, resp_hdrs
        except Exception as e:
            return 0, {"error": redact_secrets(str(e))}, {}

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = (
        urllib.request.build_opener()
        if allow_redirects
        else urllib.request.build_opener(_NoRedirect)
    )
    req = urllib.request.Request(url, data=payload, headers=hdrs, method=method.upper())
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {}), resp_hdrs
    except urllib.error.HTTPError as e:
        resp_hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": redact_secrets(raw[:500])}
        return e.code, parsed, resp_hdrs
    except Exception as e:
        return 0, {"error": redact_secrets(str(e))}, {}


def format_poa_human(value: Any) -> str:
    """Format a POA amount cleanly for human display ('100.000000' -> '100', '4000' -> '4,000')."""
    s = str(value or "0").strip().replace(",", "")
    try:
        d = Decimal(s)
    except Exception:
        return str(value)
    if d == 0:
        return "0"
    neg = d < 0
    d = abs(d)
    norm = format(d.normalize(), "f")
    if "." in norm:
        whole, frac = norm.split(".", 1)
        frac = frac.rstrip("0")
        out = f"{int(whole):,}.{frac}" if frac else f"{int(whole):,}"
    else:
        out = f"{int(norm):,}"
    return f"-{out}" if neg else out


def format_poa_compact(value: Any) -> str:
    """Compact POA formatting for dense rows ('10000000' -> '10M', '1846.83' -> '1,846.8')."""
    s = str(value or "0").strip().replace(",", "")
    try:
        f = float(s)
    except Exception:
        return str(value)
    if abs(f) >= 1_000_000:
        return f"{f / 1_000_000:.2f}".rstrip("0").rstrip(".") + "M"
    if abs(f) >= 1000 and abs(f - round(f)) < 0.05:
        return f"{int(round(f)):,}"
    if abs(f - round(f)) < 1e-6:
        return f"{int(round(f)):,}"
    return f"{f:,.2f}".rstrip("0").rstrip(".")


def format_asset_human(value: Any, max_decimals: int = 6) -> str:
    """Format SOL/ETH/USDC quantities cleanly without scientific notation."""
    if value is None:
        return "0"
    try:
        d = Decimal(str(value).strip())
    except Exception:
        return str(value)
    if d == 0:
        return "0"
    q = d.quantize(Decimal(10) ** -max_decimals)
    s = format(q, "f")
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    return s


def format_usd(value: Any) -> str:
    if value is None:
        return "—"
    try:
        f = float(value)
    except Exception:
        return str(value)
    if abs(f) >= 1000:
        return f"${f:,.0f}"
    if abs(f) >= 1:
        return f"${f:,.2f}"
    return f"${f:.4f}".rstrip("0").rstrip(".")


def short_id(identifier: Optional[str], head: int = 6, tail: int = 4) -> str:
    if not identifier:
        return ""
    s = str(identifier).strip()
    if len(s) <= head + tail + 2:
        return s
    return f"{s[:head]}…{s[-tail:]}"


def format_eta(seconds: Optional[float]) -> str:
    if seconds is None or seconds < 0:
        return ""
    sec = int(round(seconds))
    if sec <= 5:
        return "finishing"
    if sec < 60:
        return f"~{sec}s left"
    mins = sec // 60
    rem_s = sec % 60
    if mins < 60:
        return f"~{mins}m left" if rem_s < 20 or mins >= 5 else f"~{mins}m {rem_s}s left"
    hrs = mins // 60
    rem_m = mins % 60
    return f"~{hrs}h {rem_m}m left" if rem_m else f"~{hrs}h left"


def format_duration_short(seconds: Optional[float]) -> str:
    if seconds is None:
        return "?"
    sec = int(max(0, round(seconds)))
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m"
    if sec < 86400:
        h = sec // 3600
        m = (sec % 3600) // 60
        return f"{h}h {m}m" if m else f"{h}h"
    d = sec // 86400
    h = (sec % 86400) // 3600
    return f"{d}d {h}h" if h else f"{d}d"


def format_wallet_groups(rows: List[Dict[str, Any]], *, max_named: int = 10) -> List[str]:
    """
    Group funded wallets cleanly for mobile Telegram (ZERO backtick code blobs!).
    Shows top individual wallets plus a clean count of zero-balance wallets.
    """
    funded = []
    empty_count = 0
    for r in rows:
        amt = float(r.get("spendable_poa") or r.get("balance_poa") or 0)
        if amt > 0.000001:
            funded.append((amt, r))
        else:
            empty_count += 1
    funded.sort(key=lambda x: (-x[0], str(x[1].get("alias") or "")))
    lines: List[str] = []
    for amt, r in funded[:max_named]:
        alias = str(r.get("alias") or short_id(r.get("address")))
        kind = " [hosted]" if r.get("kind") == "hosted" else ""
        default_mark = " ★" if r.get("is_default") else ""
        lines.append(f"• {alias}{default_mark}{kind}: {format_poa_human(amt)} POA")
    if len(funded) > max_named:
        rem = funded[max_named:]
        rem_sum = sum(x[0] for x in rem)
        lines.append(f"• +{len(rem)} more funded wallets: {format_poa_human(rem_sum)} POA")
    if empty_count:
        lines.append(f"• {empty_count} empty wallet(s) (0 POA)")
    return lines
