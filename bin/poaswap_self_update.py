#!/usr/bin/env python3
"""
poaswap_self_update.py — Live Upstream POASwap.io Protocol & Tooling Auto-Sync Engine.

Continuously tracks live https://poaswap.io discovery contracts (plus minepoa.com network-facts
and optional read-only `poascan` SDK metadata) with zero LLM spend on routine syncs:
1. `check` — Fetches `/api/v1/health`, `/.well-known/mcp.json`, `/openapi.json`, `/api/v1/limits`,
   and `/llms.txt` (with transient HTTP 0/429/5xx retry + flock lock) and computes added/removed
   REST routes, MCP tools, API version/commit drift, and `llms.txt` digest changes.
2. `sync-docs` — Writes raw cached specs to `~/.poaswap/upstream/` (`0700`/`0600`), regenerates
   the live protocol reference `skills/poaswap-trade/references/LIVE_UPSTREAM.md` (gitignored so
   `poaswap_autoupdate.sh` never hits dirty-tree conflicts), and with `--update-baseline` also
   updates tracked `skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md`.
3. `apply` — Runs `sync-docs` whenever upstream changed; stays silent on routine commit redeploys
   and notifies Telegram (`--notify`) ONLY when `api_version`, REST routes, or MCP tools change.
   With explicit `--allow-inference` and a real API contract change (or `--force`), invokes the
   agent's uncensored Venice flash model (`deepseek-v4-1-flash-1017-uncensored`, fallback
   `glm-5-3-flash-uncensored`) to propose surgical edits inside a strict allowlist guarded by
   censored-model/secret/safety checks and a full `py_compile` + `unittest` + `secret_scan.py`
   rollback gate.
4. `summary --card` — Prints a concise mobile Telegram card of the last synced POASwap.io contract.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.metadata
import json
import os
import py_compile
import re
import secrets
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

sys.path.insert(0, str(Path(__file__).resolve().parent))
from poa_confirm import get_state_dir
from poa_crypto import redact_secrets
from poa_http import http_request_json
from poa_tx_guard import MINEPOA_BASE, extract_retry_after_seconds
from poa_venice_keys import TASK_MODEL_MATRIX
from poaswap_cli import POASWAP_API, POASWAP_ORIGIN
from poaswap_notify import _load_profile_env, send_telegram

UNCENSORED_ALLOWLIST = frozenset(row["model"] for row in TASK_MODEL_MATRIX if row.get("model"))

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SELF_UPDATE_MODEL = "deepseek-v4-1-flash-1017-uncensored"
DEFAULT_FALLBACK_MODEL = "glm-5-3-flash-uncensored"

ALLOWED_EDIT_PATHS = frozenset({
    "skills/poaswap-trade/SKILL.md",
    "skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md",
    "bin/poaswap_cli.py",
})

FORBIDDEN_EDIT_PATTERNS = (
    r"\b(?:sk-|pk_live_|poalnk_|poases_|vclm_|ghp_|gho_|github_pat_)[A-Za-z0-9_-]{8,}",
    r"BEGIN (?:OPENSSH |RSA |EC )?PRIVATE KEY",
    r"\b(?:gpt-4[A-Za-z0-9._-]*|gpt-5[A-Za-z0-9._-]*|claude-[A-Za-z0-9._-]+|gemini-[A-Za-z0-9._-]+|llama-3\.3-70b-instruct|o1-preview|o3-mini)\b",
)

REQUIRED_GUARD_SNIPPETS: Dict[str, Tuple[str, ...]] = {
    "bin/poaswap_cli.py": ("POASWAP_ORIGIN", "redact_secrets", "mcp_call"),
}

TRANSIENT_HTTP_CODES = frozenset({0, 408, 429, 500, 502, 503, 504})
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")


class TransientUpstreamError(RuntimeError):
    """Raised when live upstream endpoints experience transient network/5xx blips after retries."""


def upstream_dir(state_dir: Optional[Path] = None) -> Path:
    d = (state_dir or get_state_dir()) / "upstream"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except Exception:
        pass
    return d


def _atomic_write_text(path: Path, text: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}_{secrets.token_hex(3)}"
    tmp.write_text(text, encoding="utf-8", newline="\n")
    try:
        os.chmod(tmp, mode)
    except Exception:
        pass
    os.replace(tmp, path)
    try:
        os.chmod(path, mode)
    except Exception:
        pass


def load_sync_state(state_dir: Optional[Path] = None) -> Dict[str, Any]:
    p = upstream_dir(state_dir) / "sync_state.json"
    if not p.is_file():
        return {}
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_sync_state(st: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    _atomic_write_text(upstream_dir(state_dir) / "sync_state.json", json.dumps(st, indent=2) + "\n")


@contextlib.contextmanager
def _sync_lock(state_dir: Optional[Path] = None) -> Iterator[None]:
    lp = upstream_dir(state_dir) / ".upstream_sync.lock"
    fh = lp.open("a+", encoding="utf-8")
    try:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
        fh.close()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _fetch_json_retry(url: str, *, label: str, timeout: float = 18.0, attempts: int = 3, backoff_s: Tuple[float, ...] = (2.0, 5.0)) -> Any:
    last_code = 0
    last_body: Any = None
    for idx in range(max(1, attempts)):
        code, data, hdrs = http_request_json("GET", url, timeout=timeout)
        last_code, last_body = code, data
        if code == 200 and isinstance(data, dict):
            return data
        if code not in TRANSIENT_HTTP_CODES or idx + 1 >= attempts:
            break
        ra = extract_retry_after_seconds(data, hdrs)
        if ra is not None and ra >= 25:
            break
        delay = float(ra) if ra else backoff_s[min(idx, len(backoff_s) - 1)]
        time.sleep(min(10.0, delay))
    if last_code in TRANSIENT_HTTP_CODES:
        raise TransientUpstreamError(f"{label} temporarily unavailable (HTTP {last_code})")
    raise RuntimeError(f"Failed to read {label} (HTTP {last_code}): {redact_secrets(str(last_body)[:160])}")


def _fetch_text_retry(url: str, *, label: str, timeout: float = 18.0, attempts: int = 2) -> str:
    import urllib.request

    last_err = ""
    for idx in range(max(1, attempts)):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "poaswap-agent/1.2"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if getattr(resp, "status", 200) == 200:
                    return resp.read().decode("utf-8", errors="replace")
                last_err = f"HTTP {resp.status}"
        except Exception as exc:
            last_err = str(exc)
        if idx + 1 < attempts:
            time.sleep(2.0)
    raise TransientUpstreamError(f"{label} temporarily unavailable: {redact_secrets(last_err[:140])}")


def _installed_poascan_version() -> Optional[str]:
    try:
        return importlib.metadata.version("poascan")
    except Exception:
        return None


def extract_openapi_routes(openapi_doc: Dict[str, Any]) -> List[Dict[str, str]]:
    """Return sorted list of `{method, path, summary}` from an OpenAPI 3.x document."""
    routes: List[Dict[str, str]] = []
    paths = openapi_doc.get("paths")
    if not isinstance(paths, dict):
        return routes
    for path, item in sorted(paths.items()):
        if not isinstance(item, dict):
            continue
        for method in HTTP_METHODS:
            spec = item.get(method.lower())
            if not isinstance(spec, dict):
                continue
            summary = str(spec.get("summary") or spec.get("description") or "").splitlines()[0].strip()[:140]
            routes.append({"method": method, "path": str(path), "summary": summary})
    return routes


def fetch_live_poaswap_snapshot(
    *,
    origin: str = POASWAP_ORIGIN,
    include_minepoa: bool = True,
    include_poa_mjs: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Fetch live POASwap.io contract metadata (`health`, `mcp.json`, `openapi.json`, `limits`, `llms.txt`).
    Returns `(normalized_snapshot, raw_artifacts)`.
    """
    base = origin.rstrip("/")
    api = f"{base}/api/v1"
    health = _fetch_json_retry(f"{api}/health", label="/api/v1/health")
    mcp_meta = _fetch_json_retry(f"{base}/.well-known/mcp.json", label="/.well-known/mcp.json")
    openapi_doc = _fetch_json_retry(f"{base}/openapi.json", label="/openapi.json", timeout=25.0)
    try:
        limits = _fetch_json_retry(f"{api}/limits", label="/api/v1/limits", attempts=2)
    except Exception:
        limits = {}
    try:
        llms_txt = _fetch_text_retry(f"{base}/llms.txt", label="/llms.txt", attempts=2)
    except Exception:
        llms_txt = ""

    minepoa_facts: Dict[str, Any] = {}
    poa_mjs_txt = ""
    if include_minepoa:
        c_nf, nf, _ = http_request_json("GET", f"{MINEPOA_BASE}/api/network-facts", timeout=6.0)
        if c_nf == 200 and isinstance(nf, dict):
            minepoa_facts = {
                "chain_id": nf.get("chain_id"),
                "open_epoch": nf.get("open_epoch"),
                "engine_sha256": nf.get("engine_sha256"),
                "params_sha256": nf.get("params_sha256"),
            }
        if include_poa_mjs:
            try:
                poa_mjs_txt = _fetch_text_retry(f"{MINEPOA_BASE}/client/poa.mjs", label="/client/poa.mjs", timeout=10.0, attempts=1)
            except Exception:
                poa_mjs_txt = ""

    info = openapi_doc.get("info") if isinstance(openapi_doc.get("info"), dict) else {}
    routes = extract_openapi_routes(openapi_doc)
    route_keys = [f"{r['method']} {r['path']}" for r in routes]
    mcp_tools = sorted(str(t).strip() for t in (mcp_meta.get("tools") or []) if str(t).strip())
    surface_canonical = json.dumps({"routes": route_keys, "mcp_tools": mcp_tools}, separators=(",", ":"))
    swaps = health.get("swaps") if isinstance(health.get("swaps"), dict) else {}

    snapshot: Dict[str, Any] = {
        "fetched_at": int(time.time()),
        "origin": base,
        "api_version": str(health.get("api_version") or info.get("version") or mcp_meta.get("version") or "unknown"),
        "commit": str(health.get("commit") or ""),
        "deploy": str(health.get("deploy") or ""),
        "status_dot": health.get("status_dot"),
        "swaps_live": swaps.get("live"),
        "swaps_state": swaps.get("state"),
        "open_offer_count": swaps.get("open_offer_count"),
        "route_count": len(routes),
        "routes": routes,
        "route_keys": route_keys,
        "mcp_tool_count": len(mcp_tools),
        "mcp_tools": mcp_tools,
        "mcp_url": str(((mcp_meta.get("mcp") or {}).get("url")) or f"{base}/mcp"),
        "openapi_surface_sha256": _sha256_text(surface_canonical),
        "llms_sha256": _sha256_text(llms_txt) if llms_txt else None,
        "llms_bytes": len(llms_txt.encode("utf-8")) if llms_txt else 0,
        "poa_mjs_sha256": _sha256_text(poa_mjs_txt) if poa_mjs_txt else None,
        "sdk": info.get("x-sdk") if isinstance(info.get("x-sdk"), dict) else {},
        "installed_poascan_version": _installed_poascan_version(),
        "webhook_signature": info.get("x-webhook-signature") if isinstance(info.get("x-webhook-signature"), dict) else {},
        "limits": limits,
        "minepoa": minepoa_facts,
    }
    raw_artifacts: Dict[str, Any] = {
        "health.json": json.dumps(health, indent=2) + "\n",
        "mcp.json": json.dumps(mcp_meta, indent=2) + "\n",
        "openapi.json": json.dumps(openapi_doc, indent=2) + "\n",
        "limits.json": json.dumps(limits, indent=2) + "\n",
        "llms.txt": llms_txt,
    }
    if poa_mjs_txt:
        raw_artifacts["poa.mjs"] = poa_mjs_txt
    return snapshot, raw_artifacts


def detect_upstream_drift(
    snapshot: Dict[str, Any],
    *,
    state_dir: Optional[Path] = None,
    prev_state: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compare live POASwap.io contract snapshot against the last recorded sync state (or manifest)."""
    prev = prev_state if prev_state is not None else load_sync_state(state_dir)
    first_sync = not bool(prev.get("api_version"))

    prev_ver = prev.get("api_version")
    prev_commit = prev.get("commit")
    prev_routes = set(prev.get("route_keys") or [])
    cur_routes = set(snapshot.get("route_keys") or [])
    prev_tools = set(prev.get("mcp_tools") or [])
    cur_tools = set(snapshot.get("mcp_tools") or [])

    added_routes = sorted(cur_routes - prev_routes) if not first_sync else []
    removed_routes = sorted(prev_routes - cur_routes) if not first_sync else []
    added_tools = sorted(cur_tools - prev_tools) if not first_sync else []
    removed_tools = sorted(prev_tools - cur_tools) if not first_sync else []

    api_version_changed = (not first_sync) and (prev_ver != snapshot.get("api_version"))
    commit_changed = (not first_sync) and bool(snapshot.get("commit")) and (prev_commit != snapshot.get("commit"))
    surface_changed = (not first_sync) and (prev.get("openapi_surface_sha256") != snapshot.get("openapi_surface_sha256"))
    llms_changed = (not first_sync) and bool(snapshot.get("llms_sha256")) and (prev.get("llms_sha256") != snapshot.get("llms_sha256"))

    prev_mp = prev.get("minepoa") if isinstance(prev.get("minepoa"), dict) else {}
    cur_mp = snapshot.get("minepoa") if isinstance(snapshot.get("minepoa"), dict) else {}
    minepoa_pins_changed = bool(
        prev_mp.get("engine_sha256")
        and cur_mp.get("engine_sha256")
        and (
            prev_mp.get("engine_sha256") != cur_mp.get("engine_sha256")
            or prev_mp.get("params_sha256") != cur_mp.get("params_sha256")
        )
    )

    needs_contract_alert = bool(api_version_changed or added_routes or removed_routes or added_tools or removed_tools)
    needs_docs_sync = bool(first_sync or needs_contract_alert or commit_changed or surface_changed or llms_changed or minepoa_pins_changed)

    return {
        "first_sync": first_sync,
        "prev_api_version": prev_ver,
        "api_version": snapshot.get("api_version"),
        "prev_commit": prev_commit,
        "commit": snapshot.get("commit"),
        "api_version_changed": api_version_changed,
        "commit_changed": commit_changed,
        "surface_changed": surface_changed,
        "llms_changed": llms_changed,
        "minepoa_pins_changed": minepoa_pins_changed,
        "added_routes": added_routes,
        "removed_routes": removed_routes,
        "added_mcp_tools": added_tools,
        "removed_mcp_tools": removed_tools,
        "route_count": snapshot.get("route_count", 0),
        "mcp_tool_count": snapshot.get("mcp_tool_count", 0),
        "needs_contract_alert": needs_contract_alert,
        "needs_docs_sync": needs_docs_sync,
    }


def render_upstream_protocol_reference(snapshot: Dict[str, Any], drift: Optional[Dict[str, Any]] = None) -> str:
    """Render concise deterministic Markdown listing live POASwap.io API routes, MCP tools & contracts."""
    synced_iso = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(snapshot.get("fetched_at") or time.time())))
    sdk = snapshot.get("sdk") if isinstance(snapshot.get("sdk"), dict) else {}
    wh = snapshot.get("webhook_signature") if isinstance(snapshot.get("webhook_signature"), dict) else {}
    mp = snapshot.get("minepoa") if isinstance(snapshot.get("minepoa"), dict) else {}
    commit_s = str(snapshot.get("commit") or "unknown")[:12]
    llms_s = str(snapshot.get("llms_sha256") or "")[:12] or "n/a"

    lines = [
        "# Upstream `poaswap.io` Live Protocol Reference (Auto-Synced)",
        "",
        f"- **API Version:** `{snapshot.get('api_version', 'unknown')}` (commit `{commit_s}` · synced `{synced_iso}`)",
        f"- **Surface:** `{snapshot.get('route_count', 0)}` REST routes (`/openapi.json`) · `{snapshot.get('mcp_tool_count', 0)}` MCP tools (`{snapshot.get('mcp_url', 'https://poaswap.io/mcp')}`) · `llms.txt` `{snapshot.get('llms_bytes', 0):,}` B (`{llms_s}`)",
        f"- **Swaps State:** `{snapshot.get('swaps_state', 'unknown')}` (`live={snapshot.get('swaps_live')}` · open offers `{snapshot.get('open_offer_count', '?')}`)",
    ]
    if sdk.get("install"):
        inst = sdk["install"]
        py_ver = snapshot.get("installed_poascan_version")
        ver_note = f" (installed: `{py_ver}`)" if py_ver else ""
        lines.append(f"- **Official Read-Only SDK:** `{inst.get('pip', 'pip install poascan')}`{ver_note} / `{inst.get('npm', 'npm i @poascan/sdk')}`")
    if wh.get("header"):
        lines.append(f"- **Webhook HMAC:** `{wh.get('header')}` (`{wh.get('scheme', '')}`, signed `{wh.get('signed', '')}`, tolerance `{wh.get('tolerance_s', 300)}s`)")
    if mp.get("engine_sha256") or mp.get("params_sha256"):
        eng = str(mp.get("engine_sha256") or "")
        par = str(mp.get("params_sha256") or "")
        lines.append(f"- **minepoa Pins:** engine `{eng[:8]}…{eng[-4:]}` · params `{par[:8]}…{par[-4:]}` (epoch `{mp.get('open_epoch', '?')}`)")

    if drift and (drift.get("added_routes") or drift.get("added_mcp_tools") or drift.get("removed_routes") or drift.get("removed_mcp_tools")):
        lines.extend(["", "## Latest Contract Changes"])
        if drift.get("added_mcp_tools"):
            lines.append("- **Added MCP tools:** " + ", ".join(f"`{t}`" for t in drift["added_mcp_tools"]))
        if drift.get("removed_mcp_tools"):
            lines.append("- **Removed MCP tools:** " + ", ".join(f"`{t}`" for t in drift["removed_mcp_tools"]))
        if drift.get("added_routes"):
            lines.append("- **Added REST routes:** " + ", ".join(f"`{r}`" for r in drift["added_routes"]))
        if drift.get("removed_routes"):
            lines.append("- **Removed REST routes:** " + ", ".join(f"`{r}`" for r in drift["removed_routes"]))

    lines.extend([
        "",
        "## Zero-Day Access (Works Even Before Dedicated Wrappers Exist)",
        "- List live MCP tools: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py mcp-tools`",
        "- Call ANY MCP tool: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py mcp-call --tool <name> --args-json '{...}'`",
        "- Read ANY `/api/v1` GET route: `{{PY_BIN}} {{REPO_DIR}}/bin/poaswap_cli.py api-get --path /<route> --params-json '{...}'`",
        "- Full local cached guides: `{{STATE_DIR}}/upstream/llms.txt` and `{{STATE_DIR}}/upstream/openapi.json`",
        "",
        f"## Live MCP Tools ({snapshot.get('mcp_tool_count', 0)})",
        ", ".join(f"`{t}`" for t in (snapshot.get("mcp_tools") or [])),
        "",
        f"## Live REST Routes (`{snapshot.get('origin', POASWAP_ORIGIN)}/api/v1` — {snapshot.get('route_count', 0)} operations)",
    ])

    grouped: Dict[str, List[Dict[str, str]]] = defaultdict(list)
    for r in snapshot.get("routes") or []:
        seg = r["path"].lstrip("/").split("/", 1)[0] or "index"
        grouped[seg].append(r)
    for group in sorted(grouped.keys()):
        items = grouped[group]
        summary_bits = "; ".join(f"`{it['method']} {it['path']}`" + (f" ({it['summary'][:68]})" if it.get("summary") else "") for it in items)
        lines.append(f"- **{group}:** {summary_bits}")

    return "\n".join(lines).strip() + "\n"


def write_upstream_artifacts(
    snapshot: Dict[str, Any],
    raw_artifacts: Dict[str, Any],
    drift: Optional[Dict[str, Any]] = None,
    *,
    repo_root: Path = REPO_ROOT,
    state_dir: Optional[Path] = None,
    update_baseline: bool = False,
) -> Path:
    udir = upstream_dir(state_dir)
    for fname, content in raw_artifacts.items():
        if isinstance(content, str) and content:
            _atomic_write_text(udir / fname, content, mode=0o600)
    md = render_upstream_protocol_reference(snapshot, drift)
    state_md = udir / "UPSTREAM_POASWAP_PROTOCOL.md"
    _atomic_write_text(state_md, md, mode=0o644)
    # Also mirror into gitignored skill reference path so Hermes reads the live version without dirtying git
    live_skill_md = repo_root / "skills" / "poaswap-trade" / "references" / "LIVE_UPSTREAM.md"
    _atomic_write_text(live_skill_md, md, mode=0o644)
    if update_baseline:
        base_md = repo_root / "skills" / "poaswap-trade" / "references" / "UPSTREAM_POASWAP_PROTOCOL.md"
        _atomic_write_text(base_md, md, mode=0o644)
    return live_skill_md


def _save_snapshot_state(snapshot: Dict[str, Any], state_dir: Optional[Path] = None) -> None:
    save_sync_state(
        {
            "synced_at": int(snapshot.get("fetched_at") or time.time()),
            "origin": snapshot.get("origin"),
            "api_version": snapshot.get("api_version"),
            "commit": snapshot.get("commit"),
            "deploy": snapshot.get("deploy"),
            "route_count": snapshot.get("route_count"),
            "route_keys": snapshot.get("route_keys") or [],
            "mcp_tool_count": snapshot.get("mcp_tool_count"),
            "mcp_tools": snapshot.get("mcp_tools") or [],
            "openapi_surface_sha256": snapshot.get("openapi_surface_sha256"),
            "llms_sha256": snapshot.get("llms_sha256"),
            "llms_bytes": snapshot.get("llms_bytes"),
            "poa_mjs_sha256": snapshot.get("poa_mjs_sha256"),
            "installed_poascan_version": snapshot.get("installed_poascan_version"),
            "minepoa": snapshot.get("minepoa") or {},
        },
        state_dir=state_dir,
    )


def is_allowed_edit_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if ".." in norm.split("/") or norm.startswith("/"):
        return False
    return norm in ALLOWED_EDIT_PATHS


def validate_edit_safety(rel_path: str, find_s: str, replace_s: str) -> Tuple[bool, str]:
    if not is_allowed_edit_path(rel_path):
        return False, f"PATH_NOT_ALLOWLISTED: {rel_path}"
    for pat in FORBIDDEN_EDIT_PATTERNS:
        if re.search(pat, replace_s, re.IGNORECASE):
            return False, f"FORBIDDEN_PATTERN matched in {rel_path}"
    for guard in REQUIRED_GUARD_SNIPPETS.get(rel_path, ()):
        if guard in find_s and guard not in replace_s:
            return False, f"SECURITY_GUARD_REMOVAL_BLOCKED: cannot remove {guard!r} from {rel_path}"
    return True, "OK"


def apply_verified_edits(edits: List[Dict[str, str]], *, repo_root: Path = REPO_ROOT) -> Tuple[bool, List[str], str]:
    originals: Dict[Path, bytes] = {}
    applied: List[str] = []
    root_resolved = repo_root.resolve()
    try:
        for ed in edits:
            rel = str(ed.get("path") or "").replace("\\", "/")
            find_s = str(ed.get("find") or "")
            rep_s = str(ed.get("replace") or "")
            ok_s, reason = validate_edit_safety(rel, find_s, rep_s)
            if not ok_s:
                raise RuntimeError(reason)
            target = (repo_root / rel).resolve()
            if not target.is_relative_to(root_resolved):
                raise RuntimeError(f"PATH_ESCAPE_BLOCKED: {rel}")
            if not target.is_file():
                raise RuntimeError(f"FILE_NOT_FOUND: {rel}")
            if target not in originals:
                originals[target] = target.read_bytes()
            txt = target.read_text(encoding="utf-8")
            if find_s not in txt:
                raise RuntimeError(f"FIND_ANCHOR_NOT_FOUND in {rel}")
            target.write_text(txt.replace(find_s, rep_s, 1), encoding="utf-8", newline="\n")
            if rel not in applied:
                applied.append(rel)
        # Verify syntax, unit tests, and secret scanner before finalizing
        for rel in applied:
            if rel.endswith(".py"):
                py_compile.compile(str(repo_root / rel), doraise=True)
        r_ut = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", str(repo_root / "tests"), "-q"], capture_output=True, text=True, timeout=120)
        if r_ut.returncode != 0:
            raise RuntimeError(f"UNITTEST_FAILED: {(r_ut.stderr or r_ut.stdout)[-240:]}")
        r_sc = subprocess.run([sys.executable, str(repo_root / "tests" / "secret_scan.py"), str(repo_root)], capture_output=True, text=True, timeout=30)
        if r_sc.returncode != 0:
            raise RuntimeError(f"SECRET_SCAN_FAILED: {(r_sc.stderr or r_sc.stdout)[-200:]}")
        return True, applied, "Applied and verified"
    except Exception as exc:
        for p, raw in originals.items():
            try:
                p.write_bytes(raw)
            except Exception:
                pass
        return False, [], redact_secrets(str(exc))


def _propose_venice_edits(drift: Dict[str, Any], snapshot: Dict[str, Any], *, model: str = DEFAULT_SELF_UPDATE_MODEL) -> Dict[str, Any]:
    if model not in UNCENSORED_ALLOWLIST:
        raise ValueError(f"Model '{model}' is not in approved uncensored Venice allowlist.")
    env = _load_profile_env()
    api_key = (env.get("VENICE_API_KEY") or "").strip()
    if not api_key:
        raise RuntimeError("VENICE_API_KEY unavailable.")
    base_url = (env.get("VENICE_BASE_URL") or "https://api.venice.ai/api/v1").rstrip("/")
    skill_excerpt = (REPO_ROOT / "skills" / "poaswap-trade" / "SKILL.md").read_text(encoding="utf-8")[:6000]
    prompt = {
        "api_version": drift.get("api_version"),
        "added_mcp_tools": drift.get("added_mcp_tools"),
        "removed_mcp_tools": drift.get("removed_mcp_tools"),
        "added_routes": drift.get("added_routes")[:25],
        "removed_routes": drift.get("removed_routes")[:25],
        "skill_md_excerpt": skill_excerpt,
    }
    sys_msg = (
        "You maintain POASWAP-AGENT's upstream skill doc. Return ONLY JSON: "
        '{"summary":"<1 short plain sentence>","edits":[{"path":"skills/poaswap-trade/SKILL.md","find":"...","replace":"..."}]}. '
        "If no edit beyond LIVE_UPSTREAM.md is needed, return empty edits[]. Keep edits minimal; use portable {{PY_BIN}} {{REPO_DIR}}/... paths; never reference censored models or secrets."
    )
    for m_name in (model, DEFAULT_FALLBACK_MODEL):
        code, resp, _ = http_request_json(
            "POST",
            f"{base_url}/chat/completions",
            headers={"Authorization": f"Bearer {api_key}"},
            body={
                "model": m_name,
                "temperature": 0.1,
                "max_tokens": 1200,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": json.dumps(prompt)}],
            },
            timeout=45.0,
        )
        if code == 200 and isinstance(resp, dict):
            content = str((((resp.get("choices") or [{}])[0].get("message") or {}).get("content")) or "").strip()
            m_obj = re.search(r"\{[\s\S]*\}", content)
            if m_obj:
                parsed = json.loads(m_obj.group(0))
                if isinstance(parsed, dict):
                    parsed["model_used"] = m_name
                    return parsed
    raise RuntimeError("Venice inference did not return valid JSON proposal.")


def _refresh_skill_snapshot() -> None:
    setup_sh = REPO_ROOT / "bin" / "poaswap_agent_setup.sh"
    if setup_sh.is_file():
        subprocess.run(["bash", str(setup_sh), "--update-soul"], capture_output=True, timeout=30)


def cmd_check(args: argparse.Namespace) -> int:
    snap, _ = fetch_live_poaswap_snapshot()
    drift = detect_upstream_drift(snap)
    print(json.dumps({"ok": True, "origin": snap["origin"], "drift": drift}, indent=2))
    return 0


def cmd_sync_docs(args: argparse.Namespace) -> int:
    snap, raw = fetch_live_poaswap_snapshot(include_poa_mjs=True)
    drift = detect_upstream_drift(snap)
    ref_path = write_upstream_artifacts(snap, raw, drift, update_baseline=bool(args.update_baseline))
    _save_snapshot_state(snap)
    _refresh_skill_snapshot()
    if not getattr(args, "quiet", False):
        print(json.dumps({
            "ok": True,
            "api_version": snap["api_version"],
            "commit": snap["commit"][:12],
            "route_count": snap["route_count"],
            "mcp_tool_count": snap["mcp_tool_count"],
            "reference_file": str(ref_path),
            "baseline_updated": bool(args.update_baseline),
        }, indent=2))
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    snap, raw = fetch_live_poaswap_snapshot(include_poa_mjs=True)
    drift = detect_upstream_drift(snap)
    if not drift["needs_docs_sync"] and not args.force:
        if raw.get("poa.mjs"):
            prev_st = load_sync_state()
            if snap.get("poa_mjs_sha256") and prev_st.get("poa_mjs_sha256") != snap.get("poa_mjs_sha256"):
                _atomic_write_text(upstream_dir() / "poa.mjs", raw["poa.mjs"], mode=0o644)
                prev_st["poa_mjs_sha256"] = snap["poa_mjs_sha256"]
                save_sync_state(prev_st)
        print(json.dumps({
            "ok": True,
            "updated": False,
            "api_version": snap["api_version"],
            "commit": snap["commit"][:12],
            "note": "Already synchronized with live poaswap.io contract.",
        }, indent=2))
        return 0

    ref_path = write_upstream_artifacts(snap, raw, drift, update_baseline=bool(args.update_baseline))
    applied_files = [str(ref_path.relative_to(REPO_ROOT)).replace("\\", "/")]
    inf_note = "Refreshed live POASwap.io OpenAPI, MCP & llms.txt reference (0 LLM tokens)."
    model_used = None
    if args.allow_inference and not args.docs_only and (drift["needs_contract_alert"] or args.force):
        try:
            prop = _propose_venice_edits(drift, snap, model=args.model)
            model_used = prop.get("model_used")
            edits = prop.get("edits") or []
            if edits:
                ok_e, paths_e, msg_e = apply_verified_edits(edits, repo_root=REPO_ROOT)
                if ok_e:
                    applied_files.extend(paths_e)
                    inf_note = str(prop.get("summary") or msg_e)
                else:
                    inf_note = f"Refreshed live docs (skipped proposed edits: {msg_e})."
        except Exception as exc:
            inf_note = f"Refreshed live docs (inference skipped: {redact_secrets(str(exc))[:120]})."

    _save_snapshot_state(snap)
    _refresh_skill_snapshot()
    out = {
        "ok": True,
        "updated": True,
        "api_version": snap["api_version"],
        "commit": snap["commit"][:12],
        "route_count": snap["route_count"],
        "mcp_tool_count": snap["mcp_tool_count"],
        "contract_changed": drift["needs_contract_alert"],
        "added_mcp_tools": drift["added_mcp_tools"],
        "added_routes": drift["added_routes"],
        "model_used": model_used,
        "applied_files": applied_files,
        "summary": inf_note,
    }
    print(json.dumps(out, indent=2))
    # Alert Telegram ONLY on real API contract changes (never spam on routine commit redeploys)
    if args.notify and drift["needs_contract_alert"] and not drift["first_sync"]:
        bits = [f"v{drift.get('prev_api_version')} → v{snap['api_version']}" if drift["api_version_changed"] else f"v{snap['api_version']}"]
        if drift["added_mcp_tools"]:
            bits.append(f"+{len(drift['added_mcp_tools'])} MCP tool(s)")
        if drift["added_routes"]:
            bits.append(f"+{len(drift['added_routes'])} API route(s)")
        send_telegram(f"🔄 POASwap.io contract synced ({', '.join(bits)}) — {snap['route_count']} routes · {snap['mcp_tool_count']} MCP tools ready.")
    return 0


UPSTREAM_START_TAG = "<!-- UPSTREAM-SYNC:START -->"
UPSTREAM_END_TAG = "<!-- UPSTREAM-SYNC:END -->"


def _replace_anchored_block(text: str, new_body: str) -> Tuple[str, bool]:
    """Deterministically replace content between UPSTREAM-SYNC anchors if present."""
    if UPSTREAM_START_TAG not in text or UPSTREAM_END_TAG not in text:
        return text, False
    pre, rest = text.split(UPSTREAM_START_TAG, 1)
    _, post = rest.split(UPSTREAM_END_TAG, 1)
    updated = f"{pre}{UPSTREAM_START_TAG}\n{new_body.strip()}\n{UPSTREAM_END_TAG}{post}"
    return updated, updated != text


def manifest_path(repo_root: Path = REPO_ROOT) -> Path:
    return repo_root / "upstream" / "manifest.json"


def load_repo_manifest(repo_root: Path = REPO_ROOT) -> Dict[str, Any]:
    p = manifest_path(repo_root)
    if p.is_file():
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {}


def sync_repo_artifacts(
    snapshot: Dict[str, Any],
    drift: Dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT,
    force: bool = False,
) -> Dict[str, Any]:
    """
    Deterministically update tracked repo files from live poaswap.io discovery:
      1. upstream/manifest.json
      2. skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md
      3. skills/poaswap-trade/SKILL.md (anchored live contract banner)
      4. SOUL.md (compact 1-line anchored contract summary, preserving byte budget)
    Designed for GitHub Actions CI/CD (`upstream-poaswap-sync.yml`) and manual repo refreshes.
    """
    should_write = bool(
        force
        or drift.get("first_sync")
        or drift.get("api_version_changed")
        or drift.get("surface_changed")
        or drift.get("llms_changed")
        or drift.get("minepoa_pins_changed")
    )
    updated_files: List[str] = []
    if not should_write:
        return {
            "ok": True,
            "updated": False,
            "reason": "Contract, routes, MCP tools, llms.txt, and minepoa pins unchanged (commit-only redeploy skipped).",
            "api_version": snapshot.get("api_version"),
            "commit": str(snapshot.get("commit") or "")[:12],
            "route_count": snapshot.get("route_count", 0),
            "mcp_tool_count": snapshot.get("mcp_tool_count", 0),
            "updated_files": [],
        }

    synced_date = time.strftime("%Y-%m-%d", time.gmtime(int(snapshot.get("fetched_at") or time.time())))
    commit_s = str(snapshot.get("commit") or "")[:12]
    api_ver = str(snapshot.get("api_version") or "unknown")
    rcnt = int(snapshot.get("route_count") or 0)
    mcnt = int(snapshot.get("mcp_tool_count") or 0)

    # 1. Tracked manifest.json
    manifest_doc = {
        "origin": snapshot.get("origin", POASWAP_ORIGIN),
        "api_version": api_ver,
        "commit": commit_s,
        "synced_at": int(snapshot.get("fetched_at") or time.time()),
        "synced_date": synced_date,
        "route_count": rcnt,
        "route_keys": snapshot.get("route_keys") or [],
        "mcp_tool_count": mcnt,
        "mcp_tools": snapshot.get("mcp_tools") or [],
        "openapi_surface_sha256": snapshot.get("openapi_surface_sha256"),
        "llms_sha256": snapshot.get("llms_sha256"),
        "llms_bytes": snapshot.get("llms_bytes", 0),
        "minepoa": snapshot.get("minepoa") or {},
    }
    mp = manifest_path(repo_root)
    new_manifest = json.dumps(manifest_doc, indent=2) + "\n"
    if not mp.is_file() or mp.read_text(encoding="utf-8") != new_manifest:
        _atomic_write_text(mp, new_manifest, mode=0o644)
        updated_files.append("upstream/manifest.json")

    # 2. Tracked UPSTREAM_POASWAP_PROTOCOL.md
    proto_md = render_upstream_protocol_reference(snapshot, drift)
    base_md = repo_root / "skills" / "poaswap-trade" / "references" / "UPSTREAM_POASWAP_PROTOCOL.md"
    if not base_md.is_file() or base_md.read_text(encoding="utf-8") != proto_md:
        _atomic_write_text(base_md, proto_md, mode=0o644)
        updated_files.append("skills/poaswap-trade/references/UPSTREAM_POASWAP_PROTOCOL.md")

    # 3. Anchored banner in skills/poaswap-trade/SKILL.md
    skill_p = repo_root / "skills" / "poaswap-trade" / "SKILL.md"
    if skill_p.is_file():
        delta_bits: List[str] = []
        if drift.get("added_routes"):
            delta_bits.append("Added routes: " + ", ".join(f"`{r}`" for r in drift["added_routes"][:8]))
        if drift.get("added_mcp_tools"):
            delta_bits.append("Added MCP: " + ", ".join(f"`{t}`" for t in drift["added_mcp_tools"][:8]))
        delta_line = f" · {'; '.join(delta_bits)}" if delta_bits else ""
        skill_banner = (
            f"> **Synced Upstream (`poaswap.io`):** `v{api_ver}` (`{commit_s}`) · "
            f"**{rcnt} REST routes** · **{mcnt} MCP tools** · synced `{synced_date}`{delta_line}"
        )
        new_skill, changed_sk = _replace_anchored_block(skill_p.read_text(encoding="utf-8"), skill_banner)
        if changed_sk:
            _atomic_write_text(skill_p, new_skill, mode=0o644)
            updated_files.append("skills/poaswap-trade/SKILL.md")

    # 4. Compact 1-line anchored sync badge in SOUL.md (never violates byte cap)
    soul_p = repo_root / "SOUL.md"
    if soul_p.is_file():
        soul_line = f"> Upstream `poaswap.io` synced: `v{api_ver}` (`{commit_s}`) · `{rcnt}` REST routes · `{mcnt}` MCP tools (`{synced_date}`)"
        new_soul, changed_sl = _replace_anchored_block(soul_p.read_text(encoding="utf-8"), soul_line)
        if changed_sl and len(new_soul.encode("utf-8")) <= 8500:
            _atomic_write_text(soul_p, new_soul, mode=0o644)
            updated_files.append("SOUL.md")

    commit_msg = f"chore(upstream): sync poaswap.io v{api_ver} ({rcnt} routes, {mcnt} MCP tools)"
    return {
        "ok": True,
        "updated": bool(updated_files),
        "api_version": api_ver,
        "commit": commit_s,
        "route_count": rcnt,
        "mcp_tool_count": mcnt,
        "added_routes": drift.get("added_routes") or [],
        "removed_routes": drift.get("removed_routes") or [],
        "added_mcp_tools": drift.get("added_mcp_tools") or [],
        "removed_mcp_tools": drift.get("removed_mcp_tools") or [],
        "updated_files": updated_files,
        "commit_message": commit_msg,
    }


def compute_drift(prev: Dict[str, Any], snapshot: Dict[str, Any]) -> Dict[str, Any]:
    return detect_upstream_drift(snapshot, prev_state=prev)


def cmd_sync_repo(args: argparse.Namespace) -> int:
    snap, _ = fetch_live_poaswap_snapshot(include_poa_mjs=False)
    prev = load_repo_manifest(REPO_ROOT)
    drift = compute_drift(prev, snap)
    res = sync_repo_artifacts(snap, drift, repo_root=REPO_ROOT, force=bool(args.force))
    print(json.dumps(res, indent=2))
    return 0


def cmd_summary(args: argparse.Namespace) -> int:
    st = load_sync_state()
    if not st:
        msg = "🔄 POASwap Upstream Sync: not synced yet (run `poaswap_self_update.py sync-docs`)."
        print(msg if args.card else json.dumps({"ok": True, "synced": False}, indent=2))
        return 0
    if args.card:
        age_m = max(0, int((time.time() - int(st.get("synced_at") or 0)) // 60))
        lines = [
            f"🔄 POASwap.io Upstream: v{st.get('api_version', '?')} (`{str(st.get('commit') or '')[:8]}`)",
            f"• Surface: {st.get('route_count', 0)} REST routes · {st.get('mcp_tool_count', 0)} MCP tools",
            f"• Last synced: {age_m}m ago (hourly auto-sync active)",
        ]
        print("\n".join(lines))
        return 0
    print(json.dumps({"ok": True, "synced": True, "state": st}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Upstream POASwap.io Protocol & Tooling Sync Engine")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", help="Check live poaswap.io health, OpenAPI, MCP & llms.txt for drift")

    p_sd = sub.add_parser("sync-docs", help="Refresh cached specs and LIVE_UPSTREAM.md (0 LLM tokens)")
    p_sd.add_argument("--update-baseline", action="store_true", help="Also write tracked UPSTREAM_POASWAP_PROTOCOL.md")
    p_sd.add_argument("--quiet", action="store_true")

    p_ap = sub.add_parser("apply", help="Auto-sync live poaswap.io specs (and optional Venice skill edits on contract change)")
    p_ap.add_argument("--force", action="store_true")
    p_ap.add_argument("--docs-only", action="store_true")
    p_ap.add_argument("--allow-inference", action="store_true", help="Allow uncensored Venice flash proposal on API contract drift")
    p_ap.add_argument("--model", default=DEFAULT_SELF_UPDATE_MODEL)
    p_ap.add_argument("--update-baseline", action="store_true")
    p_ap.add_argument("--notify", action="store_true", help="Notify Telegram ONLY when API version/routes/tools change")

    p_sr = sub.add_parser("sync-repo", help="Deterministically update tracked manifest, protocol reference, SKILL.md & SOUL.md for CI/CD")
    p_sr.add_argument("--force", action="store_true", help="Write tracked files even if only the commit hash changed")

    p_sm = sub.add_parser("summary", help="Show last recorded upstream sync summary")
    p_sm.add_argument("--card", action="store_true")

    args = parser.parse_args()
    try:
        with _sync_lock():
            if args.cmd == "check":
                return cmd_check(args)
            if args.cmd == "sync-docs":
                return cmd_sync_docs(args)
            if args.cmd == "apply":
                return cmd_apply(args)
            if args.cmd == "sync-repo":
                return cmd_sync_repo(args)
            if args.cmd == "summary":
                return cmd_summary(args)
        return 1
    except TransientUpstreamError as exc:
        print(json.dumps({"ok": True, "skipped": True, "transient_network_error": redact_secrets(str(exc))}, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": redact_secrets(str(exc))}, indent=2))
        return 2


if __name__ == "__main__":
    sys.exit(main())
