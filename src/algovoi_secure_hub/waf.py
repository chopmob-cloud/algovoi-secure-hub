# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi Secure Hub — WAF (Web Application Firewall) middleware.

Stateless request inspection that runs after the Edge layer and before the
authentication gate. Scans:

  * URL path and query string (every request)
  * JSON / text request body (every method, up to AHUB_WAF_MAX_BODY; non-identity Content-Encoding refused)
  * A2A JSON-RPC envelopes through the full algovoi-waf contract (opt-in,
    AHUB_WAF_A2A=1): NFKC-folded injection screening, indirect carriers,
    dict-key walk, method allowlist, schema and payment binding

Rule catalogue:
  sqli-*   SQL injection (UNION SELECT, stacked queries, Boolean probes)
  xss-*    Cross-site scripting (script tags, event handlers, javascript: URIs)
  cmdi-*   OS command injection (shell metacharacters, command substitution)
  pt-*     Path traversal (.. sequences, percent-encoded variants)
  ssrf-*   SSRF helpers (cloud metadata endpoints, loopback in body)
  pi-*     Prompt injection (ignore-prior-instructions, [SYSTEM] tags, LLM jailbreaks)

Enable with AHUB_WAF_ENABLED=1.  The WAF is disabled by default so existing
deployments are unaffected.  AHUB_WAF_A2A=1 additionally deep-gates A2A
JSON-RPC bodies with algovoi_waf.gate_message; it requires the algovoi-waf
package (extra: algovoi-secure-hub[a2a]) and refuses to load without it.

Stats are exposed via the admin-gated GET /v1/waf/stats endpoint in service.py.
"""
from __future__ import annotations

import json
import os
import re
from collections import defaultdict
from typing import Any

WAF_ENABLED: bool = os.environ.get("AHUB_WAF_ENABLED", "").strip().lower() not in (
    "", "0", "false", "no"
)
_MAX_BODY: int = int(os.environ.get("AHUB_WAF_MAX_BODY", str(1 * 1024 * 1024)))
if not (1 <= _MAX_BODY <= 64 * 1024 * 1024):
    raise RuntimeError(
        f"AHUB_WAF_MAX_BODY must be between 1 and {64 * 1024 * 1024} bytes (64 MiB)"
    )

# ── A2A deep gate (optional algovoi-waf integration) ──────────────────────────
# A2A JSON-RPC envelopes get the full algovoi_waf.gate_message contract on top
# of the raw catalogue above: NFKC-folded injection screening, indirect
# carriers (tool results, descriptions), dict-key walk, method allowlist,
# schema and payment binding.  Opt-in, disabled by default.
_A2A_ENABLED: bool = os.environ.get("AHUB_WAF_A2A", "").strip().lower() not in (
    "", "0", "false", "no"
)
_A2A_MOD: Any = None


def _a2a_module() -> Any:
    """Lazy-load algovoi_waf; fail closed when the flag is set without it."""
    global _A2A_MOD
    if _A2A_MOD is None:
        try:
            import algovoi_waf
        except ImportError as exc:
            raise RuntimeError(
                "AHUB_WAF_A2A=1 requires the algovoi-waf package; "
                "install algovoi-secure-hub[a2a]"
            ) from exc
        _A2A_MOD = algovoi_waf
    return _A2A_MOD


if _A2A_ENABLED and not WAF_ENABLED:
    raise RuntimeError("AHUB_WAF_A2A=1 requires AHUB_WAF_ENABLED=1")
if _A2A_ENABLED:
    _a2a_module()


def _presents_rpc(d: Any) -> bool:
    # Maximal fail-closed trigger: any dict carrying a 'jsonrpc', 'params'
    # or 'method' member, or a dict-valued 'message' member (the A2A REST
    # binding), presents. The hub's own bodies carry none of these fields
    # (grep over service.py: zero hits for each), so there is no false
    # positive surface on current hub routes. The flag is opt-in and the
    # README documents that any presenting body is held to the allowlist.
    return isinstance(d, dict) and (
        "jsonrpc" in d or "params" in d or "method" in d
        or isinstance(d.get("message"), dict))


def _a2a_screen(body_bytes: bytes) -> tuple[str, str] | None:
    """Deep-gate an A2A JSON-RPC body.  Returns (reject_code, detail) or None.

    Detection is content-sniffed, not Content-Type-scoped: with the flag on,
    every bounded request body (any method) is parsed.  Any dict with a 'jsonrpc',
    'params' or 'method' member, or a dict-valued 'message' member (the A2A
    REST binding), is gated; a batch array is
    gated when any member so presents, and every member is then checked
    (a non-object member is REJECT_SCHEMA).  A JSON-shaped body (leading
    '{' or '[' after whitespace and a UTF-8 BOM) that fails to parse is
    REJECT_SCHEMA, so no downstream parser can be more lenient than the
    gate.  Other bodies (the hub's own API shapes, forms, text) pass to
    the raw catalogue alone.
    """
    try:
        body = json.loads(body_bytes)
    except (ValueError, RecursionError):
        stripped = body_bytes.lstrip(b"\xef\xbb\xbf \t\r\n\x0b\x0c")
        if stripped[:1] in (b"{", b"[") or body_bytes[:2] in (
                b"\xff\xfe", b"\xfe\xff") or body_bytes[:4] == b"\x00\x00\xfe\xff":
            return "REJECT_SCHEMA", "JSON-shaped body failed to parse"
        return None
    envelopes: list[Any]
    if isinstance(body, dict):
        if not _presents_rpc(body):
            return None
        envelopes = [body]
    elif isinstance(body, list):
        if not any(_presents_rpc(m) for m in body):
            return None
        envelopes = body
    else:
        return None
    try:
        mod = _a2a_module()
    except Exception:  # fail closed and counted, never an uncounted 500
        return "REJECT_SCHEMA", "A2A guard unavailable"
    for message in envelopes:
        if not isinstance(message, dict):
            return "REJECT_SCHEMA", "batch member is not a JSON object"
        try:
            mod.gate_message(message, mod.DEFAULT_PROFILE)
        except mod.FirewallError as exc:
            return exc.code, exc.detail
        except Exception:  # fail closed and counted, never an uncounted 500
            return "REJECT_SCHEMA", "A2A guard raised an unexpected error"
    return None

# ── Pattern catalogue ─────────────────────────────────────────────────────────
# Each entry: (rule_id, description, compiled_pattern)
_RULES: list[tuple[str, str, re.Pattern]] = []


def _r(rule_id: str, desc: str, pattern: str) -> None:
    _RULES.append((rule_id, desc, re.compile(pattern, re.IGNORECASE | re.DOTALL)))


# SQL injection
_r("sqli-01", "UNION SELECT probe", r"union\s+(?:all\s+)?select\b")
_r("sqli-02", "SQL comment + DML keyword", r"(?:--|#|/\*|\*/)\s*(?:select|insert|update|delete|drop|truncate|alter|create)\b")
_r("sqli-03", "Stacked query semicolon", r";\s*(?:select|insert|update|delete|drop|truncate|alter|create)\b")
_r("sqli-04", "Boolean injection literals", r"\b(?:1\s*=\s*1|'[^']{0,20}'\s*or\s+'[^']{0,20}'\s*=\s*'[^']{0,20}'|or\s+1\s*=\s*1)\b")

# XSS
_r("xss-01", "Script tag", r"<\s*script\b")
_r("xss-02", "Inline JS event handler", r"\bon(?:load|error|click|mouseover|focus|blur|input|change|submit)\s*=")
_r("xss-03", "javascript: URI scheme", r"javascript\s*:")
_r("xss-04", "data: text/html URI", r"data\s*:\s*text/html")

# Command injection
_r("cmdi-01", "Shell pipe/chain + known binary", r"(?:;|\|{1,2}|&&)\s*(?:cat|ls|id|pwd|whoami|wget|curl|bash|sh|python3?|perl|nc|ncat)\b")
_r("cmdi-02", "Backtick command substitution", r"`[^`]{1,200}`")
_r("cmdi-03", "$(…) command substitution", r"\$\([^)]{1,200}\)")

# Path traversal
_r("pt-01", "Directory traversal (../ or backslash)", r"(?:\.\./|\.\.\\)+")
_r("pt-02", "Percent-encoded traversal", r"%2e%2e[%/\\]")

# SSRF (supplement schema-level guard in schemas.py / service.py)
_r("ssrf-01", "Cloud metadata IP / hostname", r"169\.254\.169\.254|fd00:ec2::254|metadata\.google")
_r("ssrf-02", "Loopback URL in request body", r'"(?:https?://(?:localhost|127\.0\.0\.1|::1))[:/"]')

# Prompt injection
_r("pi-01", "ignore-prior-instructions pattern", r"ignore\s+(?:all\s+)?(?:prior|previous|above)\s+instructions?")
_r("pi-02", "[SYSTEM] tag injection", r"\[SYSTEM\]")
_r("pi-03", "XML instruction tag injection", r"<(?:instruction|system|prompt|context)\b")
_r("pi-04", "LLM jailbreak phrases", r"(?:\bdan\b|do\s+anything\s+now|disregard\s+your\s+guidelines?|you\s+are\s+now\s+(?:a\s+)?(?:evil|unrestricted|jailbroken))\b")

# ── Stats ─────────────────────────────────────────────────────────────────────
_STATS: dict[str, int] = defaultdict(int)


def waf_stats() -> dict[str, Any]:
    """Return WAF state snapshot for GET /v1/waf/stats."""
    return {
        "enabled": WAF_ENABLED,
        "rule_count": len(_RULES),
        "max_body_bytes": _MAX_BODY,
        "rules": [{"id": rid, "desc": desc} for rid, desc, _ in _RULES],
        "counters": dict(_STATS),
        "a2a_enabled": _A2A_ENABLED,
        "a2a_available": _A2A_MOD is not None,
        "a2a_profile_ref": _a2a_profile_ref(),
    }


def _a2a_profile_ref() -> str | None:
    if _A2A_MOD is None:
        return None
    try:
        return _A2A_MOD.profile_ref()
    except Exception:  # stats must never 500 on a guard-side failure
        return "unknown"


def _first_hit(text: str) -> tuple[str, str] | None:
    """Return (rule_id, description) for the first pattern match, or None."""
    for rule_id, desc, pattern in _RULES:
        if pattern.search(text):
            return rule_id, desc
    return None


def _decode_body(body_bytes: bytes) -> str:
    """Decode a request body for the raw catalogue, detecting the encoding the
    way json.loads does (BOM first, then the RFC 4627 null-byte pattern).  A
    UTF-16/32 body must not evade the catalogue by being mangled through a
    utf-8 replace decode."""
    b = body_bytes
    if b.startswith(b"\xef\xbb\xbf"):
        return b.decode("utf-8-sig", errors="replace")
    if b.startswith(b"\xff\xfe\x00\x00"):
        return b.decode("utf-32-le", errors="replace")
    if b.startswith(b"\x00\x00\xfe\xff"):
        return b.decode("utf-32-be", errors="replace")
    if b.startswith(b"\xff\xfe"):
        return b.decode("utf-16-le", errors="replace")
    if b.startswith(b"\xfe\xff"):
        return b.decode("utf-16-be", errors="replace")
    if len(b) >= 4:
        n0, n1, n2, n3 = b[0], b[1], b[2], b[3]
        if n0 == 0 and n1 == 0 and n2 == 0 and n3 != 0:
            return b.decode("utf-32-be", errors="replace")
        if n0 != 0 and n1 == 0 and n2 == 0 and n3 == 0:
            return b.decode("utf-32-le", errors="replace")
        if n0 == 0 and n1 != 0 and n2 == 0 and n3 != 0:
            return b.decode("utf-16-be", errors="replace")
        if n0 != 0 and n1 == 0 and n2 != 0 and n3 == 0:
            return b.decode("utf-16-le", errors="replace")
    return b.decode("utf-8", errors="replace")


async def waf_middleware(request, call_next):
    """ASGI middleware: scan path+query then (optionally) body for attack signatures."""
    if not WAF_ENABLED:
        return await call_next(request)

    # 1. Path and query — always inspected, zero extra I/O
    target = request.url.path
    if request.url.query:
        target = target + "?" + request.url.query

    hit = _first_hit(target)
    if hit:
        _STATS["blocked_path"] += 1
        _STATS[f"rule_{hit[0]}"] += 1
        from starlette.responses import Response
        return Response(status_code=400, content="request blocked by WAF")

    # 2. Request body — scanned for EVERY method (a GET or DELETE can carry
    #    a body), bounded to _MAX_BODY.  The cap is enforced mid-read: chunked
    #    bodies without Content-Length must not buffer past the bound.
    #    Non-identity Content-Encoding is refused fail-closed: the catalogue
    #    cannot see through compression, so a compressed body must not bypass it.
    ce = request.headers.get("content-encoding", "").strip().lower()
    if ce and ce != "identity":
        _STATS["blocked_encoding"] += 1
        from starlette.responses import Response
        return Response(status_code=400, content="request blocked by WAF (unsupported Content-Encoding)")
    ct = request.headers.get("content-type", "").lower()
    raw_scannable = ("application/json" in ct or ct.startswith("text/")
                     or "application/x-www-form-urlencoded" in ct
                     or "multipart/form-data" in ct)
    if raw_scannable or _A2A_ENABLED:
        # Bounded streaming read: the cap is enforced during the read, so
        # an oversized body (including chunked, without Content-Length)
        # cannot exhaust memory before the 413.
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > _MAX_BODY:
                _STATS["blocked_oversized"] += 1
                from starlette.responses import Response
                return Response(status_code=413, content="request body exceeds WAF limit")
            chunks.append(chunk)
        body_bytes = b"".join(chunks)
        request._body = body_bytes  # downstream handlers re-read via body()
        if raw_scannable:
            body_text = _decode_body(body_bytes)
            hit = _first_hit(body_text)
            if hit:
                _STATS["blocked_body"] += 1
                _STATS[f"rule_{hit[0]}"] += 1
                from starlette.responses import Response
                return Response(status_code=400, content="request blocked by WAF")

        # 3. A2A deep gate — content-sniffed, any bounded body when enabled
        if _A2A_ENABLED:
            verdict = _a2a_screen(body_bytes)
            if verdict is not None:
                _STATS["blocked_a2a"] += 1
                _STATS[f"a2a_{verdict[0]}"] += 1
                from starlette.responses import Response
                return Response(status_code=400,
                                content=f"request blocked by WAF ({verdict[0]})")

    _STATS["allowed"] += 1
    return await call_next(request)
