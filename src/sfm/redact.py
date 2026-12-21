"""Redaction for logs, JSON snapshots and reports.

Two layers, on purpose:
1. Structural: URLs lose path, query and userinfo; sensitive headers lose values.
2. Scrub: every known secret string (from the config) is replaced wherever it
   appears, including inside error bodies that a provider echoed back.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

MASK = "***"

SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-token",
    "x-auth-token",
    "cookie",
    "set-cookie",
}

# Generic patterns that look like keys, used as a last line of defence.
_QUERY_KEY_RE = re.compile(r"(?i)((?:api[-_]?key|token|key|secret|auth)=)[^&\s\"']+")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")


def redact_url(url: str) -> str:
    """Keep scheme://host[:port]; mask everything that might hold a key."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return MASK
    if not parts.scheme or not parts.hostname:
        return MASK
    host = parts.hostname
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    netloc = host + (f":{parts.port}" if parts.port else "")
    if parts.username or parts.password:
        netloc = f"{MASK}@{netloc}"
    path = "/" if parts.path in ("", "/") else f"/{MASK}"
    out = f"{parts.scheme}://{netloc}{path}"
    if parts.query:
        out += f"?{MASK}"
    if parts.fragment:
        out += f"#{MASK}"
    return out


class Redactor:
    def __init__(self, secrets: list[str] | None = None, extra_headers: list[str] | None = None, enabled: bool = True):
        self.enabled = enabled
        self.secrets = sorted({s for s in (secrets or []) if s}, key=len, reverse=True)
        self.sensitive_headers = SENSITIVE_HEADERS | {h.lower() for h in (extra_headers or [])}

    def text(self, value: str) -> str:
        if not self.enabled or not isinstance(value, str):
            return value
        for s in self.secrets:
            if s in value:
                value = value.replace(s, MASK)
        value = _QUERY_KEY_RE.sub(lambda m: m.group(1) + MASK, value)
        value = _BEARER_RE.sub(lambda m: m.group(1) + MASK, value)
        return value

    def headers(self, headers: dict[str, str]) -> dict[str, str]:
        out = {}
        for k, v in headers.items():
            if self.enabled and k.lower() in self.sensitive_headers:
                out[k] = MASK
            else:
                out[k] = self.text(v)
        return out

    def url(self, url: str) -> str:
        return redact_url(url) if self.enabled else url

    def deep(self, obj: Any) -> Any:
        """Scrub every string in a JSON-like structure."""
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.deep(x) for x in obj]
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                if self.enabled and isinstance(k, str) and k.lower() in self.sensitive_headers:
                    out[k] = MASK
                else:
                    out[self.text(k) if isinstance(k, str) else k] = self.deep(v)
            return out
        return obj

    def assert_clean(self, rendered: str) -> None:
        """Fail closed: refuse to emit output that still contains a secret."""
        if not self.enabled:
            return
        for s in self.secrets:
            if len(s) >= 4 and s in rendered:
                raise RuntimeError("redaction failure: a configured secret survived into output")

    def dumps(self, obj: Any, **kw: Any) -> str:
        rendered = json.dumps(self.deep(obj), **kw)
        self.assert_clean(rendered)
        return rendered
