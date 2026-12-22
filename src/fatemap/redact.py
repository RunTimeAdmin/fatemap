"""Redaction for logs, JSON snapshots and reports.

Two layers, on purpose:
1. Structural: URLs lose path, query and userinfo; sensitive headers lose values.
2. Scrub: every known secret string (from the config) is replaced wherever it
   appears, including inside error bodies that a provider echoed back.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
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


# Text from providers and lookup services ends up in terminals and reports. Line breaks could forge a
# finding or a heading, escape sequences could drive the terminal, and bidi marks could reorder what's shown.
_CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+")
# What starts a link, an image or raw HTML in Markdown. Plain [LABEL] brackets are harmless and stay readable.
_MD_RE = re.compile(r"\\|<|\](?=\()")
_MD_UNESCAPE_RE = re.compile(r"\\([\\<\]])")


def one_line(text: str) -> str:
    return _CONTROL_RE.sub(" ", text)


def map_strings(obj: Any, fn: Callable[[str], str]) -> Any:
    """Apply fn to every string value in a JSON-like structure. Keys stay as they are."""
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [map_strings(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: map_strings(v, fn) for k, v in obj.items()}
    return obj


def md_escape(text: str) -> str:
    return _MD_RE.sub(lambda m: "\\" + m.group(0), text)


def md_unescape(text: str) -> str:
    return _MD_UNESCAPE_RE.sub(r"\1", text)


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
    MIN_LEN = 4

    def __init__(self, secrets: list[str] | None = None, extra_headers: list[str] | None = None, enabled: bool = True):
        self.enabled = enabled
        # Shorter values match ordinary text: a header value of "1" used to turn the schema into "v***".
        self.secrets = sorted({s for s in (secrets or []) if len(s) >= self.MIN_LEN}, key=len, reverse=True)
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

    def _forms(self, secret: str) -> set[str]:
        """Every way a secret can appear in our outputs: raw, JSON-escaped, HTML-escaped, Markdown-escaped."""
        return {
            secret,
            json.dumps(secret)[1:-1],                      # \" \\ \uXXXX escapes (ensure_ascii)
            json.dumps(secret, ensure_ascii=False)[1:-1],  # \" \\ escapes, raw non-ASCII
            html.escape(secret),                           # &amp; &lt; &quot; in HTML reports
            md_escape(secret),                             # \\ \< \] in Markdown reports
            md_escape(secret).replace("|", "\\|"),         # the same, in a table cell
        }

    def assert_clean(self, rendered: str) -> None:
        """Fail closed: refuse to emit output that still contains a secret, in any encoded form."""
        if not self.enabled:
            return
        for s in self.secrets:
            if any(f in rendered for f in self._forms(s)):
                raise RuntimeError("redaction failure: a configured secret survived into output")

    def _assert_clean_obj(self, obj: Any) -> None:
        """Check the structure itself, before any encoding can disguise a secret."""
        if isinstance(obj, str):
            self.assert_clean(obj)
        elif isinstance(obj, list):
            for x in obj:
                self._assert_clean_obj(x)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                self._assert_clean_obj(k)
                self._assert_clean_obj(v)

    def dumps(self, obj: Any, **kw: Any) -> str:
        clean = self.deep(obj)
        self._assert_clean_obj(clean)
        rendered = json.dumps(clean, **kw)
        self.assert_clean(rendered)
        return rendered
