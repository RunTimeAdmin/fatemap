"""Minimal read-only JSON-RPC client.

Rules learned from the live probe on 2026-12-21:
- Never send "params": {}. The official endpoint and Pocket answer -32602.
  Omit params, or send a list.
- Back off on 429 and stop after 3 tries.
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from typing import Any

import httpx

from .config import Endpoint
from .fetch import LARGE, SMALL, BadReply, fetch
from .redact import map_strings, one_line

# What a Solana client may send. Each chain adapter has its own list.
ALLOWED_METHODS = {
    "getIdentity",
    "getVersion",
    "getSlot",
    "getClusterNodes",
    "getVoteAccounts",
    "minimumLedgerSlot",
}

BIG_REPLIES = {"getClusterNodes", "getVoteAccounts"}

RETRY_STATUSES = {429, 502, 503, 504}


def uint(value: Any) -> int | None:
    """value if it's a whole number a Solana node could send (u64), else None. JSON `true` is not 1."""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2**64 else None


@dataclass
class RpcResult:
    ok: bool
    result: Any = None
    http_status: int | None = None
    error_code: int | None = None
    error_message: str | None = None
    latency_ms: float | None = None
    headers: dict[str, str] = field(default_factory=dict)
    attempts: int = 1


def build_payload(method: str, params: list[Any] | None, req_id: int,
                  allowed: Collection[str] = ALLOWED_METHODS) -> dict[str, Any]:
    if method not in allowed:
        raise ValueError(f"method {method!r} is not on the read-only allow list")
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        if not isinstance(params, list):
            # dict params broke real endpoints; refuse rather than guess.
            raise TypeError("params must be a list or None, never a dict")
        payload["params"] = params
    return payload


class RpcClient:
    def __init__(
        self,
        endpoint: Endpoint,
        http: httpx.Client,
        timeout_s: float = 15.0,
        max_attempts: int = 3,
        backoff_base_s: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
        budget: RequestBudget | None = None,
        scrub: Callable[[str], str] = lambda s: s,
        methods: Collection[str] = ALLOWED_METHODS,
    ):
        self.endpoint = endpoint
        self.http = http
        self.timeout_s = timeout_s
        self.max_attempts = max_attempts
        self.backoff_base_s = backoff_base_s
        self.sleep = sleep
        self.budget = budget
        self.scrub = scrub  # removes secrets; must run before any truncation, or half a key survives
        self.methods = methods
        self._id = 0

    def call(self, method: str, params: list[Any] | None = None) -> RpcResult:
        self._id += 1
        return self._send(build_payload(method, params, self._id, self.methods), 1)

    def call_batch(self, methods: list[str]) -> RpcResult:
        """One HTTP request, several calls. result is a list in the order asked; a call that failed is None."""
        first = self._id + 1
        self._id += len(methods)
        r = self._send([build_payload(m, None, first + n, self.methods) for n, m in enumerate(methods)], len(methods))
        if r.ok:
            by_id = {x["id"]: x.get("result") for x in r.result if isinstance(x, dict) and uint(x.get("id"))}
            r.result = [by_id.get(first + n) for n in range(len(methods))]
        return r

    def _send(self, payload: Any, calls: int) -> RpcResult:
        last = RpcResult(ok=False, error_message="no attempt made")
        limit = LARGE if isinstance(payload, dict) and payload["method"] in BIG_REPLIES else SMALL
        for attempt in range(1, self.max_attempts + 1):
            if self.budget:
                self.budget.count(self.endpoint.name, calls)  # providers bill a batch per call
            # A load balancer's sticky cookie would pin every sample to one node.
            self.http.cookies.clear()
            t0 = time.perf_counter()
            try:
                resp = fetch(
                    self.http, "POST",
                    self.endpoint.url,
                    json=payload,
                    headers={"content-type": "application/json", **self.endpoint.headers},
                    timeout=self.timeout_s,
                    limit=limit,
                )
            except BadReply as exc:
                return RpcResult(ok=False, error_message=str(exc),
                                 latency_ms=(time.perf_counter() - t0) * 1000, attempts=attempt)
            except httpx.HTTPError as exc:
                last = RpcResult(
                    ok=False,
                    error_message=f"transport error: {type(exc).__name__}",
                    latency_ms=(time.perf_counter() - t0) * 1000,
                    attempts=attempt,
                )
                if attempt < self.max_attempts:
                    self.sleep(self.backoff_base_s * 2 ** (attempt - 1))
                continue
            latency = (time.perf_counter() - t0) * 1000
            headers = {k.lower(): self._clean(v) for k, v in resp.headers.items()}
            last = _parse(resp, latency, headers, attempt, self._clean, batch=isinstance(payload, list))
            if resp.status_code in RETRY_STATUSES and attempt < self.max_attempts:
                retry_after = _retry_after(resp.headers.get("retry-after"))
                self.sleep(retry_after if retry_after is not None else self.backoff_base_s * 2 ** (attempt - 1))
                continue
            return last
        return last

    def _clean(self, text: str) -> str:
        return one_line(self.scrub(text))


def _retry_after(value: str | None) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        return None
    return min(max(seconds, 0.0), 30.0) if not math.isnan(seconds) else None


def _parse(resp: httpx.Response, latency: float, headers: dict[str, str], attempt: int,
           clean: Callable[[str], str] = lambda s: s, batch: bool = False) -> RpcResult:
    try:
        body = map_strings(resp.json(), clean)
    except (ValueError, RecursionError):
        body = None
    if isinstance(body, dict) and "error" in body and body["error"]:
        err = body["error"]
        code = err.get("code") if isinstance(err, dict) else None
        message = err.get("message") if isinstance(err, dict) else err
        if not isinstance(message, str):
            message = json.dumps(message if message is not None else err)
        return RpcResult(
            ok=False,
            http_status=resp.status_code,
            error_code=code if isinstance(code, int) and not isinstance(code, bool) else None,
            error_message=clean(message)[:300],
            latency_ms=latency,
            headers=headers,
            attempts=attempt,
        )
    if batch and isinstance(body, list) and resp.status_code == 200:
        return RpcResult(ok=True, result=body, http_status=200, latency_ms=latency, headers=headers, attempts=attempt)
    if batch or resp.status_code != 200 or not isinstance(body, dict) or "result" not in body:
        return RpcResult(
            ok=False,
            http_status=resp.status_code,
            error_message=clean(resp.text)[:300] or f"HTTP {resp.status_code}",
            latency_ms=latency,
            headers=headers,
            attempts=attempt,
        )
    return RpcResult(
        ok=True,
        result=body["result"],
        http_status=resp.status_code,
        latency_ms=latency,
        headers=headers,
        attempts=attempt,
    )


class RequestBudget:
    """Counts requests per endpoint so the report can show the probe's footprint."""

    def __init__(self) -> None:
        self.by_endpoint: dict[str, int] = {}

    def count(self, name: str, calls: int = 1) -> None:
        self.by_endpoint[name] = self.by_endpoint.get(name, 0) + calls

    @property
    def total(self) -> int:
        return sum(self.by_endpoint.values())
