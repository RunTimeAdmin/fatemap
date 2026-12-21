"""Layer 1: which node(s) answer each endpoint?"""

from __future__ import annotations

import statistics
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

from .rpc import RpcClient, RpcResult

METHOD_NOT_FOUND = -32601
MAX_CONSECUTIVE_FAILURES = 3


@dataclass
class IdentitySample:
    identity: str | None
    latency_ms: float | None
    http_status: int | None
    error: str | None = None


@dataclass
class IdentityResult:
    status: str  # ok | unknown | no_identity_method
    samples_attempted: int
    samples_ok: int
    identities: list[dict] = field(default_factory=list)
    errors: list[dict] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)


def _err_record(r: RpcResult) -> dict:
    return {"http_status": r.http_status, "code": r.error_code, "message": r.error_message}


def sample_identity(
    client: RpcClient,
    samples: int,
    interval_ms: int,
    sleep: Callable[[float], None] = time.sleep,
    after_sample: Callable[[int], None] = lambda i: None,
) -> IdentityResult:
    taken: list[IdentitySample] = []
    errors: list[dict] = []
    headers: dict[str, str] = {}
    consecutive_fail = 0
    method_missing = False

    for i in range(samples):
        if i and interval_ms:
            sleep(interval_ms / 1000)
        r = client.call("getIdentity")  # no params: the safe form
        identity = r.result.get("identity") if r.ok and isinstance(r.result, dict) else None
        if identity and isinstance(identity, str):
            consecutive_fail = 0
            taken.append(IdentitySample(identity, r.latency_ms, r.http_status))
            if not headers:
                headers = dict(r.headers)
            after_sample(i)
            continue
        consecutive_fail += 1
        if not headers and r.headers:
            headers = dict(r.headers)
        rec = _err_record(r)
        if rec not in errors:
            errors.append(rec)
        taken.append(IdentitySample(None, r.latency_ms, r.http_status, r.error_message))
        if r.error_code == METHOD_NOT_FOUND:
            method_missing = True
            break
        if consecutive_fail >= MAX_CONSECUTIVE_FAILURES:
            break

    ok = [s for s in taken if s.identity]
    counts = Counter(s.identity for s in ok)
    lat: dict[str, list[float]] = defaultdict(list)
    for s in ok:
        if s.latency_ms is not None:
            lat[s.identity].append(s.latency_ms)

    identities = [
        {
            "identity": ident,
            "count": n,
            "share": n / len(ok),
            "median_latency_ms": round(statistics.median(lat[ident]), 1) if lat[ident] else None,
        }
        for ident, n in counts.most_common()
    ]

    if ok:
        status = "ok"
    elif method_missing:
        status = "no_identity_method"
    else:
        status = "unknown"
    return IdentityResult(
        status=status,
        samples_attempted=len(taken),
        samples_ok=len(ok),
        identities=identities,
        errors=errors,
        headers=headers,
    )
