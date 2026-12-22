"""Layer 4: weaker signals for endpoints we can't see behind. Everything here is INFERRED."""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Callable, Collection

from .rpc import RpcClient, uint

# Headers whose names suggest the operator is telling us where the backend is.
CLUE_HEADER_RE = re.compile(r"(region|datacenter|data-center|\bdc\b|-dc$|node|pop|backend|colo|server-id|location)", re.I)
# CDN edge headers describe the edge, not the origin: never treat as origin clues.
EDGE_HEADERS = {"cf-ray", "x-served-by", "x-cache", "x-amz-cf-pop", "x-amz-cf-id", "x-azure-ref"}


def header_clues(headers: dict[str, str], private: Collection[str] = ()) -> list[dict[str, str]]:
    """private: header names whose values must not be shown, so they can't serve as clues either."""
    clues = []
    for k, v in headers.items():
        kl = k.lower()
        if kl in EDGE_HEADERS or kl in private:
            continue
        if kl.startswith("x-") and CLUE_HEADER_RE.search(kl):
            clues.append({"header": kl, "value": str(v)[:80]})
        elif kl in ("fly-region", "x-vercel-id"):
            clues.append({"header": kl, "value": str(v)[:80]})
    return clues


def sample_versions(
    client: RpcClient, samples: int, interval_ms: int, sleep: Callable[[float], None] = time.sleep
) -> list[dict]:
    counts: Counter[tuple[str | None, int | None]] = Counter()
    for i in range(samples):
        if i and interval_ms:
            sleep(interval_ms / 1000)
        r = client.call("getVersion")
        if not r.ok or not isinstance(r.result, dict):
            if r.http_status in (401, 403, 429) or r.error_code == -32601:
                break
            continue
        core, fs = r.result.get("solana-core"), r.result.get("feature-set")
        # Real versions are short, like "4.5.1". Whatever else a provider sends is cut down before it's quoted.
        counts[(core[:40] if isinstance(core, str) else None, uint(fs))] += 1
    return [
        {"solana-core": core, "feature-set": fs, "count": n}
        for (core, fs), n in counts.most_common()
    ]


def get_slot(client: RpcClient) -> int | None:
    r = client.call("getSlot")
    return uint(r.result) if r.ok else None
