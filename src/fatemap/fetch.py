"""HTTP with a ceiling. Every reply comes from someone else's server, so none of them decides how much memory we use.

httpx reads a whole body into memory and unpacks it as it goes. Counting the unpacked bytes afterwards is too
late: one small packet can hold hundreds of megabytes, and stacked encodings ("gzip, gzip") multiply. So this
reads the raw bytes, unpacks one layer of gzip itself, and stops at the limit in the middle of a packet if need be.
"""

from __future__ import annotations

import time
import zlib
from typing import Any

import httpx

# For scale: getClusterNodes was 1.3 MB on 2026-12-22, the largest reply we ask for.
SMALL = 1_000_000
LARGE = 8_000_000  # parsed JSON can take 50 times its size in memory, so not much more than needed

# The timeout httpx applies is per read, so a server sending one byte now and then would never hit it.
SLOW_FACTOR = 4


class BadReply(httpx.HTTPError):
    """The reply breaks a limit or can't be unpacked. Asking again won't help."""


def fetch(http: httpx.Client, method: str, url: str, *, limit: int = SMALL, timeout: float,
          headers: dict[str, str] | None = None, **kw: Any) -> httpx.Response:
    """Like http.request(), but the body can't exceed `limit` bytes, before or after unpacking."""
    ask = httpx.Headers(headers or {})
    ask["accept-encoding"] = "gzip"  # the only one unpacked below
    deadline = time.monotonic() + timeout * SLOW_FACTOR
    too_big = f"reply is larger than {limit // 1_000_000} MB"
    with http.stream(method, url, headers=ask, timeout=timeout, **kw) as resp:
        encoding = resp.headers.get("content-encoding", "").strip().lower()
        if encoding not in ("", "identity", "gzip", "x-gzip"):
            raise BadReply("reply uses a compression we didn't ask for")
        unzip = zlib.decompressobj(wbits=31) if "gzip" in encoding else None
        body, received = bytearray(), 0
        for chunk in resp.stream:
            received += len(chunk)
            if received > limit:
                raise BadReply(too_big)
            if unzip:
                try:
                    chunk = unzip.decompress(chunk, limit + 1 - len(body))
                except zlib.error:
                    raise BadReply("reply has damaged compression") from None
            body += chunk
            if len(body) > limit:
                raise BadReply(too_big)
            if time.monotonic() > deadline:
                raise httpx.ReadTimeout("reply took too long")
    out = httpx.Response(resp.status_code, content=bytes(body), request=resp.request)
    out.headers = resp.headers  # set afterwards, or httpx would try to unpack the body again
    return out
