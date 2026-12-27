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


class _Gunzip:
    """Unpacks gzip as it arrives. A reply may be several gzip parts in a row (RFC 1952), with zero padding after them."""

    def __init__(self) -> None:
        self.z = zlib.decompressobj(wbits=31)
        self.started = False

    def feed(self, data: bytes, room: int) -> bytes:
        """The unpacked bytes, at most `room` of them. The caller gives up on a reply that fills the room."""
        out = bytearray()
        while data and len(out) < room:
            if self.z.eof:
                data = data.lstrip(b"\0")
                if not data:
                    break
                self.z = zlib.decompressobj(wbits=31)
            self.started = True
            out += self.z.decompress(data, room - len(out))
            data = self.z.unused_data
        return bytes(out)

    @property
    def cut_short(self) -> bool:
        return self.started and not self.z.eof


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
        unzip = _Gunzip() if "gzip" in encoding else None
        body, received = bytearray(), 0
        for chunk in resp.stream:
            received += len(chunk)
            if received > limit:
                raise BadReply(too_big)
            if unzip:
                try:
                    chunk = unzip.feed(chunk, limit + 1 - len(body))
                except zlib.error:
                    raise BadReply("reply has damaged compression") from None
            body += chunk
            if len(body) > limit:
                raise BadReply(too_big)
            if time.monotonic() > deadline:
                raise httpx.ReadTimeout("reply took too long")
        if unzip and unzip.cut_short:  # the checksum at the end never came
            raise BadReply("compressed reply was cut short")
    out = httpx.Response(resp.status_code, content=bytes(body), request=resp.request)
    out.headers = resp.headers  # set afterwards, or httpx would try to unpack the body again
    return out
