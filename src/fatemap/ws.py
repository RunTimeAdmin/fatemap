"""The optional websocket check: open one connection, ask one thing, close it.

It answers "does this websocket work, how long does it take, and whose network answers it". It's one connection
from one place, so the latency is a reading, not a benchmark. Nothing here stays subscribed.

Solana's websocket has no getSlot: on 2026-12-28 the official endpoint answered "Method not found". So Solana gets
slotSubscribe, one notification and slotUnsubscribe. EVM endpoints take ordinary calls.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from .evm import quantity
from .redact import map_strings, one_line
from .rpc import uint

MAX_SIZE = 100_000   # bytes in one message; the ones we want are about 200
MAX_MESSAGES = 20    # other people's notifications to skip before giving up
ATTEMPTS = 2         # one dropped connection isn't news

# websockets logs tracebacks and headers. Both can hold a key, so its log goes nowhere.
_SILENT = logging.getLogger("fatemap.ws")
_SILENT.addHandler(logging.NullHandler())
_SILENT.propagate = False
_SILENT.setLevel(logging.CRITICAL)

READS = {"solana": "slotSubscribe", "evm": "eth_blockNumber"}


class WsUnavailable(ValueError):
    """The websockets package isn't installed."""


class _Redirected(Exception):
    pass


def _connect(url: str, **kw: Any) -> Any:
    from websockets.exceptions import InvalidStatus
    from websockets.sync.client import ClientConnection, connect

    class NoRedirects(ClientConnection):
        """The library follows redirects, and would carry a key in a header like X-Api-Key to wherever they point."""

        def handshake(self, *a: Any, **k: Any) -> None:
            try:
                super().handshake(*a, **k)
            except InvalidStatus as exc:
                if 300 <= exc.response.status_code < 400:
                    raise _Redirected(f"redirected (HTTP {exc.response.status_code}), which isn't followed") from None
                raise

    return connect(url, create_connection=NoRedirects, **kw)


def require_websockets() -> None:
    try:
        import websockets.sync.client  # noqa: F401
    except ImportError:
        raise WsUnavailable("ws_url needs one more package. Install it with: pip install 'fatemap[ws]'") from None


def _proxied(url: str) -> bool:
    """Through a proxy, the address at the other end of the socket is the proxy's."""
    parts = urlsplit(url)
    proxies = urllib.request.getproxies()
    keys = ("https", "socks", "all") if parts.scheme == "wss" else ("http", "https", "socks", "all")
    return any(proxies.get(k) for k in keys) and not urllib.request.proxy_bypass(parts.hostname or "")


def _peer(conn: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(conn.remote_address[0]).partition("%")[0]))
    except (AttributeError, IndexError, TypeError, ValueError, OSError):
        return None


class _ReadError(Exception):
    """The socket opened, but the read got no usable answer. The text is ours or already cleaned."""


def _answer(conn: Any, want: Callable[[dict], bool], deadline: float, clean: Callable[[str], str]) -> dict:
    for _ in range(MAX_MESSAGES):
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            msg = map_strings(json.loads(conn.recv(timeout=left)), clean)
        except (ValueError, RecursionError):
            raise _ReadError("answered something that isn't JSON") from None
        if isinstance(msg, dict) and want(msg):
            if msg.get("error"):
                err = msg["error"]
                raise _ReadError(str(err.get("message") if isinstance(err, dict) else err)[:300])
            return msg
    raise _ReadError("no answer in time")


def _read(conn: Any, family: str, timeout: float, clean: Callable[[str], str]) -> tuple[float, int]:
    """(ms until the answer, block or slot height)."""
    def send(req_id: int, method: str, params: list | None = None) -> None:
        conn.send(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, **({"params": params} if params else {})}))

    deadline = time.monotonic() + timeout
    t0 = time.perf_counter()
    send(1, READS[family])
    msg = _answer(conn, lambda m: m.get("id") == 1, deadline, clean)
    ms = (time.perf_counter() - t0) * 1000
    if family == "evm":
        height = quantity(msg.get("result"))
    else:
        sub = uint(msg.get("result"))
        if sub is None:
            raise _ReadError("slotSubscribe returned no subscription")
        note = _answer(conn, lambda m: m.get("method") == "slotNotification", deadline, clean)
        params = note.get("params")
        result = params.get("result") if isinstance(params, dict) else None
        height = uint(result.get("slot")) if isinstance(result, dict) else None
        send(2, "slotUnsubscribe", [sub])
    if height is None:
        raise _ReadError("the answer held no block or slot number")
    return ms, height


def _why(exc: Exception) -> str:
    """Type and status only: these exceptions can quote the URL or the headers, and so the key."""
    if isinstance(exc, _Redirected):
        return str(exc)
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(status, int):
        return f"handshake refused: HTTP {status}"
    return "timed out" if isinstance(exc, TimeoutError) else f"connection failed: {type(exc).__name__}"


def probe_ws(url: str, headers: dict[str, str], family: str, timeout: float, user_agent: str,
             clean: Callable[[str], str] = one_line, connect: Callable[..., Any] = _connect,
             sleep: Callable[[float], None] = time.sleep, count: Callable[[int], None] = lambda n: None) -> dict[str, Any]:
    """status: ok | no_read (it opened, but the read failed) | failed (it didn't open)."""
    out: dict[str, Any] = {}
    agent = next((v for k, v in headers.items() if k.lower() == "user-agent"), user_agent)
    rest = [(k, v) for k, v in headers.items() if k.lower() != "user-agent"]
    for attempt in range(ATTEMPTS):
        if attempt:
            sleep(1)
        out = {"status": "failed", "method": READS[family], "handshake_ms": None, "read_ms": None, "height": None,
               "responder_ip": None, "error": None}
        t0 = time.perf_counter()
        try:
            with connect(url, additional_headers=rest, user_agent_header=agent, open_timeout=timeout,
                         close_timeout=2, ping_interval=None, max_size=MAX_SIZE, compression=None, logger=_SILENT) as conn:
                out["handshake_ms"] = round((time.perf_counter() - t0) * 1000, 1)
                out["status"] = "no_read"
                out["responder_ip"] = None if _proxied(url) else _peer(conn)
                count(1)
                ms, out["height"] = _read(conn, family, timeout, clean)
                out["read_ms"] = round(ms, 1)
                out["status"] = "ok"
        except _ReadError as exc:
            out["error"] = clean(str(exc))
        except Exception as exc:  # whatever goes wrong here is a result, not a reason to end the run
            if out["status"] != "ok":  # a bad goodbye after a good answer doesn't matter
                out["error"] = _why(exc)
        if out["status"] == "ok":
            return out
    return out


def findings(endpoints: list[dict], count_front: bool = True, covered: list[tuple[int, set[str]]] | None = None) -> list[dict]:
    """covered: (ASN, endpoints) already reported as sharing that network, so it isn't said twice."""
    out = []
    groups: dict[int, dict[str, str | None]] = {}
    for e in endpoints:
        ws = e.get("ws")
        if not ws:
            continue
        name = e["name"]
        info = ws.get("network") or {}
        asn = info.get("asn")
        where = f"AS{asn} ({info.get('org') or 'unknown org'})" if asn else "a network we couldn't identify"
        by = "" if ws.get("ip_source") == "connection" else " by its DNS address, because a proxy hid the real one" if asn else ""
        if ws["status"] == "failed":
            out.append({"level": "UNKNOWN", "type": "ws_failed", "endpoints": [name],
                        "detail": f"{name}'s websocket didn't open ({ws.get('error')})."})
        elif ws["status"] == "no_read":
            out.append({"level": "UNKNOWN", "type": "ws_failed", "endpoints": [name],
                        "detail": f"{name}'s websocket opened, but {ws['method']} got no usable answer ({ws.get('error')})."})
        else:
            out.append({"level": "INFO", "type": "ws_ok", "endpoints": [name],
                        "detail": f"{name}'s websocket works: handshake {ws['handshake_ms']:.0f} ms, {ws['method']} "
                                  f"{ws['read_ms']:.0f} ms, on {where}{by}. One connection, so a rough reading."})
        fronts = (e.get("front_door") or {}).get("asns") or []
        if asn and fronts and asn not in fronts:
            out.append({"level": "INFO", "type": "ws_differs", "endpoints": [name], "asn": asn,
                        "detail": f"{name}'s websocket is on AS{asn}, but its HTTP front door is on AS{', AS'.join(map(str, fronts))}."})
        # Same rule as for front doors: an endpoint that doesn't work isn't live redundancy.
        if asn and count_front and e.get("status") == "ok":
            groups.setdefault(asn, {})[name] = info.get("org")
    for asn, members in sorted(groups.items()):
        names = sorted(members)
        if len(names) < 2 or any(asn == a and set(names) <= eps for a, eps in covered or []):
            continue
        org = next((o for o in members.values() if o), None) or "unknown org"
        out.append({"level": "STRONG", "type": "shared_ws_asn", "endpoints": names, "asn": asn, "org": org,
                    "detail": f"The websockets of {', '.join(names)} are all on AS{asn} ({org}). It doesn't affect the score."})
    return out
