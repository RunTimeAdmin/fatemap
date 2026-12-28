"""The websocket check, against a real server on this machine and against faked connections."""

import contextlib
import json
import logging
import threading

import pytest
from evmworld import CLOUDFLARE, CLOUDFLARE2, HETZNER, TERASWITCH, VELIA, EvmWorld, Provider, evm_probe, kinds

import fatemap.ws as ws
from fatemap.config import ConfigError, parse_config
from fatemap.exitcodes import ExitCode
from fatemap.graph import exit_code
from fatemap.redact import Redactor
from fatemap.report import render_json, render_markdown
from fatemap.ws import probe_ws

serve = pytest.importorskip("websockets.sync.server").serve
KEY = "s3cr3tk3y9f8e7d6c"


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    monkeypatch.setattr(ws.urllib.request, "getproxies", lambda: {})
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.setenv(name, "*")


@contextlib.contextmanager
def server(handler, **kw):
    log = logging.getLogger("test-ws-server")
    log.setLevel(logging.CRITICAL + 1)
    with serve(handler, "127.0.0.1", 0, logger=log, **kw) as s:
        threading.Thread(target=s.serve_forever, daemon=True).start()
        yield f"ws://127.0.0.1:{s.socket.getsockname()[1]}/v2/{KEY}"
        s.shutdown()


def probe(url, family="evm", timeout=2.0, headers=None, **kw):
    return probe_ws(url, headers or {}, family, timeout, "fatemap/test", sleep=lambda s: None, **kw)


def test_evm_handshake_and_read():
    got, closed = [], threading.Event()

    def handler(conn):
        got.append((conn.request.headers["User-Agent"], conn.request.headers["X-Token"]))
        for raw in conn:
            msg = json.loads(raw)
            got.append(msg["method"])
            conn.send(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": "0x10"}))
        closed.set()  # the loop ends on a proper close, and raises on a dropped connection

    with server(handler) as url:
        r = probe(url, headers={"X-Token": "t"})
        assert closed.wait(2)
    assert (r["status"], r["height"], r["responder_ip"], r["error"]) == ("ok", 16, "127.0.0.1", None)
    assert r["handshake_ms"] > 0 and r["read_ms"] > 0
    assert got == [("fatemap/test", "t"), "eth_blockNumber"]


def test_solana_subscribes_once_and_unsubscribes():
    got, done = [], threading.Event()

    def handler(conn):
        for raw in conn:
            msg = json.loads(raw)
            got.append((msg["method"], msg.get("params")))
            if msg["method"] == "slotSubscribe":
                conn.send(json.dumps({"jsonrpc": "2.0", "id": 1, "result": 77}))
                conn.send(json.dumps({"jsonrpc": "2.0", "method": "slotNotification",
                                      "params": {"subscription": 77, "result": {"slot": 487126021}}}))
        done.set()

    with server(handler) as url:
        r = probe(url, "solana")
        assert done.wait(2)
    assert (r["status"], r["height"]) == ("ok", 487126021)
    assert got == [("slotSubscribe", None), ("slotUnsubscribe", [77])]


def test_handshake_timeout():
    import socket
    with socket.create_server(("127.0.0.1", 0)) as s:  # accepts, never answers
        r = probe(f"ws://127.0.0.1:{s.getsockname()[1]}/{KEY}", timeout=0.2)
    assert (r["status"], r["handshake_ms"], r["error"]) == ("failed", None, "timed out")


def test_read_timeout():
    with server(lambda conn: conn.recv() and conn.recv()) as url:
        r = probe(url, timeout=0.3)
    assert r["status"] == "no_read" and r["error"] == "timed out" and r["handshake_ms"] > 0


def test_refused_handshake_says_the_status_and_nothing_else():
    def refuse(conn, request):
        return conn.respond(401, f"bad key {KEY} for {request.path}")

    with server(lambda conn: None, process_request=refuse) as url:
        r = probe(url)
    assert (r["status"], r["error"]) == ("failed", "handshake refused: HTTP 401")


def test_redirects_arent_followed():
    """The key would go along to wherever the redirect points."""
    reached = []
    with server(lambda conn: reached.append(conn.request.headers.get("X-Api-Key"))) as target:
        def redirect(conn, request):
            r = conn.respond(302, "")
            r.headers["Location"] = target
            return r

        with server(lambda conn: None, process_request=redirect) as url:
            r = probe(url, headers={"X-Api-Key": KEY})
    assert not reached and r["status"] == "failed"
    assert r["error"] == "redirected (HTTP 302), which isn't followed"


@pytest.mark.parametrize("reply, why", [
    ("not json", "isn't JSON"), ('{"id":1,"result":"soon"}', "no block or slot"),
    ('{"id":1,"error":{"code":1,"message":"plan too small"}}', "plan too small"), ("[" * 50_000, "isn't JSON"),
])
def test_bad_answers(reply, why):
    with server(lambda conn: [conn.send(reply) for _ in conn]) as url:
        r = probe(url)
    assert r["status"] == "no_read" and why in r["error"]


@pytest.mark.parametrize("noise", ['{"method":"x"}', "x" * 200_000])
def test_a_flood_or_a_huge_message_ends_the_read(noise):
    def handler(conn):
        with contextlib.suppress(Exception):
            while True:
                conn.send(noise)

    with server(handler) as url:
        assert probe(url)["status"] == "no_read"


def test_one_dropped_connection_is_retried():
    calls = []

    def connect(url, **kw):
        calls.append(url)
        raise ConnectionResetError(f"{url} reset")

    r = probe(f"wss://x.example/{KEY}", connect=connect)
    assert len(calls) == ws.ATTEMPTS and r["error"] == "connection failed: ConnectionResetError"


def test_the_library_log_cant_leak(caplog):
    with caplog.at_level(logging.DEBUG), server(lambda conn: [conn.send('{"id":1,"result":"0x1"}') for _ in conn]) as url:
        assert probe(url, headers={"X-Api-Key": KEY})["status"] == "ok"
    assert KEY not in caplog.text


# ------------------------------------------------------------ in a whole run


def answer(ip="127.0.0.1", **kw):
    base = {"status": "ok", "method": "eth_blockNumber", "handshake_ms": 81.0, "read_ms": 20.0, "height": 5, "responder_ip": ip, "error": None}
    return {**base, **kw}


def run(answers, ips=(HETZNER, VELIA), monkeypatch=None, **policy):
    w = EvmWorld(**{n: Provider(ip) for n, ip in zip("ab", ips, strict=True)})
    cfg = parse_config({"defaults": {"interval_ms": 0}, "policy": policy, "endpoints": [
        {"name": n, "url": f"https://{n}.example/", "chain": "base", "ws_url": f"wss://{n}.example/{KEY}"} for n in "ab"]})
    it = iter(answers)
    return evm_probe(w, cfg, ws_probe=lambda *a, **k: next(it))


def test_shared_websocket_network():
    snap = run([answer(CLOUDFLARE), answer(CLOUDFLARE2)])
    f = kinds(snap)
    assert f["shared_ws_asn"]["asn"] == 13335 and f["ws_differs"]["endpoints"] in (["a"], ["b"])
    assert "shared_asn" not in f and not any("network" in d["reason"] for d in snap["score"]["deductions"])
    assert exit_code(snap["endpoints"], snap["findings"], "shared_asn") == ExitCode.SHARED
    assert "shared_ws_asn" not in kinds(run([answer(CLOUDFLARE), answer(CLOUDFLARE2)], count_front_door=False))


def test_a_shared_network_is_said_once():
    f = kinds(run([answer(CLOUDFLARE), answer(CLOUDFLARE2)], ips=(CLOUDFLARE, CLOUDFLARE2)))
    assert "shared_asn" in f and "shared_ws_asn" not in f


def test_behind_a_proxy_the_dns_address_stands_in():
    snap = run([answer(None), answer(TERASWITCH)])
    a = snap["endpoints"][0]["ws"]
    assert (a["responder_ip"], a["ip_source"], a["network"]["asn"]) == (HETZNER, "dns", 24940)
    said = [f["detail"] for f in snap["findings"] if f["type"] == "ws_ok"]
    assert "because a proxy hid the real one" in said[0] and "proxy" not in said[1]


def test_a_failed_websocket_is_reported_and_never_passes():
    bad = answer(None, status="failed", handshake_ms=None, read_ms=None, error="timed out")
    snap = run([bad, answer(VELIA)])
    assert kinds(snap)["ws_failed"]["level"] == "UNKNOWN"
    assert snap["endpoints"][0]["ws"]["network"]["asn"] is None
    assert exit_code(snap["endpoints"], snap["findings"], "confirmed_shared_node") == ExitCode.PARTIAL


def test_ws_key_never_reaches_the_output(monkeypatch):
    """The provider echoes the key in its error, and the key is only in ws_url."""
    monkeypatch.setenv("WS_URL", f"wss://a.example/{KEY}")
    cfg = parse_config({"defaults": {"interval_ms": 0}, "endpoints": [
        {"name": "a", "url": "https://a.example/", "chain": "base", "ws_url": "${WS_URL}"}]})
    assert KEY in cfg.secrets

    class Conn:
        remote_address = (HETZNER, 443)
        def send(self, m): pass
        def recv(self, timeout): return json.dumps({"id": 1, "error": {"message": f"no such key {KEY} at wss://a.example/{KEY}"}})
        def __enter__(self): return self
        def __exit__(self, *a): pass

    snap = evm_probe(EvmWorld(a=Provider(HETZNER)), cfg, ws_probe=lambda *a, **k: probe_ws(*a, **{**k, "connect": lambda *x, **y: Conn()}))
    assert snap["endpoints"][0]["ws"]["status"] == "no_read"
    assert KEY not in json.dumps(snap)  # scrubbed on arrival, before any output
    red = Redactor(cfg.secrets)
    shared = render_markdown(snap, red) + render_json(snap, red)
    assert KEY not in shared and "a.example" not in shared


def test_missing_package_stops_before_sampling(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "websockets.sync.client", None)
    w = EvmWorld(a=Provider(HETZNER))
    cfg = parse_config({"endpoints": [{"name": "a", "url": "https://a.example/", "chain": "base", "ws_url": "wss://a.example"}]})
    with pytest.raises(ValueError, match=r"fatemap\[ws\]"):
        evm_probe(w, cfg)
    assert not w.requests


def test_unset_ws_variable_is_a_config_error(monkeypatch):
    monkeypatch.delenv("NOPE_WS", raising=False)
    with pytest.raises(ConfigError, match="NOPE_WS"):
        parse_config({"endpoints": [{"name": "a", "url": "https://a.example", "ws_url": "${NOPE_WS}"}]})
