"""The Dec 22 audit: hostile servers, secrets in other shapes, and snapshots from someone else."""

from __future__ import annotations

import base64
import copy
import gzip
import http.server
import io
import json
import os
import stat
import threading
import time

import httpx
import pytest
from fakeworld import OFFICIAL_ID, FakeWorld, rpc_ok
from rich.console import Console

from fatemap import cli, fetch, snapshot
from fatemap.config import Endpoint, parse_config
from fatemap.dnsinfo import doh_query, is_synthetic
from fatemap.probe import run_probe
from fatemap.redact import MASK, Redactor, map_strings
from fatemap.report import render_html, render_markdown, render_terminal
from fatemap.rpc import RpcClient, uint
from fatemap.stats import p_value

OFFICIAL = {"name": "official", "url": "https://api.mainnet-beta.solana.com"}
PUBLICNODE = {"name": "publicnode", "url": "https://solana-rpc.publicnode.com"}


# ---------------------------------------------------------------- reply size

BIG = b'{"jsonrpc":"2.0","id":1,"result":"' + b"A" * 20_000_000 + b'"}'
SMALL = b'{"jsonrpc":"2.0","id":1,"result":{"identity":"N"}}'
REPLIES = {
    "/plain": (BIG, None), "/gzip": (gzip.compress(BIG), "gzip"),
    "/double": (gzip.compress(gzip.compress(BIG)), "gzip, gzip"), "/br": (b"x", "br"), "/damaged": (b"not gzip", "gzip"),
    "/ok": (SMALL, None), "/ok-gzip": (gzip.compress(SMALL), "gzip"),
}


@pytest.fixture(scope="module")
def server():
    """A real socket: a mock transport hands over the body whole, which is the thing under test."""
    class Handler(http.server.BaseHTTPRequestHandler):
        asked = []

        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            self.asked.append((self.path, self.headers["accept-encoding"]))
            self.send_response(200)
            try:
                if self.path == "/drip":
                    self.end_headers()
                    for _ in range(100):
                        self.wfile.write(b" ")
                        time.sleep(0.05)
                    return
                body, encoding = REPLIES[self.path]
                if encoding:
                    self.send_header("content-encoding", encoding)
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass  # the client hung up, as it should

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", Handler.asked
    srv.shutdown()
    srv.server_close()


def call(server, path, method="getIdentity", **kw):
    with httpx.Client(trust_env=False) as http_client:
        return RpcClient(Endpoint("e", server[0] + path, kw.pop("headers", {})), http_client, sleep=lambda s: None, **kw).call(method)


@pytest.mark.parametrize("method,limit", [("getIdentity", "1 MB"), ("getClusterNodes", "8 MB")])
@pytest.mark.parametrize("path", ["/plain", "/gzip"])
def test_oversized_reply_is_dropped_and_not_retried(server, path, method, limit):
    server[1].clear()
    r = call(server, path, method)
    assert not r.ok and r.error_message == f"reply is larger than {limit}" and len(server[1]) == 1


def test_unpacking_stops_at_the_limit(server, monkeypatch):
    seen = []
    real = fetch.zlib.decompressobj

    class Spy:
        def __init__(self, **kw):
            self.z = real(**kw)

        def __getattr__(self, name):
            return getattr(self.z, name)

        def decompress(self, data, room):
            out = self.z.decompress(data, room)
            seen.append(len(out))
            return out
    monkeypatch.setattr(fetch.zlib, "decompressobj", Spy)
    call(server, "/gzip")
    assert sum(seen) == fetch.SMALL + 1  # and not 20 MB from the first packet


@pytest.mark.parametrize("path,why", [("/double", "compression we didn't ask for"), ("/br", "compression we didn't ask for"),
                                      ("/damaged", "damaged compression")])
def test_other_encodings_are_refused(server, path, why):
    assert why in call(server, path).error_message


@pytest.mark.parametrize("path", ["/ok", "/ok-gzip"])
def test_ordinary_replies_still_work(server, path):
    server[1].clear()
    r = call(server, path, headers={"Accept-Encoding": "br"})
    assert r.ok and r.result == {"identity": "N"} and server[1] == [(path, "gzip")]


def test_a_reply_that_never_ends_is_cut_off(server):
    t0 = time.monotonic()
    r = call(server, "/drip", timeout_s=0.1, max_attempts=1)
    assert r.error_message == "transport error: ReadTimeout" and time.monotonic() - t0 < 3


# ---------------------------------------------------------------- odd values


def probe(handler, *endpoints, **defaults):
    """handler(req, world) returns a response, or None for the usual fake world."""
    world = FakeWorld()
    cfg = parse_config({"version": 1, "defaults": {"samples": 4, "interval_ms": 0, "version_samples": 2, **defaults},
                        "endpoints": list(endpoints)})
    http_client = httpx.Client(transport=httpx.MockTransport(lambda r: handler(r, world) or world.handler(r)))
    return cfg, run_probe(cfg, http=http_client, sleep=lambda s: None, system_resolver=lambda h: [])


@pytest.mark.parametrize("value,want", [(0, 0), (5, 5), (2**64 - 1, 2**64 - 1), (2**64, None), (-1, None), (True, None),
                                        (1.0, None), ("1", None), (None, None)])
def test_uint(value, want):
    assert uint(value) is want or uint(value) == want


@pytest.mark.parametrize("method,result", [
    ("getSlot", "true"), ("getSlot", "1" + "0" * 400), ("getSlot", "-1"), ("getVersion", "[" * 100_000 + "]" * 100_000),
    ("getVersion", "[" * 900 + "]" * 900),
    ("getVoteAccounts", '{"current":[{"nodePubkey":"x","activatedStake":1' + "0" * 400 + "}]}"),
    ("getClusterNodes", '[{{"pubkey":"{}","version":{}}}]'.format(OFFICIAL_ID, "[" * 900 + "]" * 900)),
], ids=["slot-true", "slot-huge", "slot-negative", "version-nested-100k", "version-nested-900", "stake-huge", "node-nested-900"])
def test_odd_values_never_stop_the_run(method, result):
    def handler(req, world):
        body = json.loads(req.content) if req.content else None
        if isinstance(body, dict) and body["method"] == method:
            return httpx.Response(200, text=f'{{"id":1,"result":{result}}}')
    _, snap = probe(handler, OFFICIAL)
    assert snap["endpoints"][0]["status"] == "ok" and snap["endpoints"][0]["slot"] == (None if method == "getSlot" else 330_000_000)
    render_html(snap, Redactor())


def test_half_a_surrogate_pair_can_be_printed():
    def handler(req, world):
        if req.url.host == "a.test":
            return httpx.Response(401, text='{"error":{"code":1,"message":"x\\ud800y"}}')
    _, snap = probe(handler, {"name": "a", "url": "https://a.test"}, OFFICIAL)
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    render_terminal(snap, Redactor(), Console(file=out, width=200))
    out.flush()


def test_batch_id_true_is_not_id_1():
    http_client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json=[{"id": 1, "result": "right"}, {"id": True, "result": "wrong"}])))
    r = RpcClient(Endpoint("e", "https://a.test"), http_client).call_batch(["getIdentity", "minimumLedgerSlot"])
    assert r.result == ["right", None]


@pytest.mark.parametrize("text", ["[" * 100_000, '{"Status":0,"Answer":[{"data":' + "[" * 900 + "]" * 900 + "}]}"],
                         ids=["nested-100k", "nested-900"])
def test_nested_dns_answer_counts_as_no_answer(text):
    assert doh_query(httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text=text))), "a.test", "A") is None


@pytest.mark.parametrize("ip,want", [("224.0.0.1", True), ("239.255.255.250", True), ("ff02::1", True), ("::ffff:100.64.0.1", True),
                                     ("::ffff:198.18.0.1", True), ("::ffff:8.8.8.8", False), ("8.8.8.8", False),
                                     ("2606:4700::1111", False)])
def test_addresses_that_identify_no_host(ip, want):
    assert is_synthetic(ip) is want


# ---------------------------------------------------------------- secrets


def test_redact_headers_reaches_every_output():
    def handler(req, world):
        r = world.handler(req)
        if req.url.host == "api.mainnet-beta.solana.com":
            r.headers["x-backend-secret"] = "CLUE-VALUE"
            r.headers["x-node-name"] = "pit186"
        return r
    cfg, snap = probe(handler, OFFICIAL, PUBLICNODE, redact_headers=["X-Backend-Secret"])
    red = Redactor(cfg.secrets, cfg.defaults.redact_headers)
    text = red.dumps(snap) + render_markdown(snap, red)
    assert "CLUE-VALUE" not in text and "pit186" in text


def test_masking_a_header_does_not_blind_cdn_detection():
    _, snap = probe(lambda r, w: None, PUBLICNODE, redact_headers=["cf-ray", "server"])
    assert "cf-ray" in snap["endpoints"][0]["front_door"]["signals"]


def test_report_config_masks_headers_in_an_older_snapshot(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _, snap = probe(lambda r, w: None, OFFICIAL)
    assert "pit186" in json.dumps(snap)
    snapshot.save(snap, "s.json", Redactor())
    (tmp_path / "e.yaml").write_text(json.dumps({"version": 1, "defaults": {"redact_headers": ["X-RPC-Node"]}, "endpoints": [OFFICIAL]}))
    for fmt in ("md", "html", "json"):
        assert cli.main(["report", "--snapshot", "s.json", "--config", "e.yaml", "--format", fmt, "--out", "r"]) == 0
        text = (tmp_path / "r").read_text(encoding="utf-8")
        assert "pit186" not in text and "sent header x-rpc-node: ***" in text


LOGIN = "alice:hunter2secret"
B64 = base64.b64encode(LOGIN.encode()).decode()


@pytest.mark.parametrize("endpoint,echo,secret", [
    ({"url": f"https://{LOGIN}@a.test/"}, f"bad header Basic {B64}", B64.rstrip("=")),
    ({"url": f"https://{LOGIN}@a.test/"}, f"bad token {B64}", B64.rstrip("=")),
    ({"url": "https://a.test/", "headers": {"Authorization": f"Basic {B64}"}}, f"no such user {LOGIN}", "hunter2secret"),
    *(({"url": f"https://a.test/{k}"}, f"invalid token {k}", k) for k in ("my_secret_key", "1234567890", "abcdefghijkl")),
])
def test_echoed_secret_is_scrubbed(endpoint, echo, secret):
    def handler(req, world):
        if req.url.host == "a.test":
            return httpx.Response(401, text=echo)
    cfg, snap = probe(handler, {"name": "a", **endpoint}, OFFICIAL)
    red = Redactor(cfg.secrets)
    assert secret not in red.dumps(snap) and secret not in render_markdown(snap, red)


def test_what_httpx_sends_is_what_we_mask():
    sent = []
    http_client = httpx.Client(transport=httpx.MockTransport(lambda r: sent.append(r) or rpc_ok(1, 5)))
    url = "https://al%40ice:p%3Aw%20d@a.test/"
    RpcClient(Endpoint("e", url), http_client).call("getSlot")
    cfg = parse_config({"version": 1, "endpoints": [{"name": "e", "url": url}]})
    assert sent[0].headers["authorization"].removeprefix("Basic ").rstrip("=") in cfg.secrets


def test_generic_basic_pattern_leaves_prose_alone():
    red = Redactor()
    assert red.text(f"Authorization: Basic {B64}") == f"Authorization: Basic {MASK}"
    assert red.text("Basic authentication required") == "Basic authentication required"


@pytest.mark.parametrize("path", ["solana", "public", "mainnet-beta", "solana-mainnet", "solana-mainnet-beta", "v1/jsonrpc"])
def test_ordinary_paths_are_not_secrets(path):
    assert parse_config({"version": 1, "endpoints": [{"name": "e", "url": f"https://a.test/{path}"}]}).secrets == []


def test_terminal_refuses_to_print_a_surviving_secret(monkeypatch):
    _, snap = probe(lambda r, w: None, OFFICIAL)
    red = Redactor(["TOPSECRET123"])
    monkeypatch.setattr(red, "deep", lambda obj: obj)
    snap["summary"] = ["leak TOPSECRET123"]
    out = io.StringIO()
    with pytest.raises(RuntimeError):
        render_terminal(snap, red, Console(file=out))
    assert out.getvalue() == ""


# ---------------------------------------------------------------- snapshots from someone else

HOSTILE = "![t](https://x.example/p.png)<img src=x>[/bold red]\x1b[31m\x1b]52;c;SGVsbG8=\x1b\\\n## Forged"


@pytest.fixture(scope="module")
def good():
    return json.loads(json.dumps(probe(lambda r, w: None, OFFICIAL, PUBLICNODE)[1]))


def load(tmp_path, snap):
    p = tmp_path / "x.json"
    p.write_text(json.dumps(snap))
    return snapshot.load(p)


def put(path, value):
    def change(s):
        *parents, last = path
        for k in parents:
            s = s[k]
        s[last] = value
    return change


BACKUP = {"name": "b", "node_share": 0, "asn_share": 0, "status": "VISIBLE"}


@pytest.mark.parametrize("change", [
    put(["started_at"], HOSTILE), put(["probe_location"], HOSTILE), put(["settings", "samples"], HOSTILE),
    put(["settings", "cross_check"], HOSTILE), put(["score", "heuristic"], HOSTILE),
    put(["score"], {"value": None, "reason": HOSTILE, "heuristic": "x", "deductions": []}),
    put(["score", "deductions"], [{"points": 1, "reason": HOSTILE}]), put(["findings", 0, "level"], HOSTILE),
    put(["findings", 0, "detail"], HOSTILE), put(["summary"], [HOSTILE]), put(["endpoints", 0, "name"], HOSTILE),
    put(["request_budget", "rpc_requests"], HOSTILE),
    put(["failover"], {"primary": HOSTILE, "backups": [{**BACKUP, "status": HOSTILE, "asn_via": {HOSTILE: HOSTILE}}]}),
])
def test_hostile_snapshot_text_is_harmless_everywhere(tmp_path, good, change):
    bad = copy.deepcopy(good)
    change(bad)
    bad = load(tmp_path, bad)
    md, page = render_markdown(bad, Redactor()), render_html(bad, Redactor())
    assert "\n## Forged" not in md and "<h2>Forged" not in page and "<img" not in page
    assert "](https" not in md.replace("\\](", "") and "<img" not in md.replace("\\<", "")
    out = io.StringIO()
    console = Console(file=out, width=300)
    render_terminal(bad, Redactor(), console)
    cli._print_drift(snapshot.diff(good, bad), console)
    assert "\x1b" not in out.getvalue()


@pytest.mark.parametrize("count", [-5, True, 1.5, "8", None, 10**10])
@pytest.mark.parametrize("where", [("identities", 0, "count"), ("cross_check", "nodes", 0, "count"), ("samples",)])
def test_impossible_counts_are_refused(tmp_path, good, where, count):
    bad = copy.deepcopy(good)
    put(["endpoints", 1, *where], count)(bad)
    with pytest.raises(ValueError, match=r"malformed snapshot.*endpoints\[1\]"):
        load(tmp_path, bad)


@pytest.mark.parametrize("share", [-1, 1.5, float("nan"), "1"])
def test_impossible_shares_are_refused(tmp_path, good, share):
    bad = copy.deepcopy(good)
    put(["endpoints", 1, "identities", 0, "share"], share)(bad)
    with pytest.raises(ValueError, match="malformed snapshot"):
        load(tmp_path, bad)


def test_deeply_nested_snapshot_is_refused(tmp_path):
    p = tmp_path / "x.json"
    for depth in (900, 100_000):
        p.write_text('{"schema":' + "[" * depth + "]" * depth + "}")
        with pytest.raises(ValueError, match="nested too deeply"):
            snapshot.load(p)


def test_huge_counts_compare_quickly_and_still_show_a_real_change():
    t0 = time.monotonic()
    assert p_value({"a": 800_000_000, "b": 200_000_000}, {"a": 500_000_000, "b": 500_000_000}) < 0.001
    assert p_value({"a": 10**9}, {"a": 8}) == 1.0
    assert time.monotonic() - t0 < 20


def test_map_strings_can_clean_keys():
    assert map_strings({"a\n": ["b\n"]}, str.strip) == {"a\n": ["b"]}
    assert map_strings({"a\n": ["b\n"]}, str.strip, keys=True) == {"a": ["b"]}


# ---------------------------------------------------------------- files


@pytest.mark.skipif(os.name == "nt", reason="Windows has no owner-only mode bits")
def test_files_with_hostnames_are_private(tmp_path, good, monkeypatch):
    monkeypatch.chdir(tmp_path)
    mask = os.umask(0o022)
    try:
        snapshot.save(good, "s.json", Redactor())
        cli.main(["report", "--snapshot", "s.json", "--out", "shared.md"])
        cli.main(["report", "--snapshot", "s.json", "--show-hosts", "--out", "hosts.md"])
        monkeypatch.setattr(cli, "run_probe", lambda cfg: copy.deepcopy(good))
        (tmp_path / "e.yaml").write_text(json.dumps({"version": 1, "endpoints": [OFFICIAL]}))
        cli.main(["watch", "--config", "e.yaml", "--iterations", "1"])
    finally:
        os.umask(mask)
    modes = {p: stat.S_IMODE(os.stat(p).st_mode) for p in ("s.json", "hosts.md", ".fatemap/last.json", "shared.md")}
    assert modes == {"s.json": 0o600, "hosts.md": 0o600, ".fatemap/last.json": 0o600, "shared.md": 0o644}


def test_failed_watch_save_leaves_nothing_behind(tmp_path, good, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "run_probe", lambda cfg: copy.deepcopy(good))
    monkeypatch.setattr(cli, "snap_save", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    (tmp_path / "e.yaml").write_text(json.dumps({"version": 1, "endpoints": [OFFICIAL]}))
    assert cli.main(["watch", "--config", "e.yaml", "--iterations", "1"]) == 2
    assert list((tmp_path / ".fatemap").iterdir()) == []
