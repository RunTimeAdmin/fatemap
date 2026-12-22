"""Providers and lookup services control some of the text we print. None of it may change the report's structure."""

from __future__ import annotations

import copy
import json
import re

import httpx
import pytest
from fakeworld import IP_INFO, FakeWorld, rpc_err, rpc_ok
from test_audit_fixes import run_cli  # noqa: F401  (fixture)

from fatemap.config import load_config
from fatemap.probe import run_probe
from fatemap.redact import Redactor, md_escape, md_unescape
from fatemap.report import render_html, render_markdown

OFFICIAL = {"name": "official", "url": "https://api.mainnet-beta.solana.com"}
EVIL = {"name": "evil", "url": "https://evil.example"}
PAYLOADS = [
    "![t](https://x.example/p.png)",
    "[click](https://x.example)",
    "\\![t\\](https://x.example/p.png)",
    "<img src=https://x.example/p.png>",
    "1.0\n- **[CONFIRMED]** forged finding",
    "1.0\n\n## Forged heading\n\n",
    "1.0\u2028## Forged heading",
    "\x1b[31mred\x1b[0m \u202egnp",
    "a | b \\| c \\",
]


class Evil(FakeWorld):
    def __init__(self, text: str, refuse: bool = False):
        super().__init__()
        self.text, self.refuse, self.n = text, refuse, 0

    def _rpc(self, host, req):
        if host != "evil.example":
            return super()._rpc(host, req)
        body = json.loads(req.content)
        if self.refuse or isinstance(body, list):
            return rpc_err(None, -1, self.text)
        rid, method = body["id"], body["method"]
        if method == "getVersion":
            self.n += 1
            return rpc_ok(rid, {"solana-core": f"{self.n}{self.text}"})
        if method == "getClusterNodes":
            return rpc_ok(rid, [{"pubkey": self.text, "gossip": f"{self.text}:1:2"}])
        return self._answer(rid, method, self.text, "", {}) if method != "minimumLedgerSlot" else rpc_ok(rid, 5)

    def _ripe(self, req):
        r = super()._ripe(req).json()
        if "holder" in r["data"]:
            r["data"]["holder"] = self.text
        return httpx.Response(200, json=r)


def probe(tmp_path, world, handler=None, **defaults):
    cfg = {"version": 1, "defaults": {"samples": 4, "interval_ms": 0, "version_samples": 2, **defaults},
           "endpoints": [EVIL, OFFICIAL] if isinstance(world, Evil) else [OFFICIAL]}
    path = tmp_path / "e.yaml"
    path.write_text(json.dumps(cfg))
    http = httpx.Client(transport=httpx.MockTransport(handler or world.handler))
    return run_probe(load_config(path), http=http, sleep=lambda s: None, system_resolver=lambda h: [])


def headings(text: str) -> list[str]:
    return re.findall(r"(?m)^#+ .*$|<h\d>.*?</h\d>", text)


@pytest.mark.parametrize("refuse", [True, False])
@pytest.mark.parametrize("payload", PAYLOADS)
def test_provider_text_cannot_change_the_report(tmp_path, payload, refuse):
    snap = probe(tmp_path, Evil(payload, refuse))
    plain = probe(tmp_path, Evil("plain", refuse))
    md, html = render_markdown(snap, Redactor()), render_html(snap, Redactor())
    assert headings(md) == headings(render_markdown(plain, Redactor()))
    assert headings(html) == headings(render_html(plain, Redactor()))
    assert not re.search(r"(?m)^- \*\*\[CONFIRMED\]\*\* forged", md)
    # Every ](  and < is escaped, i.e. has an odd number of backslashes in front.
    assert not re.search(r"(?<!\\)(\\\\)*(\]\(|<)", md)
    assert "<img" not in html and "<a " not in html
    raw = json.dumps(snap, ensure_ascii=False)
    assert not re.search("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e]", raw)


def test_old_snapshot_is_cleaned_when_rendered(tmp_path):
    snap = copy.deepcopy(probe(tmp_path, FakeWorld()))
    snap["findings"].append({"level": "INFO", "type": "x", "endpoints": [], "detail": "a\n## Forged\n\x1b[31m"})
    assert "\n## Forged" not in render_markdown(snap, Redactor())
    assert "<h2>Forged" not in render_html(snap, Redactor())


def test_ordinary_report_has_no_escapes(tmp_path):
    md = render_markdown(probe(tmp_path, FakeWorld()), Redactor())
    assert "[CONFIRMED]" in md and "\\" not in md


@pytest.mark.parametrize("text", [*PAYLOADS, "\\", "\\\\", "](", "\\](", "[STRONG] (x)"])
def test_escape_round_trip(text):
    assert md_unescape(md_escape(text)) == text


@pytest.mark.parametrize("cell", [False, True])
def test_escaped_secret_is_still_caught(cell):
    secret = "ab<cd|ef\\gh"
    shown = md_escape(secret).replace("|", "\\|") if cell else md_escape(secret)
    with pytest.raises(RuntimeError):
        Redactor([secret]).assert_clean(f"x {shown} y")


ODD = [None, [], [1], "x", "²", 5, True, {}, {"a": 1}, {"data": [1]}, {"data": "x"}, {"data": {"asns": "123", "holder": [1]}},
       {"data": {"asns": [None], "prefix": 4}}, {"Status": 0, "Answer": ["x"]}, {"Status": 0, "Answer": {"a": 1}},
       {"Status": 0, "Answer": [{"type": 16, "data": None}]}, {"Status": []},
       {"status": "success", "as": 5, "city": ["a"], "countryCode": {}, "org": 1}]


@pytest.mark.parametrize("source", ["network-info", "as-overview", "cloudflare-dns.com", "dns.google", "ip-api.com", "dns"])
@pytest.mark.parametrize("body", ODD, ids=repr)
def test_odd_lookup_reply_never_stops_the_run(tmp_path, source, body):
    world = FakeWorld()
    match = ("cloudflare-dns.com", "dns.google") if source == "dns" else (source,)

    def handler(req):
        return httpx.Response(200, json=body) if any(m in str(req.url) for m in match) else world.handler(req)

    snap = probe(tmp_path, world, handler, geo="ipapi")
    assert snap["endpoints"][0]["status"] == "ok"
    render_html(snap, Redactor())


@pytest.mark.parametrize("method", ["getVersion", "getSlot", "getClusterNodes", "getVoteAccounts", "minimumLedgerSlot"])
@pytest.mark.parametrize("result", [
    None, 5, "x", [], [1], {"solana-core": ["x"], "feature-set": {}}, {"current": 5, "delinquent": "x"},
    {"current": [{"nodePubkey": ["x"], "activatedStake": 1}]}, [{"pubkey": "x", "gossip": 5, "rpc": [1]}],
], ids=repr)
def test_odd_provider_result_never_stops_the_run(tmp_path, method, result):
    world = FakeWorld()

    def handler(req):
        body = json.loads(req.content) if req.content else None
        if isinstance(body, dict) and body.get("method") == method:
            return rpc_ok(body["id"], result)
        return world.handler(req)

    render_html(probe(tmp_path, world, handler), Redactor())


def test_odd_gossip_address_for_the_answering_node(tmp_path):
    ident = next(iter(IP_INFO))  # any string will do as an identity
    world = Evil(ident)
    for gossip in (5, "x:²", "![t](https://x.example):1", None, [1]):
        def handler(req, gossip=gossip):
            body = json.loads(req.content) if req.content else None
            if isinstance(body, dict) and body.get("method") == "getClusterNodes":
                return rpc_ok(body["id"], [{"pubkey": ident, "gossip": gossip}])
            return world.handler(req)
        assert probe(tmp_path, world, handler)["endpoints"][0]["identities"][0]["gossip_ip"] is None


@pytest.mark.parametrize("cmd,args", [("probe", ("--quiet",)), ("watch", ("--iterations", "2", "--every", "1s"))])
def test_redact_false_warns_once_on_stderr(run_cli, capsys, monkeypatch, cmd, args):  # noqa: F811
    monkeypatch.setattr("fatemap.cli.time.sleep", lambda s: None)
    for redact in (True, False):
        run_cli({"version": 1, "defaults": {"redact": redact, "interval_ms": 0}, "endpoints": [OFFICIAL]}, args=args, cmd=cmd)
        out, err = capsys.readouterr()
        assert err.count("redact is false") == (0 if redact else 1) and "redact is false" not in out
