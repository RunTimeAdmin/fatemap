import json

import httpx
import pytest
from fakeworld import FakeWorld

from fatemap.config import parse_config
from fatemap.probe import run_probe
from fatemap.redact import Redactor, redact_url
from fatemap.report import render_html, render_json, render_markdown, render_terminal

KEY = "sk_live_abcdef123456"
PATHKEY = "a1b2c3d4e5f6g7h8"
HDR = "Bearer tok_9f8e7d6c5b4a"


def test_redact_url_shapes():
    assert redact_url("https://mainnet.helius-rpc.com/?api-key=abc") == "https://mainnet.helius-rpc.com/?***"
    assert redact_url(f"https://x.quiknode.pro/{PATHKEY}/") == "https://x.quiknode.pro/***"
    assert redact_url("https://user:pw@host.test/") == "https://***@host.test/"
    assert redact_url("https://api.mainnet-beta.solana.com") == "https://api.mainnet-beta.solana.com/"


def test_headers_masked():
    r = Redactor(extra_headers=["X-My-Key"])
    out = r.headers({"Authorization": HDR, "X-Api-Key": "k", "X-My-Key": "v", "Server": "nginx"})
    assert out == {"Authorization": "***", "X-Api-Key": "***", "X-My-Key": "***", "Server": "nginx"}


def test_secret_echoed_in_error_body_is_scrubbed():
    r = Redactor([KEY])
    assert KEY not in r.text(f"invalid api key {KEY} for project")


def test_generic_patterns():
    r = Redactor()
    assert "zzz" not in r.text("GET /?api-key=zzzzzzzz")
    assert "tok_" not in r.text("Authorization: Bearer tok_123456789")


def test_assert_clean_fails_closed():
    r = Redactor([KEY])
    with pytest.raises(RuntimeError):
        r.assert_clean(f"oops {KEY}")


@pytest.fixture
def keyed_world(monkeypatch):
    monkeypatch.setenv("QN_URL", f"https://solana-rpc.publicnode.com/{PATHKEY}/?api-key={KEY}")
    monkeypatch.setenv("AUTH", HDR)
    cfg = parse_config({
        "version": 1,
        "defaults": {"samples": 3, "interval_ms": 0, "version_samples": 1},
        "endpoints": [
            {"name": "paid", "url": "${QN_URL}", "headers": {"Authorization": "${AUTH}"}},
            # a provider that echoes the key back in its error
            {"name": "echo", "url": f"https://echo.test/?key={KEY}"},
        ],
    })
    w = FakeWorld()
    base = w.handler

    def handler(req):
        if req.url.host == "echo.test":
            return httpx.Response(401, text=f"invalid key {KEY}; header was {HDR}")
        return base(req)

    w.handler = handler
    snap = run_probe(cfg, http=httpx.Client(transport=httpx.MockTransport(handler)), sleep=lambda s: None,
                     system_resolver=lambda h: [])
    return cfg, snap


def _no_secrets(text):
    for s in (KEY, PATHKEY, "tok_9f8e7d6c5b4a"):
        assert s not in text


def test_no_secret_in_any_output(keyed_world, tmp_path, capsys):
    from rich.console import Console

    from fatemap.snapshot import save
    cfg, snap = keyed_world
    red = Redactor(cfg.secrets)
    for show in (False, True):
        _no_secrets(render_markdown(snap, red, show))
        _no_secrets(render_html(snap, red, show))
        _no_secrets(render_json(snap, red, show))
        console = Console(record=True, width=200)
        render_terminal(snap, red, console, show_hosts=show)
        _no_secrets(console.export_text())
    p = tmp_path / "s.json"
    save(snap, p, red)
    _no_secrets(p.read_text())


def test_names_not_hosts_by_default(keyed_world):
    cfg, snap = keyed_world
    red = Redactor(cfg.secrets)
    md = render_markdown(snap, red, show_hosts=False)
    assert "solana-rpc.publicnode.com" not in md and "echo.test" not in md
    assert "paid" in md
    assert "solana-rpc.publicnode.com" in render_markdown(snap, red, show_hosts=True)
    assert "host" not in json.loads(render_json(snap, red))["endpoints"][0]


def test_ordinary_path_words_not_treated_as_secrets():
    cfg = parse_config({"version": 1, "endpoints": [
        {"name": "publicnode", "url": "https://solana.api.onfinality.io/public"},
        {"name": "k", "url": f"https://x.quiknode.pro/{PATHKEY}/"}]})
    assert "public" not in cfg.secrets
    assert PATHKEY in cfg.secrets
    assert Redactor(cfg.secrets).text("publicnode") == "publicnode"
