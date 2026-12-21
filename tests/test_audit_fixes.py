"""Regression tests for the Dec 21 end-to-end audit.

Tests up to "behaviour the old suite ran but never checked" cover bugs that audit fixed. The rest cover
code that was already right, but that could be broken on purpose without any test failing.
"""

import json
import random
import re
from pathlib import Path

import httpx
import pytest
import yaml
from fakeworld import OFFICIAL_ID, POCKET_A, POCKET_B, POCKET_C, WORLD_CONFIG, FakeWorld
from rich.console import Console
from test_score import ep

import fatemap.cli as cli
from fatemap.asn import AsnResolver, GeoFile, combine
from fatemap.cluster import fetch_cluster
from fatemap.config import ConfigError, Endpoint, load_config, parse_config
from fatemap.datafiles import load_cdn_data, load_incidents
from fatemap.dnsinfo import detect_cdn, doh_query, is_synthetic, resolve_host
from fatemap.graph import analyze, exit_code
from fatemap.identity import sample_identity
from fatemap.opaque import header_clues
from fatemap.probe import run_probe
from fatemap.redact import Redactor
from fatemap.report import render_html, render_json, render_markdown, render_terminal
from fatemap.rpc import RpcClient, _retry_after
from fatemap.snapshot import diff, load, save

OFFICIAL = {"name": "official", "url": "https://api.mainnet-beta.solana.com"}
POCKET = {"name": "pocket", "url": "https://solana.api.pocket.network"}
X = {"name": "x", "url": "https://x.test/"}


def ok(result, **kw):
    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result}, **kw)


def config(*endpoints, **extra):
    return {"version": 1, "defaults": {"samples": 4, "interval_ms": 0, "version_samples": 0}, "endpoints": list(endpoints), **extra}


def probe(cfg, hook=lambda req: None):
    """Probe the fake world; hook(request) may answer first."""
    world = FakeWorld()
    http = httpx.Client(transport=httpx.MockTransport(lambda r: hook(r) or world.handler(r)))
    return run_probe(parse_config(cfg), http=http, sleep=lambda s: None, system_resolver=lambda h: [])


def x_says(response):
    return lambda req: response() if req.url.host == "x.test" else None


def terminal(snap, red=None):
    console = Console(record=True, width=250)
    render_terminal(snap, red or Redactor(), console)
    return console.export_text()


@pytest.fixture
def run_cli(tmp_path, monkeypatch):
    """Run the real CLI against the fake world. Returns (exit code, snapshot or None)."""
    monkeypatch.chdir(tmp_path)

    def run(cfg, hook=lambda req: None, args=("--quiet",), cmd="probe"):
        world = FakeWorld()
        monkeypatch.setattr(cli, "run_probe", lambda c, progress=None: run_probe(
            c, http=httpx.Client(transport=httpx.MockTransport(lambda r: hook(r) or world.handler(r))),
            sleep=lambda s: None, system_resolver=lambda h: []))
        Path("e.yaml").write_text(yaml.safe_dump(cfg))
        out = ["--json", "o.json"] if cmd == "probe" else []
        rc = cli.main([cmd, "--config", "e.yaml", *out, *args])
        return rc, json.loads(Path("o.json").read_text(encoding="utf-8")) if Path("o.json").exists() else None
    return run


# --- a crash must never exit 1, which CI reads as "shared fate found" -----------


@pytest.mark.parametrize("response", [
    lambda: httpx.Response(200, json={"error": {"code": -32000}}),
    lambda: httpx.Response(200, json={"error": {"code": 1, "message": {"a": 1}}}),
    lambda: ok({"identity": ["a"]}),
    lambda: httpx.Response(403, text="denied [/api] path"),
    lambda: httpx.Response(429, headers={"retry-after": "-1"}),
])
def test_odd_provider_answers_do_not_crash(run_cli, response):
    rc, snap = run_cli(config(OFFICIAL, X), x_says(response))
    assert rc == 3 and snap["endpoints"][1]["status"] == "unknown"


def test_unexpected_exception_exits_2_without_its_message(tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise KeyError("SECRETKEY123")
    monkeypatch.setattr(cli, "load_config", boom)
    assert cli.main(["probe", "--config", "x"]) == 2
    out = capsys.readouterr().out
    assert "KeyError" in out and "SECRETKEY123" not in out


def test_retry_after_is_never_negative_or_nan():
    assert _retry_after("-1") == 0 and _retry_after("nan") is None and _retry_after("7") == 7


@pytest.mark.parametrize("url", ["https://a.test:abc/K3YK3YK3Y", "https://[bad/K3YK3YK3Y", "ftp://a.test/K3YK3YK3Y"])
def test_bad_url_is_config_error_without_the_key(url):
    with pytest.raises(ConfigError) as e:
        parse_config(config({"name": "a", "url": url}))
    assert "K3Y" not in str(e.value)


def test_bad_incident_file_exits_2(run_cli):
    Path("inc.yaml").write_text("incidents:\n  - {name: no asn}\n")
    assert run_cli(config(OFFICIAL, policy={"known_incident_asns": "inc.yaml"}))[0] == 2


@pytest.mark.parametrize("path, value", [
    (("endpoints", 0, "samples"), None), (("endpoints", 0, "identities"), [None]), (("settings",), {}),
    (("findings",), [{}]), (("score", "value"), None), (("score", "heuristic"), None),
])
def test_damaged_snapshot_is_rejected(tmp_path, path, value):
    snap = probe(config(OFFICIAL, POCKET))
    target = snap
    for k in path[:-1]:
        target = target[k]
    target[path[-1]] = value
    p = tmp_path / "s.json"
    p.write_text(json.dumps(snap))
    with pytest.raises(ValueError, match="malformed snapshot"):
        load(p)


@pytest.mark.parametrize("args", [["--samples", "0"], ["--samples", "-5"], ["--interval-ms", "-1"]])
def test_bad_numbers_rejected(args):
    with pytest.raises(SystemExit) as e:
        cli.build_parser().parse_args(["probe", "--config", "x", *args])
    assert e.value.code == 2


def test_every_must_be_positive():
    parse = cli.build_parser().parse_args
    assert parse(["watch", "--config", "x", "--every", "6h"]).every == 21600
    with pytest.raises(SystemExit):
        parse(["watch", "--config", "x", "--every", "0s"])


# --- watch follows its documented exit codes ------------------------------------


def test_watch_exit_codes(run_cli, monkeypatch):
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)
    shared = {**WORLD_CONFIG, "failover": None, "endpoints": WORLD_CONFIG["endpoints"][1:3]}
    assert run_cli(shared, args=("--iterations", "2"), cmd="watch")[0] == 0  # shared node, but no drift
    assert run_cli(config(OFFICIAL), args=("--iterations", "1"), cmd="watch")[0] == 1  # differs from saved state
    assert run_cli(config(WORLD_CONFIG["endpoints"][4]), args=("--iterations", "1"), cmd="watch")[0] == 2


# --- redaction --------------------------------------------------------------------


def test_bearer_token_echoed_without_scheme(monkeypatch):
    monkeypatch.setenv("AUTH", "Bearer tok9f8e7d6c5b4a")
    cfg = config({**X, "headers": {"Authorization": "${AUTH}"}})
    snap = probe(cfg, x_says(lambda: httpx.Response(401, text="unknown token tok9f8e7d6c5b4a")))
    assert "tok9f8e" not in render_json(snap, Redactor(parse_config(cfg).secrets))


def test_key_cut_by_truncation_does_not_leak():
    cfg = config({**X, "url": "https://x.test/?api-key=abcd1234efgh5678ijkl"})
    red = Redactor(parse_config(cfg).secrets)
    snap = probe(cfg, x_says(lambda: httpx.Response(401, text="z" * 285 + "abcd1234efgh5678ijkl")))
    assert "abcd1234" not in render_json(snap, red)
    snap = probe(cfg, x_says(lambda: ok({"identity": "A"}, headers={"x-node": "z" * 70 + "abcd1234efgh5678ijkl"})))
    assert "abcd1234" not in render_json(snap, red)


def test_percent_encoded_key_echoed_decoded():
    secrets = parse_config(config({**X, "url": "https://x.test/?api-key=ab%2Bcd%2F1234xyz"})).secrets
    assert "1234xyz" not in Redactor(secrets).text("bad key ab+cd/1234xyz")


def test_userinfo_is_secret():
    assert {"someuser", "hunter22"} <= set(parse_config(config({**X, "url": "https://someuser:hunter22@x.test/"})).secrets)


def test_short_or_ordinary_values_do_not_corrupt_snapshot(run_cli):
    ep_ = {"name": "official", "url": OFFICIAL["url"] + "/?commitment=confirmed", "headers": {"X-Version": "1"}}
    _, snap = run_cli(config(ep_))
    assert snap["schema"] == "fatemap.snapshot.v1" and snap["settings"]["fail_on"] == "confirmed_shared_node"
    assert cli.main(["report", "--snapshot", "o.json"]) == 0


def test_yaml_error_does_not_quote_the_file(tmp_path):
    p = tmp_path / "e.yaml"
    p.write_text('endpoints:\n  - name: a\n    url: "https://h/?api-key=SECRETKEY123456" oops\n')
    with pytest.raises(ConfigError, match="line 3") as e:
        load_config(p)
    assert "SECRETKEY" not in str(e.value)


def test_dumps_refuses_when_scrubbing_fails(monkeypatch):
    red = Redactor(["supersecret"])
    monkeypatch.setattr(red, "deep", lambda obj: obj)
    with pytest.raises(RuntimeError):
        red.dumps({"a": "supersecret"})


def test_shareable_outputs_hide_cname_and_echoed_host():
    def hook(req):
        if req.url.host == "x.test":
            return httpx.Response(403, text="<title>X.test | Access denied</title>")
        if "dns" in req.url.host and "mainnet-beta" in str(req.url) and "type=A&" in f"{req.url}&":
            return httpx.Response(200, json={"Status": 0, "Answer": [
                {"type": 5, "data": "my-desk.quiknode.pro."}, {"type": 1, "data": "208.91.111.195"}]})
    snap = probe(config(OFFICIAL, X), hook)
    for render in (render_json, render_markdown, render_html):
        text = render(snap, Redactor(), False).lower()
        assert "my-desk" not in text and "x.test" not in text
    assert "my-desk" in render_json(snap, Redactor(), True)


# --- terminal, Markdown and HTML can't be broken by provider text ----------------


def test_provider_text_is_literal_everywhere():
    evil = "a|b [bold]x[/y] <script>1</script> \x1b[31mred"
    snap = probe(config(OFFICIAL, X), x_says(lambda: httpx.Response(403, text=evil)))
    assert "\x1b" not in json.dumps(snap, ensure_ascii=False)
    assert "[bold]x[/y]" in terminal(snap)
    md = render_markdown(snap, Redactor())
    rows = [r for r in md.splitlines() if r.startswith("|")]
    assert len({len(re.findall(r"(?<!\\)\|", r)) for r in rows}) == 1
    page = render_html(snap, Redactor())
    assert "<script>" not in page and "a|b" in page and "`" not in page


def test_config_error_keeps_endpoint_name(run_cli, capsys, monkeypatch):
    monkeypatch.delenv("NOPE", raising=False)
    assert run_cli(config({"name": "helius", "url": "${NOPE}"}))[0] == 2
    assert "endpoints[helius].url" in capsys.readouterr().out


# --- sampling honesty -------------------------------------------------------------


def test_sticky_cookie_does_not_pin_samples():
    rng, nodes = random.Random(1), [OFFICIAL_ID, POCKET_A, POCKET_B, POCKET_C]

    def balancer(req):
        if req.url.host == "x.test" and b"getIdentity" in req.content:
            m = re.search(r"srv=(\d)", req.headers.get("cookie", ""))
            k = int(m[1]) if m else rng.randrange(4)
            return ok({"identity": nodes[k]}, headers={"set-cookie": f"srv={k}; Path=/"})
    snap = probe({**config(X), "defaults": {"samples": 40, "interval_ms": 0, "version_samples": 0}}, balancer)
    assert len(snap["endpoints"][0]["identities"]) == 4


def test_failed_samples_are_reported():
    calls = []

    def flaky(req):
        if b"getIdentity" in req.content:
            calls.append(1)
            return httpx.Response(429, text="slow down") if len(calls) > 1 else None
    f = [f for f in probe(config(OFFICIAL), flaky)["findings"] if f["type"] == "failed_samples"]
    assert f and "1 of 4" in f[0]["detail"] and "slow down" in f[0]["detail"]


@pytest.mark.parametrize("answer", [lambda: httpx.Response(403, text="blocked"), lambda: ok([])])
def test_missing_node_list_is_not_called_hidden(answer):
    snap = probe(config(OFFICIAL, POCKET), lambda r: answer() if b"getClusterNodes" in r.content else None)
    types = {f["type"] for f in snap["findings"]}
    assert "no_node_list" in types and "hidden_node" not in types
    assert not any("hide" in line for line in snap["summary"])
    assert "no public node list available" in terminal(snap) and "(hidden)" not in terminal(snap)
    assert exit_code(snap["endpoints"], snap["findings"], "confirmed_shared_node") == 3


def test_cluster_source_is_tried_first():
    order = []

    def client(name):
        def h(req):
            order.append(name)
            return ok([{"pubkey": "A"}])
        return RpcClient(Endpoint(name, f"https://{name}.test"), httpx.Client(transport=httpx.MockTransport(h)))
    assert fetch_cluster([client("a"), client("b")], preferred="b").source == "b" and order == ["b"]


# --- confidence labels ------------------------------------------------------------


def _shared(findings):
    return [(f["level"], f["endpoints"]) for f in findings if f["type"] == "shared_asn"]


def test_uncertain_third_endpoint_does_not_hide_a_shared_network():
    a, b, c = (ep(n, [(n.upper(), 1.0, 7, None, True)]) for n in "abc")
    c["identities"][0]["location_label"] = "INFERRED"
    res = analyze([a, b, c], {})
    assert _shared(res["findings"]) == [("STRONG", ["a", "b"])] and res["score"]["value"] == 75
    assert exit_code([a, b, c], res["findings"], "shared_asn") == 1
    res = analyze([a, c], {})
    assert _shared(res["findings"]) == [("INFERRED", ["a", "c"])] and res["score"]["value"] == 100
    assert exit_code([a, c], res["findings"], "shared_asn") == 0


def test_front_door_label_follows_its_sources():
    eps = [ep("a", [("A", 1.0, 1, None, True)], [9]), ep("b", [("B", 1.0, 2, None, True)], [9])]
    for e in eps:
        e["front_door"]["asn_info"] = [{"ip": "1.1.1.1", "asn": 9, "org": "o", "label": "INFERRED"}]
    assert _shared(analyze(eps)["findings"]) == [("INFERRED", ["a", "b"])]


INC = {7: [{"name": "N", "date": "d", "summary": "s"}]}


def _incident(e):
    return [(f["level"], f["detail"]) for f in analyze([e], INC)["findings"] if f["type"] == "incident_network"]


def test_incident_label_and_wording_match_the_evidence():
    refused = _incident(ep("r", [], [7], status="unknown"))[0][1]
    assert "through its front door" in refused and "samples" not in refused
    e = ep("a", [("A", 0.2, 7, None, True), ("B", 0.8, 8, None, True)], [7])
    assert "for 20% of samples and through its front door" in _incident(e)[0][1]
    e = ep("a", [("A", 1.0, 7, None, True)])
    for label in ("CONFIRMED", "STRONG", "INFERRED"):
        e["identities"][0]["location_label"] = label
        assert _incident(e)[0][0] == label
    assert not _incident(ep("c", [("A", 1.0, 1, None, True)], [7], cdn=True))


def test_prefix_with_two_origins_is_inferred():
    def handler(req):
        if req.url.host == "stat.ripe.net":
            return httpx.Response(200, json={"data": {"asns": ["14636", "32475"], "prefix": "107.6.112.0/22"}})
        return httpx.Response(200, json={"Status": 0, "Answer": []})
    http = httpx.Client(transport=httpx.MockTransport(handler))
    assert AsnResolver(http, ["ripestat"]).lookup("107.6.112.105")["label"] == "INFERRED"
    assert combine("1.1.1.1", {"ripestat": {"asn": 5, "origins": [5]}})["label"] == "STRONG"


def test_cymru_uses_longest_prefix():
    answers = [{"type": 16, "data": '"100 | 9.0.0.0/8 | US | arin | x"'}, {"type": 16, "data": '"200 | 9.9.9.0/24 | US | arin | x"'}]
    http = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"Status": 0, "Answer": answers})))
    assert AsnResolver(http, ["cymru_doh"]).lookup("9.9.9.9")["asn"] == 200


def test_registration_country_is_not_shown_as_location():
    snap = probe(config(POCKET))
    backend = snap["endpoints"][0]["identities"][0]["backend"]
    assert backend["country"] is None and backend["registry_country"] == "DE"
    assert "  DE" not in render_markdown(snap, Redactor())


def test_hosting_networks_with_solana_nodes_are_not_pure_cdns():
    data = load_cdn_data()
    for asn in (60068, 199524):
        assert not detect_cdn({"server": "nginx"}, [], [asn], data)["cdn_front"]
        assert detect_cdn({"server": "nginx"}, [], [asn], data)["signals"]


def test_cdn_vendor_named_from_asn():
    assert detect_cdn({}, [], [209242], load_cdn_data())["vendors"] == ["Cloudflare"]


def test_origin_not_called_hidden_when_visible():
    snap = probe(config(OFFICIAL), lambda r: None)
    snap["endpoints"][0]["front_door"].update(cdn_front=True)
    md = render_markdown(snap, Redactor())
    assert "(CDN front)" in md and "origin hidden" not in md


# --- failover exposure ------------------------------------------------------------


def _exposure(primary, backup):
    return analyze([primary, backup], {}, {"primary": primary["name"], "backups": [backup["name"]]})["failover"]["backups"][0]


def test_exposure_shared_hidden_node_is_also_a_shared_network():
    b = _exposure(ep("p", [("S", 1.0, None, None, False)]), ep("b", [("S", 0.2, None, None, False), ("P", 0.8, 5, None, True)]))
    assert (b["node_share"], b["asn_share"], b["asn_complete"]) == (0.2, 0.2, False)


def test_exposure_by_network():
    p = ep("p", [("A", 1.0, 7, None, True)], [7])
    b = _exposure(p, ep("b", [("B", 0.5, 7, None, True), ("C", 0.5, 8, None, True)], [9]))
    assert (b["asn_share"], b["asn_complete"]) == (0.5, True)
    assert _exposure(p, ep("b", [("B", 1.0, 8, None, True)], [7]))["asn_share"] == 1.0


def test_exposure_wording_admits_what_is_unknown():
    names = {"publicnode", "official", "ankr"}
    cfg = {**WORLD_CONFIG, "failover": {"primary": "publicnode", "backups": ["official", "ankr"]},
           "endpoints": [e for e in WORLD_CONFIG["endpoints"] if e["name"] in names]}
    md = render_markdown(probe(cfg), Redactor())
    assert "at least 0% on a network" in md and "- ankr: not checked" in md


# --- DNS ----------------------------------------------------------------------------


def test_dns_flags_reach_the_report():
    snap = probe(config(OFFICIAL), lambda r: httpx.Response(503) if r.url.host in ("cloudflare-dns.com", "dns.google") else None)
    assert "DoH resolution failed" in render_markdown(snap, Redactor())


def test_doh_falls_back_to_second_provider():
    def handler(req):
        if req.url.host == "cloudflare-dns.com":
            return httpx.Response(200, json={"Status": 2})
        return httpx.Response(200, json={"Status": 0, "Answer": [{"type": 1, "data": "9.9.9.9"}]})
    http = httpx.Client(transport=httpx.MockTransport(handler))
    assert doh_query(http, "a.test", "A") == [{"type": 1, "data": "9.9.9.9"}]
    assert any("disagree" in f for f in resolve_host("a.test", http, "both", lambda h: ["8.8.8.8"])["flags"])
    assert is_synthetic("100.64.0.1")


# --- files are read as UTF-8 whatever the locale (Windows defaults to cp1252) -------


def test_inputs_are_utf8(tmp_path, monkeypatch):
    real, seen = Path.read_text, []
    monkeypatch.setattr(Path, "read_text", lambda self, encoding=None, **k: seen.append(encoding) or real(self, encoding, **k))
    cfg, inc, geo = tmp_path / "e.yaml", tmp_path / "i.yaml", tmp_path / "g.csv"
    cfg.write_bytes("\ufeffendpoints:\n  - {name: büro, url: 'https://a.test'}\n".encode())  # Notepad adds a BOM
    inc.write_bytes("incidents:\n  - {asn: 1, name: Zürich}\n".encode())
    geo.write_bytes("\ufeffnetwork,city,country\n1.0.0.0/8,Zürich,CH\n".encode())
    assert load_config(cfg).endpoints[0].name == "büro"
    assert load_incidents(inc)[1][0]["name"] == "Zürich"
    assert GeoFile(geo).lookup("1.1.1.1")["city"] == "Zürich"
    assert set(seen) == {"utf-8-sig"}


# --- behaviour the old suite ran but never checked -----------------------------------


def test_configured_headers_are_sent():
    sent = []
    probe(config({**X, "headers": {"X-Token": "abc"}}), lambda r: sent.append(r.headers.get("x-token")) if r.url.host == "x.test" else None)
    assert sent and set(sent) == {"abc"}


def test_front_door_match_behind_cdn_is_not_confirmed():
    snap = probe(config(OFFICIAL), lambda r: ok({"identity": OFFICIAL_ID}, headers={"cf-ray": "x"}) if b"getIdentity" in r.content else None)
    assert snap["endpoints"][0]["identities"][0]["location_label"] == "STRONG"


def test_slot_lag_direction():
    snap = probe(config(OFFICIAL, X), x_says(lambda: ok(329_999_000)))  # x has no identity, so only official is timed
    assert snap["endpoints"][0]["slot_lag"] == 0

    def behind(req):
        if req.url.host == "x.test":
            return ok({"identity": "A"}) if b"getIdentity" in req.content else ok(329_999_000)
    assert [e["slot_lag"] for e in probe(config(OFFICIAL, X), behind)["endpoints"]] == [0, 1000]


def test_edge_headers_are_not_origin_clues():
    assert header_clues({"x-amz-cf-pop": "IAD", "x-served-by": "cache-node"}) == []
    assert header_clues({"fly-region": "iad"})


@pytest.mark.parametrize("bad, msg", [
    ({"endpoints": [X, X]}, "duplicate"), ({"failover": {"primary": "nope"}}, "your endpoints are x"),
    ({"defaults": {"cluster_source": "nope"}}, "not one of your endpoints")])
def test_config_cross_references(bad, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config({**config(X), **bad})


def test_cli_overrides_reach_the_probe(run_cli):
    Path("geo.csv").write_text("208.91.111.0/24,Pittsburgh,US\n")
    rc, snap = run_cli(config(OFFICIAL), args=("--quiet", "--samples", "7", "--fail-on", "shared_asn", "--geo", "geo.csv"))
    assert snap["settings"]["samples"] == 7 and snap["settings"]["fail_on"] == "shared_asn" and snap["settings"]["geo"] == "file"
    Path("o.json").unlink()
    assert run_cli(config(OFFICIAL), args=("--quiet", "--no-save"))[1] is None


def test_report_scrubs_secrets_from_given_config(tmp_path, capsys):
    snap = probe(config(OFFICIAL))
    snap["findings"].append({"level": "INFO", "type": "note", "endpoints": [], "detail": "key abcd1234efgh"})
    save(snap, tmp_path / "s.json", Redactor())
    (tmp_path / "e.yaml").write_text(yaml.safe_dump(config({"name": "x", "url": "https://x.test/abcd1234efgh"})))
    assert cli.main(["report", "--snapshot", str(tmp_path / "s.json"), "--config", str(tmp_path / "e.yaml")]) == 0
    assert "abcd1234efgh" not in capsys.readouterr().out


def test_findings_are_listed_strongest_first():
    levels = re.findall(r"^- \*\*\[(\w+)\]", render_markdown(probe({**WORLD_CONFIG, "failover": None}), Redactor()), re.M)
    order = ["CONFIRMED", "STRONG", "INFERRED", "INFO", "OPAQUE", "UNKNOWN"]
    assert levels == sorted(levels, key=order.index) and len(set(levels)) >= 4


@pytest.mark.parametrize("change, text", [
    (lambda e: e.update(status="unknown", identities=[]), "visibility VISIBLE -> UNKNOWN"),
    (lambda e: e["identities"][0]["backend"].update(asn=1), "node 8KsLxSS7… moved from AS20326 to AS1"),
    (lambda e: e["front_door"].update(asns=[1]), "front door {AS20326} -> {AS1}"),
    (lambda e: e["identities"][0].update(identity="Z" * 44), "nodes changed: 8KsLxSS7… 100% -> 0%, ZZZZZZZZ… 0% -> 100%"),
    (lambda e: e["cross_check"]["nodes"][0].update(identity="Z" * 44), "nodes answering batched calls changed: 8KsLxSS7…"),
])
def test_each_kind_of_drift(change, text):
    old = probe({**config(OFFICIAL), "defaults": {"samples": 20, "interval_ms": 0}})
    new = json.loads(json.dumps(old))
    change(new["endpoints"][0])
    d = diff(old, new)
    assert d["drift"] and any(text in c for c in d["changes"])


def test_shared_finding_alone_is_drift():
    old = probe(config(OFFICIAL, POCKET))
    new = {**old, "findings": [*old["findings"], {"level": "STRONG", "type": "shared_asn", "endpoints": ["a"], "asn": 1, "detail": "x"}]}
    assert diff(old, new)["drift"] and diff(new, old)["drift"]


def _client(handler, **kw):
    return RpcClient(Endpoint("e", "https://x.test"), httpx.Client(transport=httpx.MockTransport(handler)), sleep=lambda s: None, **kw)


@pytest.mark.parametrize("status", [429, 502, 503, 504])
def test_temporary_errors_are_retried(status):
    answers = iter([httpx.Response(status), ok(5)])
    assert _client(lambda r: next(answers)).call("getSlot").result == 5


def test_error_status_with_result_body_is_not_success():
    assert not _client(lambda r: httpx.Response(500, json={"result": 5})).call("getSlot").ok


def test_timeout_is_applied():
    seen = []
    _client(lambda r: seen.append(r.extensions["timeout"]["read"]) or ok(5), timeout_s=3).call("getSlot")
    assert seen == [3]


def test_only_consecutive_failures_stop_sampling():
    n = iter(range(100))
    r = sample_identity(_client(lambda q: ok({"identity": "A"}) if next(n) % 2 else httpx.Response(403, text="no")), 12, 0)
    assert r.samples_attempted == 12 and r.samples_ok == 6


def test_private_addresses_are_never_looked_up():
    looked_up = []

    def hook(req):
        if req.url.host == "stat.ripe.net":
            looked_up.append(str(req.url))
        if b"getClusterNodes" in req.content:
            return ok([{"pubkey": OFFICIAL_ID, "gossip": "10.0.0.5:8001"}])
        return ok({"identity": OFFICIAL_ID}) if req.url.host == "10.0.0.5" else None
    snap = probe(config({"name": "own", "url": "http://10.0.0.5:8899"}), hook)
    assert snap["endpoints"][0]["identities"][0]["location_label"] == "UNKNOWN" and not looked_up


def test_score_never_goes_below_zero(monkeypatch):
    monkeypatch.setattr("fatemap.graph.W_NODE", 400.0)
    assert analyze([ep("a", [("S", 1.0, 1, None, True)]), ep("b", [("S", 1.0, 1, None, True)])])["score"]["value"] == 0


def test_fastly_and_google_front_headers():
    data = load_cdn_data()
    assert detect_cdn({"x-served-by": "cache-iad-1"}, [], [], data)["vendors"] == ["Fastly"]
    assert detect_cdn({"via": "1.1 google"}, [], [], data)["vendors"] == ["Google"]
