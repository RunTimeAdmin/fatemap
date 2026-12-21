"""Regression tests for the Dec 21 outside code review (finding IDs in each test name)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fakeworld import WORLD_CONFIG, FakeWorld

import fatemap.cli as cli
from fatemap.config import ConfigError, parse_config
from fatemap.exitcodes import ExitCode
from fatemap.graph import analyze, exit_code
from fatemap.probe import run_probe
from fatemap.redact import Redactor
from fatemap.report import iter_endpoint_rows, render_markdown, shareable
from fatemap.rpc import ALLOWED_METHODS
from fatemap.snapshot import SHARE_DRIFT, diff, load, save

EP = [{"name": "a", "url": "https://a.test"}]


def world_snapshot(cfg=WORLD_CONFIG):
    c = parse_config(cfg)
    return c, run_probe(c, http=FakeWorld().client(), sleep=lambda s: None, system_resolver=lambda h: [])


# --- S4 / D3 ------------------------------------------------------------------


def test_s4_redaction_failure_exits_2_not_1(tmp_path, monkeypatch):
    _, snap = world_snapshot()
    p = tmp_path / "s.json"
    save(snap, p, Redactor())

    def boom(*a, **k):
        raise RuntimeError("redaction failure: a configured secret survived into output")

    monkeypatch.setattr(cli, "render_markdown", boom)
    assert cli.main(["report", "--snapshot", str(p)]) == ExitCode.FAILED == 2


def test_d3_exit_codes_are_one_enum():
    assert [int(c) for c in ExitCode] == [0, 1, 2, 3]
    assert exit_code([], [], "confirmed_shared_node") is ExitCode.FAILED


# --- M1 -----------------------------------------------------------------------


def _ascii_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LC_", "PYTHONUTF8", "PYTHONIOENCODING"))}
    env.update({"LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}, **extra)
    env["PYTHONPATH"] = os.pathsep.join([str(Path(__file__).parent.parent / "src"), env.get("PYTHONPATH", "")])
    return env


@pytest.fixture
def snapshot_file(tmp_path):
    _, snap = world_snapshot()
    p = tmp_path / "s.json"
    save(snap, p, Redactor())
    return p


def test_m1_report_file_is_utf8_under_non_utf8_locale(snapshot_file, tmp_path):
    out = tmp_path / "r.md"
    r = subprocess.run([sys.executable, "-X", "utf8=0", "-m", "fatemap.cli", "report", "--snapshot", str(snapshot_file),
                        "--out", str(out)], env=_ascii_env(), capture_output=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "−" in out.read_bytes().decode("utf-8")  # U+2212 in score deductions


def test_m1_report_stdout_survives_cp1252(snapshot_file):
    r = subprocess.run([sys.executable, "-X", "utf8=0", "-m", "fatemap.cli", "report", "--snapshot", str(snapshot_file)],
                       env=_ascii_env(PYTHONIOENCODING="cp1252"), capture_output=True)
    assert r.returncode == 0, r.stderr
    assert "−".encode() in r.stdout


# --- S2 / S3 ------------------------------------------------------------------


@pytest.mark.parametrize("cfg, msg", [
    ({"defaults": {"__class__": "x"}}, "unknown key '__class__'"),
    ({"defaults": {"version_samples": "6"}}, "version_samples must be an integer"),
    ({"defaults": {"samples": True}}, "samples must be an integer"),
    ({"defaults": {"timeout_s": 0}}, "timeout_s must be a number > 0"),
    ({"defaults": {"redact": "yes"}}, "redact must be true or false"),
    ({"defaults": {"asn_sources": "ripestat"}}, "asn_sources must be a list"),
    ({"defaults": ["x"]}, "defaults must be a mapping"),
    ({"policy": ["x"]}, "policy must be a mapping"),
    ({"policy": {"__init__": 1}}, "unknown key '__init__'"),
    ({"policy": {"count_front_door": "no"}}, "count_front_door must be true or false"),
    ({"failover": ["a"]}, "failover must be a mapping"),
    ({"failover": {"primary": "a", "backups": "a"}}, "failover.backups must be a list"),
])
def test_s2_s3_bad_config_is_config_error(cfg, msg):
    with pytest.raises(ConfigError, match=msg):
        parse_config({"version": 1, "endpoints": EP, **cfg})


def test_s2_headers_must_be_mapping():
    with pytest.raises(ConfigError, match="headers must be a mapping"):
        parse_config({"version": 1, "endpoints": [{"name": "a", "url": "https://a.test", "headers": ["x"]}]})


def test_s2_bad_config_exits_2_via_cli(tmp_path):
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump({"version": 1, "defaults": {"version_samples": "6"}, "endpoints": EP}))
    assert cli.main(["probe", "--config", str(p)]) == 2


def test_s3_valid_config_still_loads():
    c = parse_config({"version": 1, "endpoints": EP, "defaults": {"samples": 5, "timeout_s": 2.5, "version_samples": 0,
                                                                   "redact_headers": ["X-Key"]}})
    assert c.defaults.samples == 5 and c.defaults.timeout_s == 2.5


# --- S1 -----------------------------------------------------------------------


@pytest.mark.parametrize("data", [
    {"schema": "fatemap.snapshot.v1", "endpoints": []},
    {"schema": "fatemap.snapshot.v1", "settings": {}, "endpoints": [{"name": "a"}], "findings": [], "score": {"deductions": []}},
    {"schema": "fatemap.snapshot.v1", "settings": {}, "endpoints": [], "findings": [], "score": {}},
    ["not", "a", "dict"],
])
def test_s1_malformed_snapshot_is_value_error(tmp_path, data):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        load(p)
    assert cli.main(["report", "--snapshot", str(p)]) == 2


def test_s1_invalid_json_exits_2(tmp_path):
    p = tmp_path / "s.json"
    p.write_text("{nope")
    assert cli.main(["diff", str(p), str(p)]) == 2


# --- M7 -----------------------------------------------------------------------


@pytest.mark.parametrize("secret", ['ab"cd\\ef-123', "k&y<val>9xx", "clé-secrète-123"])
def test_m7_encoded_secret_forms_are_caught(secret):
    r = Redactor([secret])
    for rendered in (json.dumps({"x": secret}), json.dumps({"x": secret}, ensure_ascii=False)):
        with pytest.raises(RuntimeError):
            r.assert_clean(rendered)
    import html
    with pytest.raises(RuntimeError):
        r.assert_clean(html.escape(secret))


def test_m7_dumps_still_scrubs_before_checking():
    secret = 'ab"cd\\ef-123'
    out = Redactor([secret]).dumps({"err": f"bad key {secret}"})
    assert "***" in out and "cd" not in json.loads(out)["err"]


# --- D1 -----------------------------------------------------------------------


def test_d1_one_row_builder_for_both_tables():
    _, snap = world_snapshot()
    pocket = next(e for e in snap["endpoints"] if e["name"] == "pocket")
    term = list(iter_endpoint_rows(pocket, show_hosts=False, repeat_labels=False))
    md = list(iter_endpoint_rows(pocket, show_hosts=False, repeat_labels=True, code=True))
    assert len(term) == len(md) == 3
    assert term[1][0] == "" and md[1][0] == "pocket"           # labels blank vs repeated
    assert term[1][-1] == "" and md[1][-1] == md[0][-1]        # front door blank vs repeated
    assert md[0][1].startswith("`") and not term[0][1].startswith("`")
    assert all(len(r) == len(term[0]) for r in term + md)
    hosts = list(iter_endpoint_rows(pocket, show_hosts=True, repeat_labels=False))
    assert hosts[0][1] == "solana.api.pocket.network" and hosts[1][1] == ""


# --- F4 -----------------------------------------------------------------------


def test_f4_largest_group_and_latency_rendered():
    # Without the cross-check nothing disputes the shared node, so it is the largest group.
    c, snap = world_snapshot({**WORLD_CONFIG, "defaults": {**WORLD_CONFIG.get("defaults", {}), "cross_check": 0}})
    md = render_markdown(snap, Redactor(c.secrets))
    assert "Largest shared group: 2 of 6 endpoints (publicnode, pocket) depend on node 2r1F" in md
    assert "Median latency" in md and " ms |" in md


# --- F2 / F5 ------------------------------------------------------------------


def test_f2_slot_lag_becomes_a_finding():
    eps = [{"name": "a", "status": "ok", "identities": [], "slot_lag": 0, "front_door": {}},
           {"name": "b", "status": "ok", "identities": [], "slot_lag": 400, "front_door": {}}]
    f = [x for x in analyze(eps)["findings"] if x["type"] == "slot_lag"]
    assert len(f) == 1 and f[0]["endpoints"] == ["b"] and f[0]["level"] == "INFO"


def test_f2_small_slot_lag_ignored():
    eps = [{"name": "a", "status": "ok", "identities": [], "slot_lag": 3, "front_door": {}}]
    assert not [x for x in analyze(eps)["findings"] if x["type"] == "slot_lag"]


def test_f5_unused_methods_not_allowed():
    assert ALLOWED_METHODS == {"getIdentity", "getVersion", "getSlot", "getClusterNodes", "minimumLedgerSlot", "getVoteAccounts"}


# --- F1 -----------------------------------------------------------------------


def _with_shares(snap, name, shares):
    s = json.loads(json.dumps(snap))
    ep = next(e for e in s["endpoints"] if e["name"] == name)
    for i in ep["identities"]:
        if i["identity"][:4] in shares:
            i["share"] = shares[i["identity"][:4]]
            i["count"] = round(i["share"] * ep["samples"])
    return s


def test_f1_share_change_is_drift():
    _, snap = world_snapshot()
    moved = _with_shares(snap, "pocket", {"2r1F": 0.80, "Efsn": 0.0, "2ZvU": 0.20})
    d = diff(snap, moved)
    assert d["drift"]
    assert any("pocket: nodes changed" in c and "2r1F4iWq… 20% -> 80%" in c for c in d["changes"])


def test_f1_small_share_wobble_is_not_drift():
    _, snap = world_snapshot()
    wobble = _with_shares(snap, "pocket", {"2r1F": 0.25, "Efsn": 0.50})
    assert not diff(snap, wobble)["drift"]
    assert SHARE_DRIFT == 0.10


def test_f1_twenty_samples_cannot_tell_20_from_5_percent():
    # Luck alone does this too often at 20 samples; it used to count as drift.
    _, snap = world_snapshot()
    assert not diff(snap, _with_shares(snap, "pocket", {"2r1F": 0.05, "Efsn": 0.70}))["drift"]


def test_f1_diff_exit_code(tmp_path):
    _, snap = world_snapshot()
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    save(snap, a, Redactor())
    save(_with_shares(snap, "pocket", {"2r1F": 0.80, "Efsn": 0.0, "2ZvU": 0.20}), b, Redactor())
    assert cli.main(["diff", str(a), str(b)]) == ExitCode.SHARED
    assert cli.main(["diff", str(a), str(a)]) == ExitCode.CLEAN


# --- M6 -----------------------------------------------------------------------


def test_m6_shareable_keeps_ips_drops_hosts():
    _, snap = world_snapshot()
    s = shareable(snap, show_hosts=False)
    assert all("host" not in e for e in s["endpoints"])
    official = next(e for e in s["endpoints"] if e["name"] == "official")
    assert official["front_door"]["dns_a"] == ["208.91.111.195"]  # documented: IPs stay
