import json
from pathlib import Path

import pytest
import yaml
from fakeworld import WORLD_CONFIG, FakeWorld

import fatemap.cli as cli
from fatemap.probe import run_probe


@pytest.fixture
def fake_probe(monkeypatch):
    def fake(cfg, progress=None):
        return run_probe(cfg, http=FakeWorld().client(), sleep=lambda s: None, system_resolver=lambda h: [])
    monkeypatch.setattr(cli, "run_probe", fake)


def write_cfg(tmp_path, data):
    p = tmp_path / "endpoints.yaml"
    p.write_text(yaml.safe_dump(data))
    return str(p)


def eps(*names):
    return {**WORLD_CONFIG, "failover": None, "endpoints": [e for e in WORLD_CONFIG["endpoints"] if e["name"] in names]}


def test_exit_1_shared_fate(tmp_path, fake_probe):
    assert cli.main(["probe", "--config", write_cfg(tmp_path, eps("publicnode", "pocket")), "--no-save", "--quiet"]) == 1


def test_exit_0_clean(tmp_path, fake_probe):
    assert cli.main(["probe", "--config", write_cfg(tmp_path, eps("official")), "--no-save", "--quiet"]) == 0


def test_exit_3_partial(tmp_path, fake_probe):
    assert cli.main(["probe", "--config", write_cfg(tmp_path, eps("official", "ankr")), "--no-save", "--quiet"]) == 3


def test_exit_2_all_failed(tmp_path, fake_probe):
    assert cli.main(["probe", "--config", write_cfg(tmp_path, eps("ankr", "drpc")), "--no-save", "--quiet"]) == 2


def test_exit_2_config_error(tmp_path):
    assert cli.main(["probe", "--config", write_cfg(tmp_path, {"version": 1, "endpoints": []})]) == 2


def test_exit_2_missing_env(tmp_path, monkeypatch):
    monkeypatch.delenv("NOPE_URL", raising=False)
    cfg = {"version": 1, "endpoints": [{"name": "a", "url": "${NOPE_URL}"}]}
    assert cli.main(["probe", "--config", write_cfg(tmp_path, cfg)]) == 2


def test_probe_report_diff_roundtrip(tmp_path, fake_probe):
    cfg = write_cfg(tmp_path, eps("publicnode", "pocket", "official"))
    s1 = tmp_path / "a.json"
    cli.main(["probe", "--config", cfg, "--json", str(s1), "--quiet"])
    data = json.loads(s1.read_text())
    assert data["schema"] == "fatemap.snapshot.v1"
    out = tmp_path / "r.html"
    assert cli.main(["report", "--snapshot", str(s1), "--format", "html", "--out", str(out)]) == 0
    assert "<table>" in out.read_text()
    assert cli.main(["diff", str(s1), str(s1)]) == 0
    # simulate drift: pocket now lands on the shared node every time
    data["endpoints"][1]["identities"] = [{**i, "count": 20, "share": 1.0} for i in data["endpoints"][1]["identities"]
                                          if i["identity"].startswith("2r1F")]
    data["findings"] = [f for f in data["findings"] if f["type"] != "shared_node"]
    s2 = tmp_path / "b.json"
    s2.write_text(json.dumps(data))
    assert cli.main(["diff", str(s1), str(s2)]) == 1


def test_ipapi_in_asn_sources_is_config_error(tmp_path):
    cfg = {"version": 1, "defaults": {"asn_sources": ["ripestat", "ipapi"]},
           "endpoints": [{"name": "a", "url": "https://a.test"}]}
    assert cli.main(["probe", "--config", write_cfg(tmp_path, cfg)]) == 2


def test_yaml_bare_off_means_geo_off(tmp_path):
    from fatemap.config import load_config
    p = tmp_path / "e.yaml"
    p.write_text("version: 1\ndefaults:\n  geo: off\nendpoints:\n  - {name: a, url: https://a.test}\n")
    assert load_config(p).defaults.geo == "off"


def test_missing_geo_file_is_config_error(tmp_path):
    cfg = {"version": 1, "defaults": {"geo": "nope.csv"}, "endpoints": [{"name": "a", "url": "https://a.test"}]}
    assert cli.main(["probe", "--config", write_cfg(tmp_path, cfg)]) == 2


def test_watch_has_no_webhook_option():
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["watch", "--config", "x.yaml", "--webhook", "https://hooks.test"])


def test_report_uses_the_newest_snapshot_by_default(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["report"]) == 2
    assert "no fatemap-snapshot-*.json" in " ".join(capsys.readouterr().out.split())
    for stamp, place in (("20261221T215618Z", "newer"), ("20261220T235959Z", "older")):  # older one written last
        snap = {"schema": "fatemap.snapshot.v1", "probe_location": place, "settings": {"samples": 1}, "endpoints": [],
                "findings": [], "score": {"value": None, "heuristic": "x", "deductions": [], "reason": "x"}}
        (tmp_path / f"fatemap-snapshot-{stamp}.json").write_text(json.dumps(snap), encoding="utf-8")
    for extra in ([], ["--snapshot", "latest"]):
        assert cli.main(["report", "--out", "r.md", *extra]) == 0
        assert "from newer" in (tmp_path / "r.md").read_text(encoding="utf-8")


def test_example_config_loads_without_assuming_a_primary():
    from fatemap.config import load_config
    assert load_config(Path(__file__).parent.parent / "endpoints.example.yaml").failover is None
