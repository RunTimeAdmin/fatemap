"""watch keeps going, stops cleanly, and config mistakes get a warning."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import yaml
from fakeworld import WORLD_CONFIG, FakeWorld

from fatemap import __version__, cli
from fatemap import probe as probe_mod
from fatemap.config import load_config
from fatemap.probe import run_probe

CFG = {"version": 1, "defaults": {"samples": 4, "interval_ms": 0}, "endpoints": WORLD_CONFIG["endpoints"][:2]}
LAST = Path(".fatemap/last.json")


@pytest.fixture
def watch(tmp_path, monkeypatch):
    """Run watch. steps[n] is raised by probe n+1 (None = a normal probe); stop_after = Ctrl+C in the nth wait."""
    monkeypatch.chdir(tmp_path)
    Path("e.yaml").write_text(yaml.safe_dump(CFG))

    def run(steps=(), stop_after=None, iterations=None, on_wait=lambda n: None):
        probes, waits = [], []

        def fake_probe(cfg, progress=None):
            probes.append(cfg)
            step = steps[len(probes) - 1] if len(probes) <= len(steps) else None
            if step:
                raise step
            return run_probe(cfg, http=FakeWorld().client(), sleep=lambda s: None, system_resolver=lambda h: [])

        def sleep(_):
            waits.append(1)
            on_wait(len(waits))
            if stop_after == len(waits):
                raise KeyboardInterrupt
            assert len(waits) < 20

        monkeypatch.setattr(cli, "run_probe", fake_probe)
        monkeypatch.setattr(cli.time, "sleep", sleep)
        args = ["--iterations", str(iterations)] if iterations else []
        return cli.main(["watch", "--config", "e.yaml", *args]), len(probes)
    return run


@pytest.mark.parametrize("error", [OSError("disk full"), RuntimeError("redaction failure"), AttributeError("k3y"), KeyError("k3y")])
def test_one_failed_run_does_not_stop_watch(watch, capsys, error):
    assert watch([None, error, None], iterations=3) == (0, 3)
    out = capsys.readouterr().out
    assert out.count("this run failed") == 1 and "k3y" not in out


def test_last_run_failing_exits_2(watch):
    assert watch([None, OSError("x")], iterations=2) == (2, 2)


def test_ctrl_c_is_a_clean_stop(watch, capsys):
    assert watch(stop_after=2) == (0, 2)
    assert "Stopped." in capsys.readouterr().out
    # Drift was seen: the saved run has other endpoints.
    Path("e.yaml").write_text(yaml.safe_dump({**CFG, "endpoints": CFG["endpoints"][:1]}))
    assert watch(stop_after=2) == (1, 2)


def test_ctrl_c_before_any_run_finished_exits_2(watch):
    assert watch([KeyboardInterrupt()]) == (2, 1)


def test_config_that_never_loads_stops_at_once(watch):
    Path("e.yaml").write_text("version: 1\n")
    assert watch() == (2, 0)


def test_config_broken_later_is_retried(watch, capsys):
    good = Path("e.yaml").read_text()
    code, probes = watch(iterations=3, on_wait=lambda n: Path("e.yaml").write_text("version: 1\n" if n == 1 else good))
    assert (code, probes) == (0, 2)
    assert "config error" in capsys.readouterr().out


def test_damaged_state_file_is_set_aside(watch):
    LAST.parent.mkdir()
    LAST.write_text('{"trunc')
    assert watch(iterations=1)[0] == 2  # nothing to compare with
    assert LAST.with_suffix(".bad").read_text() == '{"trunc'
    assert json.loads(LAST.read_text(encoding="utf-8"))["schema"]
    assert watch(iterations=1)[0] == 0
    assert sorted(p.name for p in LAST.parent.iterdir()) == ["last.bad", "last.json"]


@pytest.mark.parametrize("value,ok", [("0", True), ("3", True), ("-1", False), ("x", False)])
def test_iterations_must_not_be_negative(value, ok):
    argv = ["watch", "--config", "x", "--iterations", value]
    if ok:
        assert cli.build_parser().parse_args(argv).iterations == int(value)
    else:
        with pytest.raises(SystemExit) as exc:
            cli.build_parser().parse_args(argv)
        assert exc.value.code == 2


def test_duplicate_keys_warn_and_still_load(tmp_path):
    p = tmp_path / "e.yaml"
    p.write_text("version: 1\npolicy: {fail_on: shared_asn}\nendpoints:\n  version: 1\nendpoints:\n"
                 "  - {name: a, url: 'https://a.test', name: b}\npolicy: {count_front_door: true}\n")
    cfg = load_config(p)
    assert cfg.endpoints[0].name == "b"
    text = "\n".join(cfg.warnings)
    assert "'policy' is set more than once in the same block (lines 2, 7)" in text
    assert "'endpoints'" in text and "'name'" in text and len(cfg.warnings) == 3


def test_ordinary_configs_and_aliases_do_not_warn(tmp_path):
    assert load_config(Path(__file__).parent.parent / "endpoints.example.yaml").warnings == []
    p = tmp_path / "e.yaml"
    p.write_text("version: 1\nendpoints:\n  - {name: a, url: 'https://a.test', headers: &h {X-A: 'one1'}}\n"
                 "  - {name: b, url: 'https://b.test', headers: *h}\n")
    assert load_config(p).warnings == []


def test_warnings_go_to_stderr_once(watch, capsys):
    Path("e.yaml").write_text(Path("e.yaml").read_text() + "version: 1\n")
    watch(iterations=3)
    out, err = capsys.readouterr()
    assert err.count("more than once") == 1 and "more than once" not in out


def test_user_agent_names_fatemap_unless_the_endpoint_sets_one(tmp_path, monkeypatch):
    world, real = FakeWorld(), httpx.Client
    monkeypatch.setattr(probe_mod.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(world.handler), **kw))
    official, publicnode = CFG["endpoints"]
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump({**CFG, "endpoints": [official, {**publicnode, "headers": {"User-Agent": "mine/1"}}]}))
    run_probe(load_config(p), sleep=lambda s: None, system_resolver=lambda h: [])
    seen = {}
    for r in world.requests:
        seen.setdefault(r.url.host, set()).add(r.headers["user-agent"])
    assert seen.pop("solana-rpc.publicnode.com") == {"mine/1"}
    assert set().union(*seen.values()) == {f"fatemap/{__version__}"}
