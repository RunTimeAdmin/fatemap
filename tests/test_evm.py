"""EVM endpoints, against mocked JSON-RPC replies."""

import copy
import io
import json

import pytest
from evmworld import (
    CLOUDFLARE,
    CLOUDFLARE2,
    GETH,
    HETZNER,
    RETH,
    TERASWITCH,
    VELIA,
    EvmWorld,
    Provider,
    evm_config,
    evm_probe,
    kinds,
)
from fakeworld import WORLD_CONFIG, FakeWorld
from rich.console import Console

from fatemap.config import ConfigError, parse_config
from fatemap.evm import quantity
from fatemap.exitcodes import ExitCode
from fatemap.graph import EVM_UNFLAGGED, exit_code
from fatemap.probe import run_probe
from fatemap.redact import Redactor
from fatemap.report import render_html, render_markdown, render_terminal
from fatemap.rpc import RpcClient
from fatemap.snapshot import diff, load, save

# What a clean EVM run may say. Anything else is a flag.
QUIET = {"no_node_identity", "cross_check_agrees"}


def code(snap, fail_on="confirmed_shared_node"):
    return exit_code(snap["endpoints"], snap["findings"], fail_on)


def text(snap):
    buf = io.StringIO()
    render_terminal(snap, Redactor([]), Console(file=buf, width=400))
    return buf.getvalue()


# ------------------------------------------------------------ the five cases from the spec


def test_clean_pass():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER), b=Provider(VELIA)))
    assert {f["type"] for f in snap["findings"]} == QUIET
    assert all(e["status"] == "ok" and e["evm"]["cross_check"]["status"] == "no_difference" for e in snap["endpoints"])
    # Nothing shared was found, but which nodes answer is hidden, as with a hidden Solana node.
    assert code(snap) == code(snap, "any_inferred") == EVM_UNFLAGGED == ExitCode.PARTIAL
    assert "could still share a node" in kinds(snap)["no_node_identity"]["detail"]


def test_chain_id_mismatch():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER), b=Provider(VELIA), wrong=Provider(TERASWITCH, chain_id=1)))
    f = kinds(snap)["chain_mismatch"]
    assert (f["level"], f["endpoints"]) == ("CONFIRMED", ["wrong"])
    assert "should be on chain ID 8453, but answered 1 " in f["detail"]
    wrong = snap["endpoints"][2]
    assert wrong["status"] == "wrong_chain"
    assert "block_lag" not in kinds(snap)  # heights of two chains are never compared
    assert "unreachable" not in kinds(snap) and "could not be checked" not in " ".join(snap["summary"])
    assert "answers for another chain" in text(snap)


def test_only_wrong_chains_is_a_failed_run():
    assert code(evm_probe(EvmWorld(a=Provider(HETZNER, chain_id=1)))) == ExitCode.FAILED


def test_split_routing_batch_mismatch():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER, batch={"client": RETH}), b=Provider(VELIA)))
    f = kinds(snap)["split_routing"]
    assert (f["level"], f["endpoints"]) == ("STRONG", ["a"])
    assert GETH in f["detail"] and RETH in f["detail"]
    assert snap["endpoints"][0]["evm"]["cross_check"]["differs_by"] == ["client_version"]


def test_batches_on_another_chain():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER, batch={"chain_id": 10})))
    assert snap["endpoints"][0]["evm"]["cross_check"]["differs_by"] == ["chain_id"]
    assert "Some of its calls reach another chain" in kinds(snap)["chain_mismatch"]["detail"]


def test_lagging_block_number():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER), stale=Provider(VELIA, height=lambda n: 39_999_000 + n)))
    f = kinds(snap)["block_lag"]
    assert f["endpoints"] == ["stale"] and 990 <= f["block_lag"] <= 1010
    assert snap["endpoints"][0]["evm"]["height_lag"] == 0


@pytest.mark.parametrize("limit, flagged", [(None, False), (5, True), ({"base": 5}, True), ({"ethereum": 5}, False), (1000, False)])
def test_block_lag_limit_is_configurable(limit, flagged):
    w = EvmWorld(a=Provider(HETZNER), b=Provider(VELIA, height=lambda n: 39_999_985 + n))
    assert ("block_lag" in kinds(evm_probe(w, evm_config(w, defaults={"max_block_lag": limit})))) is flagged


def test_blocks_made_while_we_ask_are_not_lag():
    """A shared clock: every call, to anyone, finds the chain 10 blocks further on."""
    clock = iter(range(0, 100_000, 10))
    w = EvmWorld(**{n: Provider(HETZNER, height=lambda _: 1000 + next(clock)) for n in "abc"})
    snap = evm_probe(w)
    assert [e["evm"]["height_lag"] for e in snap["endpoints"]] == [0, 0, 0]


def test_mixed_client_versions_behind_one_url():
    mix = Provider(HETZNER, client=lambda n: GETH if n % 2 else RETH, batch={"client": lambda n: GETH if n % 2 else RETH})
    f = kinds(evm_probe(EvmWorld(a=mix, b=Provider(VELIA))))["pool"]
    assert f["level"] == "INFERRED" and GETH in f["detail"] and RETH in f["detail"]


def test_wording_seen_in_the_first_live_run():
    """2026-12-28: "runs Geth, Geth", and one endpoint that "could still share one" with nobody."""
    v2 = GETH.replace("1.16.7", "1.16.8")
    snap = evm_probe(EvmWorld(a=Provider(HETZNER, client=lambda n: GETH if n % 2 else v2)))
    assert "runs Geth " in text(snap) and "Geth, Geth" not in text(snap)
    assert "EVM hides which node answers for a." in snap["summary"] and "still share" not in text(snap)


# ------------------------------------------------------------ the rest


def test_the_same_software_is_not_a_shared_node():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER), b=Provider(VELIA)))
    assert "shared_node" not in kinds(snap) and not any(d["reason"].startswith("shared") for d in snap["score"]["deductions"])


def test_shared_front_door_counts():
    w = EvmWorld(a=Provider(CLOUDFLARE), b=Provider(CLOUDFLARE2))
    snap = evm_probe(w, evm_config(w, failover={"primary": "a", "backups": ["b"]}))
    assert kinds(snap)["shared_asn"]["level"] == "STRONG"
    assert snap["score"]["value"] == 60  # -25 shared network, -15 nothing visible behind it
    assert code(snap) == ExitCode.PARTIAL and code(snap, "shared_asn") == ExitCode.SHARED
    md = render_markdown(snap, Redactor([]))
    assert "b: which nodes it uses can't be seen on this chain; at least 100% on a network the primary depends on" in md
    assert "getIdentity" not in md and "identity samples" not in md


def test_block_number_going_back():
    w = EvmWorld(a=Provider(HETZNER, height=lambda n: 5000 if n % 2 else 4990))
    f = kinds(evm_probe(w))["height_went_back"]
    assert f["level"] == "INFERRED" and "by up to 10" in f["detail"]


@pytest.mark.parametrize("change, why", [
    ({"batch": None}, "batches are not supported"),
    ({"client": None}, "method not available"),
])
def test_an_unusable_cross_check_is_never_a_pass(change, why):
    f = kinds(evm_probe(EvmWorld(a=Provider(HETZNER, **change))))["cross_check_incomplete"]
    assert f["level"] == "UNKNOWN" and why in f["detail"]


def test_syncing_and_unverified_chain():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER, syncing={"currentBlock": "0x1"}, chain_id=None)))
    assert {"syncing", "chain_unverified"} <= kinds(snap).keys()


def test_refused_endpoint():
    snap = evm_probe(EvmWorld(a=Provider(HETZNER), dead=Provider(VELIA, status=403)))
    assert kinds(snap)["unreachable"]["endpoints"] == ["dead"]
    assert snap["score"]["value"] is None


@pytest.mark.parametrize("value, want", [
    ("0x1b4", 436), ("0x0", 0), ("0xffffffffffffffff", 2**64 - 1), ("0x1ffffffffffffffff", None), ("0x", None), ("1b4", None),
    (436, None), (None, None), (True, None), ("0x1b4\n", None), ("0x-1", None), ([], None),
])
def test_quantity(value, want):
    assert quantity(value) == want


@pytest.mark.parametrize("junk", [[], {}, 5, True, "x", ["0x1"], "0x" + "f" * 400, "<b>](x)", "\x1b[2J"])
def test_junk_replies_dont_break_a_run(junk):
    p = Provider(HETZNER)
    p.reply = lambda body: __import__("httpx").Response(200, json=[{"jsonrpc": "2.0", "id": c["id"], "result": junk} for c in body]
                                                        if isinstance(body, list) else {"jsonrpc": "2.0", "id": body["id"], "result": junk})
    half = Provider(VELIA, chain_id=junk, client=junk, syncing=junk)
    snap = evm_probe(EvmWorld(a=p, b=half))
    json.dumps(snap)
    assert snap["endpoints"][0]["status"] == "unknown"
    assert "\x1b" not in render_markdown(snap, Redactor([])) + render_html(snap, Redactor([]))


def test_only_the_allowed_read_calls_are_sent():
    w = EvmWorld(a=Provider(HETZNER), b=Provider(VELIA))
    snap = evm_probe(w)
    assert {p["method"] for p in w.rpc_payloads} == {"eth_chainId", "eth_blockNumber", "eth_syncing", "web3_clientVersion"}
    assert snap["request_budget"]["by_endpoint"]["a"] <= 60
    client = RpcClient(evm_config(w).endpoints[0], w.client(), methods={"eth_chainId"})
    with pytest.raises(ValueError, match="allow list"):
        client.call("eth_sendRawTransaction")


# ------------------------------------------------------------ several chains in one config


def test_chains_are_judged_apart():
    w = EvmWorld(base_a=Provider(HETZNER), base_b=Provider(VELIA),
                 eth_a=Provider(HETZNER, chain_id=1), eth_b=Provider(HETZNER, chain_id=1))
    eps = [{"name": h.split(".")[0], "url": f"https://{h}", "chain": "base" if h.startswith("base") else "ethereum"} for h in w.providers]
    snap = evm_probe(w, evm_config(w, endpoints=eps))
    shared = [f for f in snap["findings"] if f["type"] == "shared_asn"]
    assert [f["endpoints"] for f in shared] == [["eth-a", "eth-b"]] and shared[0]["chain"] == "ethereum"
    across = kinds(snap)["cross_chain_network"]
    assert across["level"] == "INFO" and across["chains"] == ["base", "ethereum"]
    assert snap["score"]["chain"] == "ethereum"
    assert {k: v["value"] for k, v in snap["scores_by_chain"].items()} == {"base": 85, "ethereum": 60}
    out = text(snap)
    assert "ethereum, the lowest of your chains" in out and "base: 85 / 100" in out


def test_solana_and_evm_together():
    w = EvmWorld(a=Provider(HETZNER), b=Provider(TERASWITCH))
    snap = evm_probe(w, evm_config(w, solana=True))
    sol = snap["endpoints"][2]
    assert sol["identities"][0]["location_label"] == "CONFIRMED"
    assert kinds(snap)["cross_chain_network"]["asn"] == 20326
    assert "shared_asn" not in kinds(snap)
    md = render_markdown(snap, Redactor([]))
    assert "| a (base) |" in md and "| official |" in md


def test_evm_without_a_chain_id_compares_the_endpoints():
    w = EvmWorld(a=Provider(HETZNER, chain_id=137), b=Provider(VELIA, chain_id=10))
    f = kinds(evm_probe(w, evm_config(w, chain="evm")))["chain_mismatch"]
    assert f["endpoints"] == ["a", "b"] and "137" in f["detail"] and "10" in f["detail"]


# ------------------------------------------------------------ config


def cfg(**ep):
    return parse_config({"endpoints": [{"name": "a", "url": "https://a.example", **ep}]})


def test_chain_defaults_to_solana():
    assert cfg().endpoints[0].chain == "solana"


def test_a_known_chain_id_is_that_chain():
    ep = cfg(chain="evm", chain_id=8453).endpoints[0]
    assert (ep.chain, ep.chain_id) == ("base", None)


@pytest.mark.parametrize("ep, why", [
    ({"chain": "bass"}, "chain must be one of"), ({"chain": None}, "chain must be one of"), ({"chain": ["base"]}, "chain must be one of"),
    ({"chain": "base", "chain_id": 1}, "only goes with"), ({"chain": "evm", "chain_id": "0x1"}, "whole number"),
    ({"ws_url": "https://a.example"}, r"ws\(s\)://"),
])
def test_bad_chain_settings(ep, why):
    with pytest.raises(ConfigError, match=why):
        cfg(**ep)


@pytest.mark.parametrize("value", [-1, True, "5", {"solana": 3}, {"base": -1}])
def test_bad_block_lag(value):
    with pytest.raises(ConfigError, match="max_block_lag"):
        parse_config({"defaults": {"max_block_lag": value}, "endpoints": [{"name": "a", "url": "https://a.example"}]})


def test_failover_stays_on_one_chain():
    w = EvmWorld(a=Provider(HETZNER))
    with pytest.raises(ConfigError, match="another chain"):
        evm_config(w, solana=True, failover={"primary": "a", "backups": ["official"]})
    with pytest.raises(ConfigError, match="not a Solana endpoint"):
        evm_config(w, defaults={"cluster_source": "a"})


def test_unknown_endpoint_keys_warn_but_load():
    c = cfg(chian="base")
    assert "chian" in c.warnings[0] and c.endpoints[0].chain == "solana"


def test_chain_names_in_a_url_are_not_masked():
    c = parse_config({"endpoints": [{"name": "a", "url": "https://rpc.example/ethereum/arbitrum-one/k3yk3yk3y", "chain": "ethereum"}]})
    assert c.secrets == ["k3yk3yk3y"]


# ------------------------------------------------------------ snapshots


def test_round_trip_and_drift(tmp_path):
    red = Redactor([])
    save(evm_probe(EvmWorld(a=Provider(HETZNER), b=Provider(VELIA))), tmp_path / "1.json", red)
    save(evm_probe(EvmWorld(a=Provider(HETZNER, chain_id=lambda n: 8453 if n % 2 else 10), b=Provider(TERASWITCH))), tmp_path / "2.json", red)
    one, two = load(tmp_path / "1.json"), load(tmp_path / "2.json")
    assert not diff(one, one)["drift"]
    changes = " ".join(diff(one, two)["changes"])
    assert "a: chain ID [8453] -> [10, 8453]" in changes and "b: front door {AS29066} -> {AS20326}" in changes


@pytest.mark.parametrize("part", [{"evm": []}, {"evm": {"chain_ids": [3]}}, {"evm": {"chain_ids": {}}}, {"ws": "x"}, {"chain": 7}])
def test_damaged_snapshot_is_refused(tmp_path, part):
    snap = evm_probe(EvmWorld(a=Provider(HETZNER)))
    snap["endpoints"][0].update(part)
    save(snap, tmp_path / "s.json", Redactor([]))
    with pytest.raises(ValueError, match="malformed"):
        load(tmp_path / "s.json")


def test_a_solana_run_only_gains_the_chain_name():
    """No new findings, scores or RPC calls for a config written before EVM support."""
    w = FakeWorld()
    snap = run_probe(parse_config(copy.deepcopy(WORLD_CONFIG)), http=w.client(), sleep=lambda s: None)
    assert {e["chain"] for e in snap["endpoints"]} == {"solana"}
    assert not any("evm" in e or "ws" in e for e in snap["endpoints"])
    assert "scores_by_chain" not in snap and "chain" not in snap["score"]
    assert {p["method"] for p in w.rpc_payloads} == {"getIdentity", "getVersion", "getSlot", "getClusterNodes", "getVoteAccounts",
                                                     "minimumLedgerSlot"}
