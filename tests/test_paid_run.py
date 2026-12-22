"""What the first keyed run (Helius, Alchemy, official; 2026-12-21) showed the report was missing."""

import itertools
import json

import httpx
import pytest
from fakeworld import OFFICIAL_ID, POCKET_A, FakeWorld
from test_crosscheck import _checker, _client, ids
from test_score import INC, ep

from fatemap.config import ConfigError, parse_config
from fatemap.crosscheck import CrossChecker
from fatemap.graph import analyze, exit_code, visibility
from fatemap.probe import run_probe
from fatemap.redact import Redactor
from fatemap.report import render_markdown

V = "HEL1USvalidator"


def found(res, kind):
    return [f for f in res["findings"] if f["type"] == kind]


def validator_ep(name="helius", front=None, asn=20326):
    e = ep(name, [(V, 1.0, asn, None, True)], front)
    e["identities"][0] |= {"validator_stake_sol": 16293659, "location_label": "INFERRED"}
    return e


def agreed(e):
    nodes = [dict(i) for i in e["identities"]]
    e["cross_check"] = {"status": "no_difference", "nodes": nodes, "batched_answers": 8, "single_reads": 8}
    return e


def official():
    return ep("official", [("O", 1.0, 20326, None, True)], [20326])


def test_probe_marks_a_staked_validator_and_only_hints_at_its_location():
    world = FakeWorld()
    world.stakes = {OFFICIAL_ID: 16_293_659 * 10**9}
    cfg = parse_config({"version": 1, "defaults": {"interval_ms": 0}, "endpoints": [
        {"name": "official", "url": "https://api.mainnet-beta.solana.com"},
        {"name": "publicnode", "url": "https://solana-rpc.publicnode.com"}]})
    snap = run_probe(cfg, http=world.client(), sleep=lambda s: None, system_resolver=lambda h: [])
    [i] = snap["endpoints"][0]["identities"]
    assert i["validator_stake_sol"] == 16293659
    [f] = found(snap, "validator_identity")
    assert f["endpoints"] == ["official"] and f["level"] == "INFERRED" and "16,293,659 SOL" in f["detail"]
    assert "a staked validator's address" in render_markdown(snap, Redactor())


def test_a_voting_node_in_a_rotating_pool_is_left_alone():
    world = FakeWorld()
    world.stakes = {POCKET_A: 10**12}
    cfg = parse_config({"version": 1, "defaults": {"interval_ms": 0}, "endpoints": [
        {"name": "official", "url": "https://api.mainnet-beta.solana.com"},
        {"name": "pocket", "url": "https://solana.api.pocket.network"}]})
    snap = run_probe(cfg, http=world.client(), sleep=lambda s: None, system_resolver=lambda h: [])
    a = next(i for i in snap["endpoints"][1]["identities"] if i["identity"] == POCKET_A)
    assert a["location_label"] == "STRONG" and "validator_stake_sol" not in a and not found(snap, "validator_identity")


def test_validator_identity_leaves_the_front_door_evidence_standing():
    res = analyze([agreed(validator_ep(front=[20326])), official()], INC, {"primary": "helius", "backups": ["official"]})
    [shared] = found(res, "shared_asn")
    assert shared["level"] == "STRONG" and "helius: front door; official: front door + backend 100%" in shared["detail"]
    inc = next(f for f in found(res, "incident_network") if f["endpoints"] == ["helius"])
    assert inc["level"] == "STRONG" and "(TeraSwitch) through its front door," in inc["detail"]
    assert res["score"]["value"] == 58  # 65 before Dec 22, when a fixed validator name counted as seeing the node
    how = "(official: front door + backend; helius: front door)"
    assert f"100% of official's samples depend on a network your primary (helius) also depends on {how}." in res["summary"]
    assert "2 of your 2 endpoints depend on AS20326 (AS20326 org) (helius: front door; official: front door + backend)." \
        in res["summary"]
    assert "helius's front door is on AS20326 (TeraSwitch), the network behind the 2026-08-12 incident." in res["summary"]
    assert "official runs on AS20326 (TeraSwitch), the network behind the 2026-08-12 incident." in res["summary"]
    assert not any("helius runs on" in x for x in res["summary"])


def test_a_fixed_validator_name_is_not_a_clean_bill():
    other = ep("other", [("B", 1.0, 7, None, True)], [7])
    e = validator_ep(front=[1])
    e["cross_check"] = {"status": "partial", "nodes": [dict(i) for i in e["identities"]]}
    res = analyze([e, other], {})
    assert visibility(e) == "OPAQUE" and res["score"]["value"] == 92  # 15 points x half the samples
    assert exit_code([e, other], res["findings"], "confirmed_shared_node") == 3
    assert not any("hides its backend" in x for x in res["summary"])  # the validator line already covers it
    assert any(x.startswith("helius names the same staked validator") for x in res["summary"])


def test_the_dec_21_run_scores_60():
    alchemy = ep("alchemy", [("A", 0.5, 16276, None, True), ("B", 0.5, 16276, None, True)], [16276])
    res = analyze([agreed(validator_ep(front=[20326])), alchemy, official()], INC)
    assert [d["points"] for d in res["score"]["deductions"]] == [25, 10, 5] and res["score"]["value"] == 60


def test_a_validator_you_reach_at_its_own_address_is_visible():
    e = validator_ep(front=[20326])
    e["identities"][0]["location_label"] = "CONFIRMED"  # DNS address == gossip address
    assert visibility(e) == "VISIBLE"


def test_validator_address_alone_is_only_a_hint():
    res = analyze([validator_ep(front=[1]), official()], INC, {"primary": "helius", "backups": ["official"]})
    [shared] = found(res, "shared_asn")
    assert shared["level"] == "INFERRED" and "helius: only through the staked validator it names" in shared["detail"]
    assert res["failover"]["backups"][0]["asn_share"] == 0 and res["failover"]["backups"][0]["asn_via"] == {}
    assert any(x.startswith("helius may depend on AS20326") for x in res["summary"])
    assert "shared network" not in str(res["score"]["deductions"])
    assert not found(res, "front_differs")


def test_agreement_is_reported():
    res = analyze([agreed(official())], {})
    [f] = found(res, "cross_check_agrees")
    assert f["level"] == "INFO" and "8 batched calls and 8 single reads" in f["detail"]


@pytest.mark.parametrize("asns, flagged", [((16276, 16276), True), ((16276, 7), False), ((16276, None), False)])
def test_pool_in_one_network_is_flagged(asns, flagged):
    e = ep("alchemy", [("A", 0.5, asns[0], None, True), ("B", 0.5, asns[1], None, True)])
    res = analyze([e, official()], {})
    assert bool(found(res, "single_network_pool")) is flagged
    assert ("alchemy is a pool, but every node we saw is in one network, AS16276." in res["summary"]) is flagged


def test_one_node_is_not_a_pool():
    assert not found(analyze([official()], {}), "single_network_pool")


def test_stale_failover_says_what_to_do():
    with pytest.raises(ConfigError, match="names 'publicnode', but your endpoints are helius, alchemy.*delete the failover block"):
        parse_config({"version": 1, "failover": {"primary": "publicnode"}, "endpoints": [
            {"name": "helius", "url": "https://a.test"}, {"name": "alchemy", "url": "https://b.test"}]})


@pytest.mark.parametrize("junk, said", [(0, "answered 0"), (None, "answered NoneType"), ("k3y", "answered str")])
def test_fixed_identity_with_no_usable_slots_is_partial_not_a_pass(junk, said):
    asked = []

    def slots():
        while True:
            asked.append(1)
            yield junk
    r = _checker(slots(), itertools.repeat((V, junk))).result(ids(**{V: 20}))
    assert r["status"] == "partial" and r["single_reads"] == 0 and len(asked) == 2  # no point asking again
    [f] = found(analyze([{**validator_ep(), "cross_check": {**r, "nodes": []}}], {}), "cross_check_incomplete")
    assert f["level"] == "UNKNOWN" and said in f["detail"] and "k3y" not in f["detail"]


def test_slots_only_on_one_side_is_partial():
    assert _checker(itertools.repeat(5), itertools.repeat(("A", 0))).result(ids(A=20))["status"] == "partial"
    assert _checker(itertools.repeat(0), itertools.repeat(("A", 5))).result(ids(A=20))["status"] == "partial"


def test_failed_single_read_keeps_its_own_error():
    def handler(req):
        body = json.loads(req.content)
        if isinstance(body, dict):
            return httpx.Response(403, json={"error": {"code": -1, "message": "not on your plan"}})
        return httpx.Response(200, json=[{"id": body[0]["id"], "result": {"identity": "A"}}, {"id": body[1]["id"], "result": 5}])
    c = CrossChecker(_client(handler), 8, 20, 0, lambda s: None)
    for i in range(20):
        c.after_sample(i)
    r = c.result(ids(A=20))
    assert r["status"] == "partial" and [e["message"] for e in r["errors"]] == ["not on your plan"]


def test_split_batches_name_no_node():
    # Value 7 came back next to both A and B, so B's value 9 can't be trusted to be B's either.
    r = _checker(itertools.repeat(9), itertools.cycle([("A", 7), ("B", 7), ("B", 9), ("A", 9)])).result(ids(A=10, B=10))
    assert r["batch_may_be_split"] is True and r["single_reads_by_node"] == {}
