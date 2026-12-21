"""Mock integration: the whole pipeline against the offline fake world."""


from fakeworld import OFFICIAL_ID, SHARED_ID, WORLD_CONFIG, FakeWorld

from fatemap.config import parse_config
from fatemap.graph import exit_code
from fatemap.probe import run_probe


def probe(cfg_dict=WORLD_CONFIG):
    w = FakeWorld()
    cfg = parse_config(cfg_dict)
    snap = run_probe(cfg, http=w.client(), sleep=lambda s: None, system_resolver=lambda h: ["198.18.128.9"])
    return w, cfg, snap


def by_name(snap):
    return {e["name"]: e for e in snap["endpoints"]}


def test_reproduces_dec21_findings():
    w, cfg, snap = probe()
    eps = by_name(snap)

    off = eps["official"]
    assert off["identities"][0]["identity"] == OFFICIAL_ID and off["identities"][0]["share"] == 1.0
    assert off["identities"][0]["backend"]["asn"] == 20326
    assert off["identities"][0]["location_label"] == "CONFIRMED"  # DNS == gossip

    pn = eps["publicnode"]
    assert pn["identities"][0]["identity"] == SHARED_ID and pn["identities"][0]["in_cluster"] is False
    assert pn["front_door"]["cdn_front"] and 13335 in pn["front_door"]["asns"]

    pk = eps["pocket"]
    shares = {i["identity"]: i["share"] for i in pk["identities"]}
    assert shares[SHARED_ID] == 0.2
    assert pk["front_door"]["asns"] == [24940]
    assert {i["backend"]["asn"] for i in pk["identities"] if i.get("backend")} == {29066, 3269}
    assert len(pk["versions"]) == 3

    for n in ("drpc", "ankr", "onfinality"):
        assert eps[n]["status"] == "unknown"

    types = {(f["type"], f["level"]) for f in snap["findings"]}
    assert ("shared_node", "INFERRED") in types  # publicnode's cross-check names other nodes
    assert any(t == "incident_network" for t, _ in types)
    assert ("front_differs", "INFO") in types
    assert ("hidden_node", "OPAQUE") in types
    assert ("unreachable", "UNKNOWN") in types
    assert ("location_clue", "INFERRED") in types

    fo = snap["failover"]["backups"]
    assert fo[0]["name"] == "pocket" and fo[0]["node_share"] == 0.2

    assert exit_code(snap["endpoints"], snap["findings"], cfg.policy.fail_on) == 1
    assert 0 <= snap["score"]["value"] <= 100
    assert snap["cluster"]["node_count"] == 7


def test_refused_endpoint_not_counted_in_shared_network():
    # drpc is behind Cloudflare too, but it refused us, so it isn't live redundancy.
    _, _, snap = probe()
    assert not [f for f in snap["findings"] if f["type"] == "shared_asn" and f.get("asn") == 13335]


def test_two_working_cdn_fronts_share_fate():
    cfg = {**WORLD_CONFIG, "failover": None, "endpoints": [
        {"name": "publicnode", "url": "https://solana-rpc.publicnode.com"},
        {"name": "pn2", "url": "https://solana-rpc.publicnode.com/?x=1"},
    ]}
    _, _, snap = probe(cfg)
    assert [f for f in snap["findings"] if f["type"] == "shared_asn" and f.get("asn") == 13335]


def test_rpc_payloads_never_use_dict_params():
    w, _, _ = probe()
    assert w.rpc_payloads
    assert all(not isinstance(p.get("params"), dict) for p in w.rpc_payloads)


def test_only_read_methods():
    w, _, _ = probe()
    assert {p["method"] for p in w.rpc_payloads} <= {"getIdentity", "getVersion", "getSlot", "getClusterNodes",
                                                    "minimumLedgerSlot", "getVoteAccounts"}


def test_request_budget_recorded():
    _, _, snap = probe()
    rb = snap["request_budget"]
    assert rb["rpc_requests"] > 0 and rb["by_endpoint"]["onfinality"] == 9  # 3 samples x 3 attempts


def test_all_endpoints_down_exit_2():
    cfg = dict(WORLD_CONFIG)
    cfg = {**WORLD_CONFIG, "failover": None,
           "endpoints": [e for e in WORLD_CONFIG["endpoints"] if e["name"] in ("ankr", "onfinality")]}
    _, c, snap = probe(cfg)
    assert exit_code(snap["endpoints"], snap["findings"], c.policy.fail_on) == 2
