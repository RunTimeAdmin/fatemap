"""The identity cross-check, the "no score" rule, and drift that has to beat sampling luck."""

import itertools
import json
import random

import httpx
import pytest
from fakeworld import PN_A, PN_B, POCKET_A, SHARED_ID, WORLD_CONFIG, FakeWorld
from test_audit_fixes import OFFICIAL, POCKET, X, _client, config, ok, probe, terminal
from test_audit_fixes import run_cli as run_cli  # noqa: PLC0414  (fixture)
from test_score import ep

from fatemap.config import ConfigError, parse_config
from fatemap.crosscheck import CrossChecker
from fatemap.graph import analyze, exit_code, visibility
from fatemap.redact import Redactor
from fatemap.report import render_html, render_markdown
from fatemap.rpc import RequestBudget
from fatemap.snapshot import diff, load, save
from fatemap.stats import distance, p_value

PUBLICNODE = {"name": "publicnode", "url": "https://solana-rpc.publicnode.com"}


def full(*endpoints, **defaults):
    return {"version": 1, "defaults": {"samples": 20, "interval_ms": 0, "version_samples": 0, **defaults},
            "endpoints": list(endpoints)}


def by_type(res, kind):
    return [f for f in res["findings"] if f["type"] == kind]


def crossed(e, nodes, status="no_difference", fingerprints=()):
    """Add a cross-check to a test_score endpoint. nodes: (identity, share, asn)."""
    e["cross_check"] = {
        "status": status, "differs_by": ["identity"] if status == "differs" else [], "batched_answers": 8, "single_reads": 0,
        "single_reads_by_node": {}, "errors": [], "fingerprints": list(fingerprints),
        "nodes": [{"identity": i, "share": s, "count": round(s * 8), "in_cluster": asn is not None,
                   "backend": {"asn": asn, "org": f"org{asn}"} if asn else None, "location_label": "STRONG"} for i, s, asn in nodes]}
    return e


# --- RPC batches -------------------------------------------------------------------


def test_batch_answers_are_matched_by_id_not_position():
    def handler(req):
        a, b = json.loads(req.content)
        return httpx.Response(200, json=[{"id": b["id"], "result": 7}, {"id": a["id"], "result": {"identity": "N"}}])
    assert _client(handler).call_batch(["getIdentity", "minimumLedgerSlot"]).result == [{"identity": "N"}, 7]


def test_batch_with_a_failed_or_missing_call_gives_none_there():
    def handler(req):
        a, b = json.loads(req.content)
        return httpx.Response(200, json=["junk", {"id": a["id"], "result": 1}, {"id": b["id"], "error": {"code": 1}}])
    assert _client(handler).call_batch(["getSlot", "minimumLedgerSlot"]).result == [1, None]


@pytest.mark.parametrize("response", [
    lambda: ok({"identity": "N"}), lambda: httpx.Response(500, json=[]), lambda: httpx.Response(400, text="no batches"),
])
def test_anything_but_a_list_is_a_refused_batch(response):
    assert not _client(lambda r: response(), max_attempts=1).call_batch(["getIdentity", "minimumLedgerSlot"]).ok


def test_batch_is_counted_per_call_and_only_reads_are_allowed():
    budget = RequestBudget()
    c = _client(lambda r: httpx.Response(200, json=[]), budget=budget)
    c.call_batch(["getIdentity", "minimumLedgerSlot"])
    assert budget.total == 2
    with pytest.raises(ValueError):
        c.call_batch(["getIdentity", "sendTransaction"])


# --- the check itself ----------------------------------------------------------------


def test_publicnode_case_is_flagged_with_the_real_nodes():
    snap = probe(full(PUBLICNODE, OFFICIAL))
    cc = snap["endpoints"][0]["cross_check"]
    assert cc["status"] == "differs" and cc["differs_by"] == ["identity"]
    assert {i["identity"] for i in cc["nodes"]} == {PN_A, PN_B} and cc["batched_answers"] == 8
    assert cc["single_reads"] == 8 and set(cc["single_reads_by_node"]) <= {PN_A, PN_B} and sum(cc["single_reads_by_node"].values()) == 8
    [f] = by_type(snap, "serving_node_differs")
    assert f["level"] == "STRONG" and "2r1F… 100% (not in the public node list)" in f["detail"] and "AS395201" in f["detail"]
    assert "publicnode served the other calls we checked from different nodes" in " ".join(snap["summary"])
    assert snap["endpoints"][1]["cross_check"]["status"] == "no_difference"


def test_shared_node_finding_says_when_the_cross_check_doubts_it():
    snap = probe(full(PUBLICNODE, POCKET))
    [f] = by_type(snap, "shared_node")
    assert f["level"] == "INFERRED" and f["identity"] == SHARED_ID and f["doubted_by_cross_check"] == ["publicnode"]
    assert "publicnode, pocket returned the same node identity" in f["detail"]
    assert "doesn't show that your other calls share a node" in f["detail"]
    assert "did not turn up in publicnode's cross-check" in " ".join(snap["summary"])


def doubted_trio():
    a = crossed(ep("a", [("H", 1.0, None, None, False)]), [("S", 1.0, 7)], "differs")
    b = ep("b", [("H", 0.5, None, None, False), ("T", 0.5, 8, None, True)])
    c = ep("c", [("H", 1.0, None, None, False)])
    return a, b, c


def test_doubted_node_is_a_lead_everywhere_but_still_costs_points_and_exits_1():
    a, b, _ = doubted_trio()
    res = analyze([a, b], {}, {"primary": "a", "backups": ["b"]}, count_front=False)
    text = " ".join(res["summary"])
    assert "Treat it as a lead, not a shared node" in text
    assert "your primary" not in text and "Largest shared group" not in text and res["largest_shared_group"] is None
    assert res["failover"]["backups"][0]["node_doubted"] is True
    assert res["score"]["deductions"][0]["points"] == 20.0
    assert exit_code([a, b], res["findings"], "confirmed_shared_node") == 1
    assert "share backend node" not in " ".join(analyze([a, b], {}, count_front=False)["summary"])


def test_two_undisputed_endpoints_keep_a_shared_node_confirmed():
    res = analyze(list(doubted_trio()), {}, {"primary": "c", "backups": ["b", "a"]}, count_front=False)
    [f] = by_type(res, "shared_node")
    assert f["level"] == "CONFIRMED" and f["doubted_by_cross_check"] == ["a"]
    assert res["largest_shared_group"]["endpoints"] == ["b", "c"]
    assert [x["node_doubted"] for x in res["failover"]["backups"]] == [False, True]
    assert "50% of b's getIdentity answers came from a node your primary (c) also uses." in res["summary"]


def test_largest_group_prefers_undisputed_evidence():
    a = crossed(ep("a", [("H", 1.0, None, None, False)]), [("S", 1.0, 7)], "differs")
    b = ep("b", [("H", 0.5, None, None, False), ("T", 0.5, 7, None, True)])
    assert analyze([a, b], {}, count_front=False)["largest_shared_group"]["key"] == "AS7"


def test_refused_batches_stop_after_two_and_are_reported():
    world = FakeWorld()
    snap = probe(full(POCKET, OFFICIAL), lambda r: world.requests.append(r))
    cc = snap["endpoints"][0]["cross_check"]
    batches = [r for r in world.requests if r.url.host == "solana.api.pocket.network" and r.content.startswith(b"[")]
    assert cc["status"] == "unavailable" and len(batches) == 2 and cc["single_reads"] == 8
    [f] = by_type(snap, "cross_check_incomplete")
    assert f["endpoints"] == ["pocket"] and "missing or empty method" in f["detail"]


def test_cross_check_can_be_turned_off_and_is_validated():
    world = FakeWorld()
    snap = probe(full(PUBLICNODE, cross_check=0), lambda r: world.requests.append(r))
    assert snap["endpoints"][0]["cross_check"] is None and not by_type(snap, "cross_check_incomplete")
    assert not any(b"minimumLedgerSlot" in r.content for r in world.requests)
    with pytest.raises(ConfigError):
        parse_config(full(X, cross_check=-1))


def _checker(single, batched, samples=20, rounds=8):
    """CrossChecker fed by two iterators: single slots, and (identity, slot) pairs."""
    def handler(req):
        body = json.loads(req.content)
        if isinstance(body, dict):
            return ok(next(single))
        who, slot = next(batched)
        return httpx.Response(200, json=[{"id": body[0]["id"], "result": {"identity": who}}, {"id": body[1]["id"], "result": slot}])
    c = CrossChecker(_client(handler), rounds, samples, 0, lambda s: None)
    for i in range(samples):
        c.after_sample(i)
    return c


def ids(**counts):
    return [{"identity": k, "count": n} for k, n in counts.items()]


def test_same_names_but_other_fingerprints_is_flagged():
    c = _checker(itertools.repeat(500), itertools.repeat(("A", 900)))
    r = c.result(ids(A=20))
    assert r["status"] == "differs" and r["differs_by"] == ["fingerprint"] and r["single_reads_by_node"] == {}
    f = by_type(analyze([{**ep("a", [("A", 1.0, 1, None, True)]), "cross_check": r}]), "serving_node_differs")
    assert "other nodes appear to serve them" in f[0]["detail"]


def test_fingerprint_shown_by_two_nodes_names_neither():
    r = _checker(itertools.repeat(900), itertools.cycle([("A", 900), ("B", 900)])).result(ids(A=10, B=10))
    assert r["status"] == "no_difference" and r["single_reads_by_node"] == {}


def test_a_random_pool_is_rarely_flagged():
    rng, flagged = random.Random(3), 0
    pool = [("A", 1), ("B", 2), ("C", 3), ("D", 4)]
    for _ in range(50):
        plain = [rng.choice(pool)[0] for _ in range(20)]
        c = _checker((rng.choice(pool)[1] for _ in itertools.count()), (rng.choice(pool) for _ in itertools.count()))
        flagged += c.result(ids(**{k: plain.count(k) for k in set(plain)}))["status"] == "differs"
    assert flagged <= 3


def test_too_few_answers_is_not_a_pass():
    r = _checker(itertools.repeat(1), itertools.repeat(("B", 1)), samples=2, rounds=2).result(ids(A=2))
    assert r["status"] == "too_few"


def test_junk_answers_do_not_crash():
    r = _checker(itertools.cycle([True, "x", None, -1, 0]), itertools.repeat((["A"], {}))).result(ids(A=20))
    assert r["status"] == "unavailable" and r["fingerprints"] == [] and {e["call"]: e["message"] for e in r["errors"] if e["call"] == "batch"} == {"batch": "batch had no identity in it"}


def test_rounds_are_spread_between_samples_and_capped():
    seen = []
    c = CrossChecker(None, 8, 20, 0)
    c._round = lambda: seen.append(1)
    marks = []
    for i in range(20):
        c.after_sample(i)
        marks.append(len(seen))
    assert len(seen) == 8 and marks[9] == 4
    assert CrossChecker(None, 8, 3, 0).rounds == 3


# --- what the findings do with it -------------------------------------------------------


def test_node_only_the_cross_check_saw_counts_as_shared():
    a = crossed(ep("a", [("H", 1.0, None, None, False)]), [("B", 1.0, 7)], "differs")
    b = ep("b", [("B", 0.5, 7, None, True), ("C", 0.5, 8, None, True)])
    res = analyze([a, b], {}, {"primary": "a", "backups": ["b"]}, count_front=False)
    [f] = by_type(res, "shared_node")
    assert f["level"] == "CONFIRMED" and "a 100% of batched calls, b 50%" in f["detail"] and not f["doubted_by_cross_check"]
    assert res["score"]["deductions"][0]["points"] == 20.0
    assert res["failover"]["backups"][0]["node_share"] == 0.5
    assert exit_code([a, b], res["findings"], "confirmed_shared_node") == 1


def test_network_only_the_cross_check_saw_counts_as_shared_and_as_incident():
    a = crossed(ep("a", [("H", 1.0, None, None, False)]), [("B", 1.0, 7)], "differs")
    b = ep("b", [("C", 1.0, 7, None, True)])
    res = analyze([a, b], {7: [{"asn": 7, "name": "N", "date": "D", "summary": "s"}]}, count_front=False)
    [f] = by_type(res, "shared_asn")
    assert "a: backend 100% of batched calls" in f["detail"] and f["org"]
    assert any(d["points"] == 25 for d in res["score"]["deductions"])  # full overlap, seen only in batches
    assert any("for 100% of batched calls" in x["detail"] for x in by_type(res, "incident_network"))
    assert exit_code([a, b], res["findings"], "confirmed_shared_node") == 3  # a shared network still doesn't fail CI


def test_backup_batched_exposure_is_reported():
    a, b = ep("a", [("P", 1.0, 1, None, True)]), crossed(ep("b", [("Q", 1.0, 2, None, True)]), [("P", 0.25, 1), ("R", 0.75, 1)])
    res = analyze([a, b], {}, {"primary": "a", "backups": ["b"]}, count_front=False)
    x = res["failover"]["backups"][0]
    assert (x["node_share"], x["cross_node_share"], x["cross_asn_share"]) == (0, 0.25, 1.0)
    assert "25% of b's batched answers came from a node your primary (a) also uses." in res["summary"]


def test_same_fingerprint_is_only_a_hint():
    a = crossed(ep("a", [("A", 1.0, 1, None, True)]), [("A", 1.0, 1)], fingerprints=[5, 6])
    b = crossed(ep("b", [("B", 1.0, 2, None, True)]), [], "unavailable", fingerprints=[6])
    res = analyze([a, b], {})
    assert by_type(res, "shared_fingerprint")[0]["level"] == "INFERRED" and res["score"]["value"] == 100
    assert exit_code([a, b], res["findings"], "shared_asn") == 0
    assert exit_code([a, b], res["findings"], "any_inferred") == 1
    b["cross_check"]["fingerprints"] = [7]
    assert not by_type(analyze([a, b], {}), "shared_fingerprint")


def test_visibility_uses_nodes_from_the_cross_check():
    seen, hidden = ("A", 1.0, 1, None, True), ("H", 1.0, None, None, False)
    assert visibility(crossed(ep("a", [seen]), [("H", 1.0, None)])) == "PARTIAL"   # not clean
    assert visibility(crossed(ep("a", [hidden]), [("A", 1.0, 1)])) == "PARTIAL"
    assert visibility(crossed(ep("a", [seen]), [("A", 1.0, 1)])) == "VISIBLE"
    assert visibility(crossed(ep("a", [hidden]), [("I", 1.0, None)])) == "OPAQUE"


def test_reports_show_the_cross_check():
    snap = probe({**WORLD_CONFIG, "failover": {"primary": "official", "backups": ["publicnode"]}})
    md = render_markdown(snap, Redactor())
    assert "up to 8 cross-check rounds" in md and "- publicnode, asked in batches: 0% on a node the primary uses" in md
    assert "<li>publicnode, asked in batches" in render_html(snap, Redactor())


# --- no score without two working endpoints --------------------------------------------


@pytest.mark.parametrize("eps, answered", [
    ([ep("a", [], status="unknown"), ep("b", [], status="unknown")], 0),
    ([ep("a", [("A", 1.0, 1, None, True)]), ep("b", [], status="unknown")], 1),
    ([ep("a", [("A", 1.0, 1, None, True)])], 1),
])
def test_no_score_unless_two_endpoints_answer(eps, answered):
    sc = analyze(eps, {})["score"]
    assert sc["value"] is None and sc["deductions"] == [] and f"{answered} of {len(eps)} did" in sc["reason"]


def test_no_score_is_shown_saved_and_compared(tmp_path, run_cli, capsys):
    rc, snap = run_cli(config(OFFICIAL))
    assert rc == 0 and snap["score"]["value"] is None
    assert "No redundancy score  (needs at least two endpoints that answer; 1 of 1 did)" in terminal(snap)
    assert "**No redundancy score** (needs at least two" in render_markdown(snap, Redactor())
    save(snap, tmp_path / "s.json", Redactor())
    assert load(tmp_path / "s.json")["score"]["value"] is None
    import fatemap.cli as cli
    assert cli.main(["diff", str(tmp_path / "s.json"), str(tmp_path / "s.json")]) == 0
    assert "Score: none -> none" in capsys.readouterr().out


# --- drift has to beat luck -------------------------------------------------------------


POOL = {"A": 0.45, "B": 0.25, "C": 0.2, "D": 0.1}


def draw(rng, pool, n):
    out = rng.choices(list(pool), list(pool.values()), k=n)
    return {"endpoints": [ep_counts({k: out.count(k) for k in set(out)})], "findings": [], "score": {"value": 1}}


def ep_counts(counts, name="p"):
    n = sum(counts.values())
    return {"name": name, "status": "ok", "samples": n, "front_door": {}, "cross_check": None,
            "identities": [{"identity": k, "count": c, "share": c / n, "backend": {"asn": 1}} for k, c in counts.items()]}


@pytest.mark.parametrize("n", [20, 100])
def test_unchanged_pool_rarely_drifts(n):
    rng = random.Random(n)
    assert sum(diff(draw(rng, POOL, n), draw(rng, POOL, n))["drift"] for _ in range(50)) <= 3  # was 97% and 38%


def test_real_pool_change_is_caught():
    rng = random.Random(1)
    moved = {"A": 0.0, "B": 0.25, "C": 0.1, "E": 0.65}
    assert sum(diff(draw(rng, POOL, 20), draw(rng, moved, 20))["drift"] for _ in range(50)) >= 45


def test_tiny_but_certain_move_is_not_drift():
    a, b = ({"endpoints": [ep_counts(c)], "findings": []} for c in ({"A": 1500, "B": 1500}, {"A": 1650, "B": 1350}))
    assert p_value({"A": 1500, "B": 1500}, {"A": 1650, "B": 1350}) < 0.01 and not diff(a, b)["drift"]


def test_too_few_samples_says_so():
    a, b = ({"endpoints": [ep_counts(c)], "findings": []} for c in ({"A": 3}, {"B": 3}))
    d = diff(a, b)
    assert not d["drift"] and "3 and 3 answers are too few to tell" in d["notes"][0]


def _finding(**kw):
    return {"level": "CONFIRMED", "type": "shared_node", "endpoints": ["p", "q"], "identity": "A", "detail": "shared A", **kw}


def test_shared_node_missed_by_luck_is_a_note_not_drift(capsys):
    q = ep_counts({"A": 20}, "q")
    old = {"endpoints": [ep_counts({"A": 1, "B": 19}), q], "findings": [_finding()]}
    new = {"endpoints": [ep_counts({"B": 20}), q], "findings": []}
    d = diff(old, new)
    assert not d["drift"] and "it may still be there" in d["notes"][0]
    d = diff(new, old)
    assert not d["drift"] and d["notes"] == ["seen this time, not last time: shared A"]


def test_shared_finding_with_the_same_nodes_seen_is_drift():
    # Both runs saw every node; the finding changed because the network map or incident list did.
    eps = [ep_counts({"A": 20}), ep_counts({"C": 20}, "q")]
    f = _finding(type="shared_asn", asn=1, identity=None)
    assert diff({"endpoints": eps, "findings": []}, {"endpoints": eps, "findings": [f]})["new_findings"] == [f]


def test_front_door_finding_is_never_called_luck():
    # Node A was only drawn in the new run, but the front door alone ties p to AS1.
    new_p, q = ep_counts({"A": 1, "B": 19}), ep_counts({"C": 20}, "q")
    new_p["identities"][1]["backend"] = None
    old_p = {**new_p, "identities": ep_counts({"B": 20})["identities"]}
    for e in (new_p, old_p):
        e["front_door"] = {"asns": [1]}
    f = _finding(type="shared_asn", asn=1, identity=None)
    assert diff({"endpoints": [old_p, q], "findings": []}, {"endpoints": [new_p, q], "findings": [f]})["new_findings"] == [f]


def test_stats_basics():
    assert distance({"A": 1}, {"A": 9}) == 0 and distance({"A": 1}, {"B": 1}) == 1 and p_value({}, {"A": 1}) == 1
    assert p_value({"A": 20}, {"B": 8}) < 0.001 < 0.05 < p_value({"A": 4}, {"A": 3, "B": 1})
    assert p_value({"A": 12, "B": 8}, {"A": 5, "B": 15}) == p_value({"A": 12, "B": 8}, {"A": 5, "B": 15})


def test_pocket_reads_need_no_batch():
    assert probe(full(POCKET))["endpoints"][0]["identities"][0]["identity"] == POCKET_A


def test_scattered_batch_failures_do_not_stop_the_check():
    turn = itertools.count()

    def handler(req):
        body = json.loads(req.content)
        if isinstance(body, dict):
            return ok(5)
        if next(turn) % 2:
            return httpx.Response(400, text="busy")
        return httpx.Response(200, json=[{"id": body[0]["id"], "result": {"identity": "A"}}, {"id": body[1]["id"], "result": 5}])
    c = CrossChecker(_client(handler), 8, 8, 0, lambda s: None)
    for i in range(8):
        c.after_sample(i)
    assert sum(c.batched.values()) == 4


def test_diff_prints_what_it_did_not_count(tmp_path, capsys):
    import fatemap.cli as cli
    old = probe(config(OFFICIAL))
    new = json.loads(json.dumps(old))
    new["endpoints"][0]["identities"][0]["identity"] = "Z" * 44
    for name, s in (("a", old), ("b", new)):
        save(s, tmp_path / name, Redactor())
    assert cli.main(["diff", str(tmp_path / "a"), str(tmp_path / "b")]) == 0
    out = capsys.readouterr().out
    assert "No drift." in out and "Not counted as drift" in out and "too few to tell from luck" in out.replace("\n", " ")
