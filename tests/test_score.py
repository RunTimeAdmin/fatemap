from fatemap.graph import analyze, exit_code

INC = {20326: [{"asn": 20326, "name": "TeraSwitch", "date": "2026-08-12", "summary": "routing failure"}]}


def ep(name, idents, front=None, cdn=False, status="ok"):
    return {
        "name": name, "status": status, "samples": 20,
        "identities": [
            {"identity": i, "count": int(s * 20), "share": s, "in_cluster": asn is not None or cluster,
             "backend": ({"asn": asn, "org": f"AS{asn} org", "city": city, "country": "US"} if asn else None),
             "location_label": "STRONG" if asn else "OPAQUE"}
            for (i, s, asn, city, cluster) in idents
        ],
        "front_door": {"asns": front or [], "cdn_front": cdn, "asn_info": []},
        "errors": [] if status == "ok" else [{"http_status": 403, "message": "nope"}],
    }


def deductions(res):
    return {d["reason"].split(" (")[0]: d["points"] for d in res["score"]["deductions"]}


def test_clean_setup_scores_100():
    eps = [ep("a", [("A", 1.0, 1, "X", True)], [1]), ep("b", [("B", 1.0, 2, "Y", True)], [2])]
    res = analyze(eps, {})
    assert res["score"]["value"] == 100 and res["score"]["deductions"] == []
    assert exit_code(eps, res["findings"], "shared_asn") == 0


def test_shared_node_scaled_by_overlap():
    eps = [ep("pn", [("S", 1.0, None, None, False)], [13335], cdn=True),
           ep("pk", [("P", 0.8, 29066, "F", True), ("S", 0.2, None, None, False)], [24940])]
    res = analyze(eps, {}, count_front=False)
    d = deductions(res)
    assert d["shared backend node"] == 8.0  # 40 * min(1.0, 0.2)
    assert any(f["type"] == "shared_node" and f["level"] == "CONFIRMED" for f in res["findings"])
    assert exit_code(eps, res["findings"], "confirmed_shared_node") == 1


def test_shared_node_does_not_double_charge_asn():
    eps = [ep("a", [("S", 1.0, 7, "X", True)]), ep("b", [("S", 1.0, 7, "X", True)])]
    res = analyze(eps, {}, count_front=False)
    d = deductions(res)
    assert d["shared backend node"] == 40.0
    assert "shared network" not in d
    assert "backends share a metro in different networks" not in d


def test_shared_asn_different_nodes():
    eps = [ep("a", [("A", 1.0, 7, "X", True)]), ep("b", [("B", 1.0, 7, "Y", True)])]
    res = analyze(eps, {}, count_front=False)
    assert deductions(res)["shared network"] == 25
    assert exit_code(eps, res["findings"], "confirmed_shared_node") == 0
    assert exit_code(eps, res["findings"], "shared_asn") == 1


def test_shared_front_door_counts_when_enabled():
    eps = [ep("a", [("A", 1.0, 1, "X", True)], [13335], cdn=True),
           ep("b", [("B", 1.0, 2, "Y", True)], [13335], cdn=True)]
    assert "shared network" in deductions(analyze(eps, {}, count_front=True))
    assert "shared network" not in deductions(analyze(eps, {}, count_front=False))


def test_metro_only_when_no_shared_asn():
    eps = [ep("a", [("A", 1.0, 1, "Ashburn", True)]), ep("b", [("B", 1.0, 2, "Ashburn", True)])]
    res = analyze(eps, {}, count_front=False)
    assert deductions(res)["backends share a metro in different networks"] == 10
    assert exit_code(eps, res["findings"], "shared_asn") == 0
    assert exit_code(eps, res["findings"], "any_inferred") == 1


def test_incident_network():
    eps = [ep("official", [("O", 1.0, 20326, "Pittsburgh", True)], [20326]),
           ep("other", [("B", 1.0, 2, "Y", True)], [2])]
    res = analyze(eps, INC)
    assert deductions(res)["dependency on a network with a known past incident"] == 10
    assert any(f["type"] == "incident_network" for f in res["findings"])


def test_refused_endpoint_gets_the_incident_finding_but_no_points():
    good = [ep("a", [("A", 1.0, 1, None, True)], [1]), ep("b", [("B", 1.0, 2, None, True)], [2])]
    refused = ep("refused", [], [20326], status="unknown")
    res = analyze([*good, refused], INC)
    assert [f["endpoints"] for f in res["findings"] if f["type"] == "incident_network"] == [["refused"]]
    assert deductions(res) == {"could not see behind 33% of samples": 5}
    # A working endpoint on the same network still costs the points, whichever comes first.
    good[0] = ep("a", [("A", 1.0, 20326, None, True)], [1])
    for eps in ([*good, refused], [refused, *good]):
        assert deductions(analyze(eps, INC))["dependency on a network with a known past incident"] == 10


def test_unknown_coverage_and_floor():
    eps = [ep("a", [("H", 1.0, None, None, False)]), ep("b", [("I", 1.0, None, None, False)])]
    assert deductions(analyze(eps, {}))["could not see behind 100% of samples"] == 15
    eps = [ep("x", [], status="unknown"), ep("y", [], status="unknown")]
    assert exit_code(eps, analyze(eps, {})["findings"], "shared_asn") == 2
    # floor at 0
    many = [ep(f"e{i}", [("S", 1.0, 20326, "P", True)], [20326]) for i in range(3)]
    many[1]["identities"][0]["identity"] = "T"
    res = analyze(many, INC)
    assert res["score"]["value"] >= 0


def test_partial_visibility_exit_3():
    eps = [ep("a", [("A", 0.5, 1, "X", True), ("H", 0.5, None, None, False)]), ep("b", [("B", 1.0, 2, "Y", True)])]
    res = analyze(eps, {}, count_front=False)
    assert exit_code(eps, res["findings"], "confirmed_shared_node") == 3
    assert deductions(res)["could not see behind 25% of samples"] == 3.8


def test_failover_exposure():
    eps = [ep("pn", [("S", 1.0, None, None, False)]),
           ep("pk", [("P", 0.8, 29066, "F", True), ("S", 0.2, None, None, False)])]
    res = analyze(eps, {}, {"primary": "pn", "backups": ["pk"]}, count_front=False)
    b = res["failover"]["backups"][0]
    assert b["node_share"] == 0.2
    assert any("20% of pk's getIdentity answers came from a node your primary" in s for s in res["summary"])


def _net(eps, **kw):
    return deductions(analyze(eps, {}, **{"count_front": False, **kw})).get("shared network")


def test_shared_network_is_scaled_by_overlap():
    a = ep("a", [("A", 1.0, 7, "X", True)])
    assert _net([a, ep("b", [("B", 0.1, 7, "Y", True), ("C", 0.9, 8, "Z", True)])]) == 2.5
    # two shared networks add up; the worst pair counts, not the sum of pairs
    b = ep("b", [("B", 0.4, 7, "Y", True), ("C", 0.6, 8, "Z", True)])
    c = ep("c", [("D", 0.4, 7, "Y", True), ("E", 0.2, 8, "Z", True), ("F", 0.4, 9, "W", True)])
    assert _net([b, c]) == 15.0
    assert _net([a, b, c]) == 15.0


def test_front_door_counts_as_a_full_share():
    a = ep("a", [("A", 1.0, 1, "X", True)], [7])
    assert _net([a, ep("b", [("B", 1.0, 2, "Y", True)], [7])], count_front=True) == 25.0
    assert _net([a, ep("b", [("B", 0.2, 7, "Y", True), ("C", 0.8, 2, "Y", True)])], count_front=True) == 5.0


def test_network_share_of_a_common_node_is_not_charged_twice():
    a = ep("a", [("S", 0.5, 7, "X", True), ("A", 0.5, 7, "X", True)])
    b = ep("b", [("S", 0.5, 7, "X", True), ("B", 0.5, 7, "X", True)])
    d = deductions(analyze([a, b], {}, count_front=False))
    assert d["shared backend node"] == 20.0 and d["shared network"] == 12.5


def test_uncertain_locations_do_not_add_to_network_overlap():
    b = ep("b", [("B", 0.2, 7, "Y", True), ("C", 0.8, 7, "Y", True)])
    b["identities"][1]["location_label"] = "INFERRED"
    assert _net([ep("a", [("A", 1.0, 7, "X", True)]), b]) == 5.0
