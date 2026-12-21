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
