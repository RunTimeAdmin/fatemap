"""Layer 5: shared-fate graph, findings and the v0.1 redundancy score.

Pure functions over snapshot endpoint records, so every rule is unit-testable
without the network.

Design decisions that go beyond the v0.1 build doc (see README, "Scoring"):
- A shared node already implies a shared network, so the shared-ASN deduction
  only fires for DIFFERENT nodes (or front doors) in the same network.
  Otherwise one fact would be charged twice.
- Front doors are dependencies too. An endpoint fails if its front door OR its
  backend fails, so two vendors behind the same CDN or gateway network share
  fate even when their backends differ. Controlled by policy.count_front_door.
- Unknown coverage is weighted by sample share: a pool whose backends are 80%
  visible costs less than one we can't see into at all.
"""

from __future__ import annotations

from itertools import combinations
from typing import Any

from . import evm, ws
from .chains import chain_label
from .exitcodes import ExitCode

W_NODE = 40.0
W_ASN = 25.0
W_METRO = 10.0
W_INCIDENT = 10.0
W_BLIND = 15.0

# One getSlot per endpoint, taken back to back. ~400 ms per slot, so 150 slots is about a minute.
SLOT_LAG_WARN = 150

# EVM can't show which node answers, so "nothing flagged" there means "nothing seen", like a hidden Solana node.
# This is the only place that decides it: ExitCode.CLEAN here would make such a run pass.
EVM_UNFLAGGED = ExitCode.PARTIAL

STRONG_LEVELS = {"CONFIRMED", "STRONG"}


def short(identity: str, n: int = 4) -> str:
    return identity[:n] + "…" if identity and len(identity) > n else identity


def pct(x: float) -> str:
    return f"{round(x * 100)}%"


# ---------------------------------------------------------------- per endpoint


def cross_nodes(ep: dict) -> list[dict]:
    """Nodes that answered this endpoint's batched getIdentity calls (see crosscheck.py)."""
    return (ep.get("cross_check") or {}).get("nodes", [])


def is_validator(ident: dict) -> bool:
    """The endpoint names this one staked validator every time (see probe.py), so it may be a fixed answer."""
    return bool(ident.get("validator_stake_sol"))


def is_located(ident: dict) -> bool:
    """We know which network this node is in, and have reason to think it's the node that answers.

    A fixed validator name tells us where the validator is, not what serves the calls. The exception is
    CONFIRMED: the endpoint's own DNS address is that validator's address, so the calls do arrive there.
    """
    known = bool((ident.get("backend") or {}).get("asn"))
    return known and (not is_validator(ident) or ident.get("location_label") == "CONFIRMED")


def _views(ep: dict) -> list[dict[str, float]]:
    """Who answers, by how we asked: plain getIdentity first, then batched."""
    return [v for v in ({i["identity"]: i["share"] for i in ep.get("identities", [])},
                        {i["identity"]: i["share"] for i in cross_nodes(ep)}) if v]


def visible_share(ep: dict) -> float:
    if ep.get("status") != "ok":
        return 0.0
    return sum(i["share"] for i in ep.get("identities", []) if is_located(i))


def visibility(ep: dict) -> str:
    if ep.get("status") != "ok":
        return "UNKNOWN"
    v = visible_share(ep)
    cross = [is_located(i) for i in cross_nodes(ep)]
    if v <= 0 and not any(cross):
        return "OPAQUE"
    if v < 0.999 or not all(cross):
        return "PARTIAL"
    return "VISIBLE"


def asn_deps(ep: dict, count_front: bool) -> dict[int, list[dict]]:
    """ASN -> list of roles through which this endpoint depends on it."""
    deps: dict[int, list[dict]] = {}
    if ep.get("status") == "ok":
        for ident in ep.get("identities", []):
            b = ident.get("backend") or {}
            if b.get("asn"):
                deps.setdefault(b["asn"], []).append(
                    {"role": "backend", "identity": ident["identity"], "share": ident["share"],
                     "label": ident.get("location_label", "STRONG"),
                     **({"validator": True} if is_validator(ident) else {})}
                )
        known = {i["identity"] for i in ep.get("identities", [])}
        for ident in cross_nodes(ep):
            b = ident.get("backend") or {}
            if b.get("asn") and ident["identity"] not in known:
                deps.setdefault(b["asn"], []).append(
                    {"role": "cross_check", "identity": ident["identity"], "share": ident["share"],
                     "label": ident.get("location_label", "STRONG"),
                     **({"validator": True} if is_validator(ident) else {})}
                )
    fd = ep.get("front_door") or {}
    if count_front:
        labels: dict[int, set] = {}
        for info in fd.get("asn_info", []):
            labels.setdefault(info.get("asn"), set()).add(info.get("label"))
        for asn in fd.get("asns", []):
            # INFERRED only when no address in this network has agreeing sources.
            label = "INFERRED" if labels.get(asn) == {"INFERRED"} else "STRONG"
            deps.setdefault(asn, []).append(
                {"role": "front", "cdn": bool(fd.get("cdn_front")), "share": 1.0, "label": label}
            )
    return deps


def reached_by(roles: list[dict]) -> str:
    """How an endpoint depends on a network, in the words the findings use. '' = only a validator's address."""
    seen = {"front door" if r["role"] == "front" else "backend" for r in roles if not r.get("validator")}
    return " + ".join(x for x in ("front door", "backend") if x in seen)


# ---------------------------------------------------------------- analysis


def node_overlap(a: dict, b: dict) -> float:
    """Largest overlap between any two ways of asking."""
    return max((sum(min(sa[i], sb[i]) for i in sa.keys() & sb.keys()) for sa in _views(a) for sb in _views(b)),
               default=0.0)


def asn_overlap(a: dict, b: dict, asns: set[int], count_front: bool) -> float:
    """How much of two endpoints leans on the same networks: the smaller share per network, summed.

    A front door carries every request, so it counts as a full share. Overlap from one node both
    endpoints name is left out, because the shared-node deduction already charges it.
    """
    fronts = [set((e.get("front_door") or {}).get("asns", [])) if count_front else set() for e in (a, b)]
    home = {i["identity"]: (i.get("backend") or {}).get("asn") for e in (a, b)
            for i in [*e.get("identities", []), *cross_nodes(e)] if i.get("location_label") != "INFERRED"}
    best = 0.0
    for va in _views(a) or [{}]:  # no node names (EVM): the front doors still count
        for vb in _views(b) or [{}]:
            total = 0.0
            for asn in asns:
                sa, sb = (1.0 if asn in front else sum(s for i, s in v.items() if home.get(i) == asn)
                          for v, front in ((va, fronts[0]), (vb, fronts[1])))
                same_node = 0.0 if asn in fronts[0] | fronts[1] else \
                    sum(min(va[i], vb[i]) for i in va.keys() & vb.keys() if home.get(i) == asn)
                total += min(sa, sb) - same_node
            best = max(best, total)
    return min(best, 1.0)


def exposure(primary: dict, backup: dict, count_front: bool) -> dict[str, Any]:
    """Share of the backup's getIdentity answers that depend on something the primary also depends on.

    asn_complete is False when part of either side is hidden, so asn_share is only a lower bound.
    """
    p_ids = {i for view in _views(primary) for i in view}
    p_deps, b_deps = asn_deps(primary, count_front), asn_deps(backup, count_front)
    p_asns = {a for a, roles in p_deps.items() if reached_by(roles)}
    both = [a for a in p_asns if reached_by(b_deps.get(a, []))]
    how = {side["name"]: reached_by([r for a in both for r in deps[a]]) for side, deps in ((backup, b_deps), (primary, p_deps))} \
        if both else {}
    node_share = sum(i["share"] for i in backup.get("identities", []) if i["identity"] in p_ids)
    fd_b = (backup.get("front_door") or {}).get("asns", []) if count_front else []
    if any(a in p_asns for a in fd_b):
        asn_share = 1.0  # backup's front door sits in a network the primary depends on
    else:
        asn_share = sum(
            i["share"] for i in backup.get("identities", [])
            # The same node is on the same network, even when we can't see which one.
            if i["identity"] in p_ids or (not is_validator(i) and (i.get("backend") or {}).get("asn") in p_asns)
        )
    cross = cross_nodes(backup)
    return {"node_share": round(node_share, 4), "asn_share": round(asn_share, 4),
            # Same two questions, asked of the backup's batched answers. None = the cross-check got none.
            "cross_node_share": round(sum(i["share"] for i in cross if i["identity"] in p_ids), 4) if cross else None,
            "cross_asn_share": round(sum(i["share"] for i in cross if i["identity"] in p_ids
                                         or (not is_validator(i) and (i.get("backend") or {}).get("asn") in p_asns)), 4)
            if cross else None,
            **({"nodes_unseen": True} if backup.get("evm") else {}),  # EVM: node_share can only ever be 0
            "asn_via": how,  # endpoint name -> "front door", "backend" or both
            "checked": primary.get("status") == "ok" and backup.get("status") == "ok",
            "asn_complete": asn_share >= 1.0 or visibility(primary) == visibility(backup) == "VISIBLE"}


def analyze(
    endpoints: list[dict],
    incidents: dict[int, list[dict]] | None = None,
    failover: dict | None = None,
    count_front: bool = True,
) -> dict[str, Any]:
    incidents = incidents or {}
    findings: list[dict] = []
    by_name = {e["name"]: e for e in endpoints}
    ok_eps = [e for e in endpoints if e.get("status") == "ok"]

    # 1. Shared backend node (CONFIRMED, or INFERRED when the cross-check contradicts it).
    ident_eps: dict[str, list[tuple[str, float]]] = {}
    batched = {e["name"]: {i["identity"]: i["share"] for i in cross_nodes(e)} for e in ok_eps}
    for e in ok_eps:
        plain = {i["identity"]: i["share"] for i in e.get("identities", [])}
        for ident in [*plain, *(i for i in batched[e["name"]] if i not in plain)]:
            ident_eps.setdefault(ident, []).append((e["name"], plain.get(ident, 0.0)))
    max_node_overlap = 0.0
    for ident, eps in ident_eps.items():
        if len(eps) < 2:
            continue
        names = [n for n, _ in eps]
        shares = ", ".join(f"{n} {pct(s)}" if s else f"{n} {pct(batched[n][ident])} of batched calls" for n, s in eps)
        # The identity is a fact. What it says about other calls depends on the cross-check.
        elsewhere = [n for n in names if ident not in batched[n]
                     and (by_name[n].get("cross_check") or {}).get("status") == "differs"]
        # Still confirmed if two endpoints remain that nothing contradicts.
        solid = len(names) - len(elsewhere) >= 2
        doubt = (f" But the cross-check on {' and '.join(elsewhere)} was answered by other nodes, so this doesn't "
                 f"show that your other calls share a node.") if elsewhere else ""
        verb = "are answered by" if solid else "returned"
        findings.append({
            "level": "CONFIRMED" if solid else "INFERRED",
            "type": "shared_node",
            "endpoints": names,
            "identity": ident,
            "shares": {n: round(s, 4) for n, s in eps},
            "batched_shares": {n: round(batched[n][ident], 4) for n in names if ident in batched[n]},
            "doubted_by_cross_check": elsewhere,
            "detail": f"{', '.join(names)} {verb} the same node identity {short(ident)} "
                      f"(share of getIdentity samples: {shares}). Same identity key means the same node, "
                      f"or one operator's fleet sharing a key." + doubt,
        })
    for a, b in combinations(ok_eps, 2):
        max_node_overlap = max(max_node_overlap, node_overlap(a, b))

    # 1b. Same fingerprint on two endpoints that never named a common node (INFERRED).
    for a, b in combinations(ok_eps, 2):
        if any(sa.keys() & sb.keys() for sa in _views(a) for sb in _views(b)):
            continue
        fa, fb = (set((e.get("cross_check") or {}).get("fingerprints", [])) for e in (a, b))
        if fa & fb:
            findings.append({
                "level": "INFERRED", "type": "shared_fingerprint", "endpoints": [a["name"], b["name"]],
                "detail": f"{a['name']} and {b['name']} returned the same minimumLedgerSlot ({min(fa & fb)}), a value "
                          f"that normally differs from node to node. They may share a serving node. Two nodes built from "
                          f"one snapshot could also match, so it doesn't affect the score.",
            })

    # 2. Shared network (ASN), through different nodes or through front doors.
    deps = {e["name"]: asn_deps(e, count_front) for e in endpoints}
    asn_groups: dict[int, dict[str, list[dict]]] = {}
    # Only working endpoints: a vendor that refuses us isn't part of the live redundancy.
    for name, d in ((e["name"], deps[e["name"]]) for e in ok_eps):
        for asn, roles in d.items():
            asn_groups.setdefault(asn, {})[name] = roles
    asn_org: dict[int, str | None] = {}
    for e in endpoints:
        for i in [*e.get("identities", []), *cross_nodes(e)]:
            b = i.get("backend") or {}
            if b.get("asn"):
                asn_org.setdefault(b["asn"], b.get("org"))
        fd = e.get("front_door") or {}
        for info in fd.get("asn_info", []):
            if info.get("asn"):
                asn_org.setdefault(info["asn"], info.get("org"))

    shared_asn_pairs: dict[frozenset[str], set[int]] = {}
    for asn, members in sorted(asn_groups.items()):
        if len(members) < 2:
            continue
        # Exclude groups linked only by one identity seen on several endpoints
        # (already reported as shared_node) and nothing else.
        tokens = set()
        for roles in members.values():
            for r in roles:
                tokens.add(("front", None) if r["role"] == "front" else ("backend", r["identity"]))
        only_same_node = all(t[0] == "backend" for t in tokens) and len(tokens) == 1
        if only_same_node:
            continue
        # Judge the strong evidence by itself, so one uncertain endpoint can't
        # downgrade a network that two others clearly share.
        strong = [n for n, roles in members.items() if any(r.get("label") != "INFERRED" for r in roles)]
        level = "STRONG" if len(strong) >= 2 else "INFERRED"
        names = sorted(strong if level == "STRONG" else members)
        unsure = sorted(set(members) - set(names))
        org = asn_org.get(asn) or "unknown org"
        parts = []
        for n in names:
            roles = members[n]
            kinds = []
            if any(r["role"] == "front" for r in roles):
                cdn = any(r.get("cdn") for r in roles if r["role"] == "front")
                kinds.append("front door (CDN)" if cdn else "front door")
            named = any(r.get("validator") for r in roles)
            roles = [r for r in roles if not r.get("validator")]
            back = sum(r["share"] for r in roles if r["role"] == "backend")
            if back:
                kinds.append(f"backend {pct(back)} of samples")
            cross = sum(r["share"] for r in roles if r["role"] == "cross_check")
            if cross:
                kinds.append(f"backend {pct(cross)} of batched calls")
            if named and not kinds:
                kinds.append("only through the staked validator it names")
            parts.append(f"{n}: {' + '.join(kinds)}")
        findings.append({
            "level": level,
            "type": "shared_asn",
            "endpoints": names,
            "asn": asn,
            "org": org,
            "roles": {n: members[n] for n in names},
            "detail": f"AS{asn} ({org}) is a dependency of {len(names)} endpoints. " + "; ".join(parts) + "."
                      + (f" Possibly also {', '.join(unsure)} (sources disagree on the network)." if unsure else ""),
        })
        if level in STRONG_LEVELS:
            for a, b in combinations(names, 2):
                shared_asn_pairs.setdefault(frozenset((a, b)), set()).add(asn)

    # 3. Shared metro, only between endpoints that don't already share an ASN.
    metro_found = False
    metro_groups: dict[tuple[str, str], dict[str, set[str]]] = {}
    for e in ok_eps:
        for i in e.get("identities", []):
            b = i.get("backend") or {}
            if b.get("city"):
                metro_groups.setdefault((b["city"], b.get("country") or ""), {}).setdefault(e["name"], set()).add(i["identity"])
    for (city, country), members in sorted(metro_groups.items()):
        metro = f"{city}, {country}" if country else city
        names = sorted(members)
        new_pairs = [
            (a, b) for a, b in combinations(names, 2)
            if frozenset((a, b)) not in shared_asn_pairs
            and any(x != y for x in members[a] for y in members[b])  # different nodes, not one shared node
        ]
        if not new_pairs:
            continue
        names = sorted({n for p in new_pairs for n in p})
        metro_found = True
        findings.append({
            "level": "INFERRED",
            "type": "shared_metro",
            "endpoints": sorted(names),
            "metro": metro,
            "detail": f"Backends of {', '.join(sorted(names))} geolocate to {metro} in different networks. "
                      f"City data is approximate; same city is not the same building.",
        })

    # 4. Known incident networks.
    incident_hit = False
    for e in endpoints:
        for asn, roles in deps[e["name"]].items():
            if asn not in incidents:
                continue
            if all(r["role"] == "front" and r.get("cdn") for r in roles):
                continue  # a CDN front sitting in an incident ASN is not this case
            # Reported either way, but an endpoint that refused us isn't live redundancy, so it costs no points.
            incident_hit = incident_hit or e.get("status") == "ok"
            for inc in incidents[asn]:
                labels = {r.get("label") for r in roles}
                level = "CONFIRMED" if "CONFIRMED" in labels else "INFERRED" if labels == {"INFERRED"} else "STRONG"
                how = reached_by(roles)
                named = any(r.get("validator") for r in roles)
                roles = [r for r in roles if not r.get("validator")]
                share = sum(r["share"] for r in roles if r["role"] == "backend")
                via = [f"for {pct(min(share, 1.0))} of samples"] if share else []
                if any(r["role"] == "front" for r in roles) and share < 1.0:
                    via.append("through its front door")
                cross = sum(r["share"] for r in roles if r["role"] == "cross_check")
                if cross:
                    via.append(f"for {pct(cross)} of batched calls")
                if named and not via:
                    via.append("only through the staked validator it names")
                findings.append({
                    "level": level,
                    "type": "incident_network",
                    "endpoints": [e["name"]],
                    "asn": asn,
                    "incident": inc,
                    "via": how,
                    "detail": f"{e['name']} depends on AS{asn} ({inc.get('name')}) {' and '.join(via)}, "
                              f"the network behind the {inc.get('date')} incident: {inc.get('summary', '').strip()}",
                })

    # 5. Visibility findings and inferred clues.
    for e in endpoints:
        for flag in (e.get("front_door") or {}).get("dns_flags", []):
            findings.append({"level": "INFO", "type": "dns_flag", "endpoints": [e["name"]], "detail": f"{e['name']}: {flag}."})
        vis = visibility(e)
        if e.get("status") == "wrong_chain":
            continue  # evm.findings() says so
        if vis == "UNKNOWN":
            err = (e.get("errors") or [{}])[0]
            why = err.get("message") or (f"HTTP {err.get('http_status')}" if err.get("http_status") else "no answer")
            findings.append({"level": "UNKNOWN", "type": "unreachable", "endpoints": [e["name"]],
                             "detail": f"{e['name']} refused or failed every request ({why}). Add your own key to test it."})
            continue
        attempted, answered = e.get("samples_attempted") or 0, e.get("samples") or 0
        if attempted > answered:
            err = (e.get("errors") or [{}])[0]
            why = err.get("message") or f"HTTP {err.get('http_status')}"
            findings.append({"level": "UNKNOWN", "type": "failed_samples", "endpoints": [e["name"]],
                             "detail": f"{e['name']} answered only {answered} of {attempted} {'eth_blockNumber' if e.get('evm') else 'getIdentity'} "
                                       f"calls ({why})."
                                       + ("" if e.get("evm") else f" Its shares are based on those {answered}; treat them as rough.")})
        if any(i.get("in_cluster", False) is None for i in e.get("identities", [])):
            findings.append({"level": "UNKNOWN", "type": "no_node_list", "endpoints": [e["name"]],
                             "detail": f"No endpoint returned the public node list, so {e['name']}'s nodes could not be "
                                       f"located. Add an endpoint that allows getClusterNodes."})
        hidden = [i for i in e.get("identities", []) if i.get("in_cluster", False) is False]
        for i in hidden:
            findings.append({"level": "OPAQUE", "type": "hidden_node", "endpoints": [e["name"]],
                             "identity": i["identity"],
                             "detail": f"{short(i['identity'])} ({pct(i['share'])} of {e['name']}) is not in the public node list; "
                                       f"its hosting network is unknown."})
        findings += _cross_check_findings(e)
        findings += _validator_findings(e)
        pool = {i["identity"]: i for i in [*e.get("identities", []), *cross_nodes(e)]}.values()
        homes = {None if is_validator(i) else (i.get("backend") or {}).get("asn") for i in pool}
        if len(pool) > 1 and len(homes) == 1 and None not in homes:
            asn = next(iter(homes))
            findings.append({"level": "INFO", "type": "single_network_pool", "endpoints": [e["name"]], "asn": asn,
                             "detail": f"All {len(pool)} nodes we saw behind {e['name']} are in AS{asn} "
                                       f"({asn_org.get(asn) or 'unknown org'}). The pool covers you if one machine dies, "
                                       f"not if that network does."})
        fd = e.get("front_door") or {}
        back_asns = {(i.get("backend") or {}).get("asn") for i in e.get("identities", []) if not is_validator(i)} - {None}
        if fd.get("asns") and back_asns and not set(fd["asns"]) & back_asns:
            findings.append({"level": "INFO", "type": "front_differs", "endpoints": [e["name"]],
                             "detail": f"{e['name']}'s front door is in AS{', AS'.join(map(str, fd['asns']))} but its backends "
                                       f"are in AS{', AS'.join(map(str, sorted(back_asns)))}. Front-door networks are not backend networks."})
        if fd.get("cdn_front") and vis in ("OPAQUE", "PARTIAL"):
            findings.append({"level": "OPAQUE", "type": "cdn_front", "endpoints": [e["name"]],
                             "detail": f"{e['name']} is behind a CDN ({', '.join(fd.get('vendors') or ['unknown'])}); origin hidden. "
                                       f"The CDN's network is not the host."})
        for c in e.get("clues", []):
            findings.append({"level": "INFERRED", "type": "location_clue", "endpoints": [e["name"]],
                             "detail": f"{e['name']} sent header {c['header']}: {c['value']}. A vendor hint, not proof."})
        if len(e.get("versions", [])) > 1:
            vs = ", ".join(v.get("solana-core") or v.get("client") or "?" for v in e["versions"])
            findings.append({"level": "INFERRED", "type": "pool", "endpoints": [e["name"]],
                             "detail": f"{e['name']} returned mixed software versions ({vs}): a pool of different nodes."})
        lag = e.get("slot_lag")
        if isinstance(lag, int) and lag >= SLOT_LAG_WARN:
            findings.append({"level": "INFO", "type": "slot_lag", "endpoints": [e["name"]], "slot_lag": lag,
                             "detail": f"{e['name']} was {lag} slots (about {round(lag * 0.4)} s) behind the freshest "
                                       f"endpoint when sampled. A stale backup fails you quietly. One sample, so recheck."})

    findings += evm.findings(endpoints)
    findings += ws.findings(endpoints, count_front, [(f["asn"], set(f["endpoints"])) for f in findings
                                                     if f["type"] == "shared_asn" and f["level"] in STRONG_LEVELS])

    # 6. Failover exposure.
    failover_out = None
    if failover and failover.get("primary") in by_name:
        p = by_name[failover["primary"]]
        failover_out = {"primary": p["name"], "backups": []}
        for bname in failover.get("backups", []):
            b = by_name.get(bname)
            if b is None:
                continue
            ex = exposure(p, b, count_front)
            ex["name"] = bname
            ex["status"] = visibility(b)
            shared = [f for f in findings if f["type"] == "shared_node" and {p["name"], bname} <= set(f["endpoints"])]
            # True when the cross-check disputes every node these two share: a lead, not a shared node.
            ex["node_doubted"] = bool(shared) and all({p["name"], bname} & set(f["doubted_by_cross_check"]) for f in shared)
            failover_out["backups"].append(ex)

    # 7. Largest shared group.
    largest = None
    for f in findings:
        if f["type"] in ("shared_node", "shared_asn") and f["level"] in STRONG_LEVELS:
            # Count only endpoints whose cross-check doesn't dispute the link.
            group = [n for n in f["endpoints"] if n not in f.get("doubted_by_cross_check", [])]
            if len(group) > len(largest["endpoints"] if largest else []):
                largest = {"type": f["type"], "endpoints": group,
                           "key": f.get("identity") or f"AS{f.get('asn')}"}

    # 8. Score.
    deductions = []
    if max_node_overlap > 0:
        deductions.append({"points": round(W_NODE * max_node_overlap, 1),
                           "reason": f"shared backend node (largest overlap {pct(max_node_overlap)})"})
    max_asn_overlap = max((asn_overlap(*(by_name[n] for n in sorted(pair)), asns, count_front)
                           for pair, asns in shared_asn_pairs.items()), default=0.0)
    if max_asn_overlap > 0:
        deductions.append({"points": round(W_ASN * max_asn_overlap, 1),
                           "reason": f"shared network (largest overlap {pct(max_asn_overlap)})"})
    if metro_found:
        deductions.append({"points": W_METRO, "reason": "backends share a metro in different networks (approximate)"})
    if incident_hit:
        deductions.append({"points": W_INCIDENT, "reason": "dependency on a network with a known past incident"})
    if endpoints:
        blind = sum(1 - visible_share(e) for e in endpoints) / len(endpoints)
        if blind > 0:
            deductions.append({"points": round(W_BLIND * blind, 1),
                               "reason": f"could not see behind {pct(blind)} of samples"})
    value = max(0.0, 100.0 - sum(d["points"] for d in deductions))
    score = {"value": round(value), "max": 100, "heuristic": "fatemap v0.1", "deductions": deductions}
    if len(ok_eps) < 2:
        # Redundancy is a property of two or more working endpoints.
        score |= {"value": None, "deductions": [],
                  "reason": f"needs at least two endpoints that answer; {len(ok_eps)} of {len(endpoints)} did"}

    return {
        "findings": findings,
        "score": score,
        "failover": failover_out,
        "largest_shared_group": largest,
        "summary": summary_lines(endpoints, findings, failover_out, largest),
    }


def analyze_chains(
    endpoints: list[dict],
    incidents: dict[int, list[dict]] | None = None,
    failover: dict | None = None,
    count_front: bool = True,
) -> dict[str, Any]:
    """analyze(), once per chain. A Base endpoint can't back up an Ethereum one, so overlap between chains is
    reported but costs nothing: a vendor you use on two chains would otherwise always count against you.
    """
    groups: dict[str, list[dict]] = {}
    for e in endpoints:
        groups.setdefault(chain_label(e), []).append(e)
    if len(groups) < 2:
        return analyze(endpoints, incidents, failover, count_front)
    parts = {label: analyze(eps, incidents, failover if failover and any(e["name"] == failover["primary"] for e in eps) else None,
                            count_front) for label, eps in groups.items()}
    findings = [{**f, "chain": label, "detail": f"({label}) {f['detail']}"} for label, a in parts.items() for f in a["findings"]]
    across = _across_chains(groups, count_front)
    scores = {label: a["score"] for label, a in parts.items()}
    lowest = min((x for x in scores if scores[x]["value"] is not None), key=lambda x: scores[x]["value"], default=None)
    return {
        "findings": findings + across,
        "score": {**scores[lowest], "chain": lowest} if lowest else
                 {**next(iter(scores.values())), "reason": "no chain has two endpoints that answer"},
        "scores_by_chain": scores,
        "failover": next((a["failover"] for a in parts.values() if a["failover"]), None),
        "largest_shared_group": max((a["largest_shared_group"] for a in parts.values() if a["largest_shared_group"]),
                                    key=lambda g: len(g["endpoints"]), default=None),
        "summary": [f"{label}: {line}" for label, a in parts.items() for line in a["summary"]] + [f["detail"] for f in across],
    }


def _across_chains(groups: dict[str, list[dict]], count_front: bool) -> list[dict]:
    """Networks that more than one chain depends on. INFO: true, but not a lack of redundancy."""
    seen: dict[int, dict[str, list[str]]] = {}
    org: dict[int, str] = {}
    for label, eps in groups.items():
        for e in (e for e in eps if e.get("status") == "ok"):
            for asn, roles in asn_deps(e, count_front).items():
                if reached_by(roles):
                    seen.setdefault(asn, {}).setdefault(label, []).append(e["name"])
            for info in [*(e.get("front_door") or {}).get("asn_info", []),
                         *((i.get("backend") or {}) for i in [*e.get("identities", []), *cross_nodes(e)])]:
                if info.get("asn") and info.get("org"):
                    org.setdefault(info["asn"], info["org"])
    return [{"level": "INFO", "type": "cross_chain_network", "endpoints": [n for names in by.values() for n in names],
             "asn": asn, "org": org.get(asn, "unknown org"), "chains": sorted(by),
             "detail": f"{len(by)} of your {len(groups)} chains depend on AS{asn} ({org.get(asn, 'unknown org')}): "
                       + "; ".join(f"{label} through {', '.join(names)}" for label, names in by.items())
                       + ". One outage there can reach all of them."}
            for asn, by in sorted(seen.items()) if len(by) > 1]


def _node_list(nodes: list[dict]) -> str:
    out = []
    for i in nodes:
        b = i.get("backend") or {}
        where = f"AS{b['asn']} {b.get('org') or ''}".strip() if b.get("asn") else \
            "not in the public node list" if i.get("in_cluster", False) is False else "network unknown"
        out.append(f"{short(i['identity'])} {pct(i['share'])} ({where})")
    return ", ".join(out)


def _cross_check_findings(e: dict) -> list[dict]:
    cc = e.get("cross_check") or {}
    name, status = e["name"], cc.get("status")
    if status == "differs":
        if "identity" in cc.get("differs_by", []):
            detail = (f"{name} names different nodes depending on how you ask. Plain getIdentity: "
                      f"{_node_list(e.get('identities', []))}. Batched getIdentity: {_node_list(cc['nodes'])}.")
            by_node = cc.get("single_reads_by_node") or {}
            if by_node:
                who = ", ".join(f"{short(k)} {n}" for k, n in by_node.items())
                detail += f" Single minimumLedgerSlot reads matched these nodes: {who} (of {cc['single_reads']})."
        else:
            detail = (f"{name} names the same nodes both ways, but its single minimumLedgerSlot reads don't match the "
                      f"values its batches return, so other nodes appear to serve them.")
        return [{"level": "STRONG", "type": "serving_node_differs", "endpoints": [name],
                 "detail": detail + " Don't read its getIdentity shares as where your calls go."}]
    if status in ("unavailable", "too_few"):
        err = next((x for x in cc.get("errors", []) if x.get("call") == "batch"), None) or {}
        why = err.get("message") or (f"HTTP {err['http_status']}" if err.get("http_status") else "no answer")
        why = f"batched calls failed: {why}" if status == "unavailable" else "too few answers to tell; raise --samples"
        return [{"level": "UNKNOWN", "type": "cross_check_incomplete", "endpoints": [name],
                 "detail": f"Couldn't check whether {name}'s other calls reach the nodes that answer getIdentity ({why})."}]
    if status == "partial":
        err = next((x for x in cc.get("errors", []) if x.get("call") == "single"), None) or {}
        got = min(cc.get("single_reads", 0), cc.get("batched_reads", 0))
        why = err.get("message") or (f"only {got} usable values to compare; raise --samples" if got else "no usable values")
        return [{"level": "UNKNOWN", "type": "cross_check_incomplete", "endpoints": [name],
                 "detail": f"Only half of {name}'s cross-check worked. Batched getIdentity names the same nodes, but "
                           f"minimumLedgerSlot gave too little to compare ({why}). So nothing independent shows which node "
                           f"serves {name}'s other calls."}]
    if status == "no_difference":
        return [{"level": "INFO", "type": "cross_check_agrees", "endpoints": [name],
                 "detail": f"{name}'s cross-check found no difference: {cc.get('batched_answers', 0)} batched calls and "
                           f"{cc.get('single_reads', 0)} single reads fit the nodes getIdentity shows. A good sign, not proof."}]
    return []


def _validator_findings(e: dict) -> list[dict]:
    return [{"level": "INFERRED", "type": "validator_identity", "endpoints": [e["name"]], "identity": i["identity"],
             "detail": f"{e['name']} answers getIdentity as {short(i['identity'])} every time. That key is a staked validator "
                       f"({i['validator_stake_sol']:,} SOL). Validators and RPC nodes are usually separate machines, so this "
                       f"may be a fixed answer and not the node serving you. Its address shows where the validator is. "
                       f"The cross-check can't rule this out: a fixed answer always agrees with itself."}
            for i in e.get("identities", []) if is_validator(i)]


def _how(by_name: dict[str, str] | None) -> str:
    """Spell out who depends how, when a front door is all we can show for one of them."""
    if not by_name or "front door" not in by_name.values():
        return ""
    return " (" + "; ".join(f"{n}: {h or 'a hint only'}" for n, h in by_name.items()) + ")"


def summary_lines(endpoints: list[dict], findings: list[dict], failover: dict | None, largest: dict | None) -> list[str]:
    lines = []
    if failover:
        for b in failover["backups"]:
            if b.get("node_doubted"):
                continue  # the finding below says what was shared and why it's only a lead
            if b["node_share"] > 0:
                lines.append(f"{pct(b['node_share'])} of {b['name']}'s getIdentity answers came from a node your primary "
                             f"({failover['primary']}) also uses.")
            elif b["asn_share"] > 0:
                lines.append(f"{pct(b['asn_share'])} of {b['name']}'s samples depend on a network your primary "
                             f"({failover['primary']}) also depends on{_how(b.get('asn_via'))}.")
            if b.get("cross_node_share"):
                lines.append(f"{pct(b['cross_node_share'])} of {b['name']}'s batched answers came from a node your primary "
                             f"({failover['primary']}) also uses.")
    for f in findings:
        if f["type"] == "serving_node_differs":
            lines.append(f"{f['endpoints'][0]} served the other calls we checked from different nodes than the ones getIdentity shows.")
        if f["type"] == "validator_identity":
            lines.append(f"{f['endpoints'][0]} names the same staked validator every time, so we may not be seeing the node that serves you.")
        if f["type"] == "single_network_pool":
            lines.append(f"{f['endpoints'][0]} is a pool, but every node we saw is in one network, AS{f['asn']}.")
        if f["type"] == "shared_node" and f.get("doubted_by_cross_check"):
            lines.append(f"{' and '.join(f['endpoints'])} returned the same node identity, but it did not turn up in "
                         f"{' or '.join(f['doubted_by_cross_check'])}'s cross-check. Treat it as a lead, not a shared node."
                         if f["level"] == "INFERRED" else
                         f"The node shared by {' and '.join(f['endpoints'])} did not turn up in "
                         f"{' or '.join(f['doubted_by_cross_check'])}'s cross-check.")
        if f["type"] == "shared_node" and f["level"] == "CONFIRMED" and not failover:
            lines.append(f"{' and '.join(f['endpoints'])} share backend node {short(f['identity'])}.")
        if f["type"] == "shared_asn" and f["level"] in STRONG_LEVELS:
            lines.append(f"{len(f['endpoints'])} of your {len(endpoints)} endpoints depend on AS{f['asn']} ({f['org']})"
                         f"{_how({n: reached_by(r) for n, r in f['roles'].items()})}.")
        if f["type"] == "chain_mismatch":
            lines.append(f"{' and '.join(f['endpoints'])}: wrong or mixed chain IDs. Fix this first; an endpoint on another "
                         f"chain is no backup.")
        if f["type"] == "split_routing":
            lines.append(f"{f['endpoints'][0]} answers batches from something other than what answers single calls.")
        if f["type"] == "block_lag":
            lines.append(f"{f['endpoints'][0]} was at least {f['block_lag']} blocks behind.")
        if f["type"] == "no_node_identity":
            names = f["endpoints"]
            lines.append(f"EVM hides which node answers, so {', '.join(names)} could still share one." if len(names) > 1 else
                         f"EVM hides which node answers for {names[0]}.")
        if f["type"] == "ws_failed":
            lines.append(f"{f['endpoints'][0]}'s websocket could not be checked.")
        if f["type"] == "shared_ws_asn":
            lines.append(f"The websockets of {', '.join(f['endpoints'])} are on one network, AS{f['asn']} ({f['org']}).")
        if f["type"] == "incident_network":
            name, net = f["endpoints"][0], f"AS{f['asn']} ({f['incident'].get('name')})"
            lines.append((f"{name} may depend on {net}, " if f["level"] == "INFERRED" else
                          f"{name}'s front door is on {net}, " if f["via"] == "front door" else f"{name} runs on {net}, ") +
                         f"the network behind the {f['incident'].get('date')} incident.")
    unknown = [e["name"] for e in endpoints if visibility(e) == "UNKNOWN" and e.get("status") != "wrong_chain"]
    no_list = any(f["type"] == "no_node_list" for f in findings)
    # A fixed validator name already has its own line above.
    fixed = {f["endpoints"][0] for f in findings if f["type"] == "validator_identity"}
    opaque = [] if no_list else [e["name"] for e in endpoints if visibility(e) == "OPAQUE" and e["name"] not in fixed
                                 and not e.get("evm")]
    if unknown:
        lines.append(f"{len(unknown)} endpoint{'s' if len(unknown) > 1 else ''} could not be checked: {', '.join(unknown)}.")
    if no_list:
        lines.append("No endpoint returned the public node list, so no node could be located.")
    if opaque:
        lines.append(f"{len(opaque)} endpoint{'s hide their' if len(opaque) > 1 else ' hides its'} backend: {', '.join(opaque)}.")
    if largest and len(largest["endpoints"]) >= 2:
        what = f"node {short(largest['key'])}" if largest["type"] == "shared_node" else largest["key"]
        lines.append(f"Largest shared group: {len(largest['endpoints'])} of {len(endpoints)} endpoints "
                     f"({', '.join(largest['endpoints'])}) depend on {what}.")
    if not lines:
        lines.append("No shared fate found among the endpoints we could see into. That is not the same as safe.")
    # De-duplicate while keeping order.
    seen: set[str] = set()
    return [x for x in lines if not (x in seen or seen.add(x))]


def exit_code(endpoints: list[dict], findings: list[dict], fail_on: str) -> ExitCode:
    if not endpoints or all(e.get("status") != "ok" for e in endpoints):
        return ExitCode.FAILED
    types = {
        "confirmed_shared_node": lambda f: f["type"] == "shared_node",
        "shared_asn": lambda f: f["type"] == "shared_node"
        or (f["type"] in ("shared_asn", "shared_ws_asn") and f["level"] in STRONG_LEVELS),
        "any_inferred": lambda f: f["type"] in ("shared_node", "shared_asn", "shared_ws_asn", "shared_metro", "shared_fingerprint"),
    }
    if any(types[fail_on](f) for f in findings):
        return ExitCode.SHARED
    evm_ok = [e for e in endpoints if e.get("evm") and e.get("status") == "ok"]
    if any(visibility(e) in ("UNKNOWN", "OPAQUE", "PARTIAL") for e in endpoints if e not in evm_ok):
        return ExitCode.PARTIAL
    if any(f["type"] in ("chain_mismatch", "chain_unverified", "ws_failed") for f in findings):
        return ExitCode.PARTIAL
    return EVM_UNFLAGGED if evm_ok else ExitCode.CLEAN
