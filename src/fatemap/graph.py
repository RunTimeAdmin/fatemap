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

from .exitcodes import ExitCode

W_NODE = 40.0
W_ASN = 25.0
W_METRO = 10.0
W_INCIDENT = 10.0
W_BLIND = 15.0

# One getSlot per endpoint, taken back to back. ~400 ms per slot, so 150 slots is about a minute.
SLOT_LAG_WARN = 150

STRONG_LEVELS = {"CONFIRMED", "STRONG"}


def short(identity: str, n: int = 4) -> str:
    return identity[:n] + "…" if identity and len(identity) > n else identity


def pct(x: float) -> str:
    return f"{round(x * 100)}%"


# ---------------------------------------------------------------- per endpoint


def visible_share(ep: dict) -> float:
    if ep.get("status") != "ok":
        return 0.0
    return sum(i["share"] for i in ep.get("identities", []) if (i.get("backend") or {}).get("asn"))


def visibility(ep: dict) -> str:
    if ep.get("status") != "ok":
        return "UNKNOWN"
    v = visible_share(ep)
    if v <= 0:
        return "OPAQUE"
    if v < 0.999:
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
                     "label": ident.get("location_label", "STRONG")}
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


# ---------------------------------------------------------------- analysis


def node_overlap(a: dict, b: dict) -> tuple[float, list[str]]:
    sa = {i["identity"]: i["share"] for i in a.get("identities", [])}
    sb = {i["identity"]: i["share"] for i in b.get("identities", [])}
    shared = sorted(set(sa) & set(sb))
    return sum(min(sa[i], sb[i]) for i in shared), shared


def exposure(primary: dict, backup: dict, count_front: bool) -> dict[str, Any]:
    """Share of the backup's getIdentity answers that depend on something the primary also depends on.

    asn_complete is False when part of either side is hidden, so asn_share is only a lower bound.
    """
    p_ids = {i["identity"] for i in primary.get("identities", [])}
    p_asns = set(asn_deps(primary, count_front))
    node_share = sum(i["share"] for i in backup.get("identities", []) if i["identity"] in p_ids)
    fd_b = (backup.get("front_door") or {}).get("asns", []) if count_front else []
    if any(a in p_asns for a in fd_b):
        asn_share = 1.0  # backup's front door sits in a network the primary depends on
    else:
        asn_share = sum(
            i["share"] for i in backup.get("identities", [])
            # The same node is on the same network, even when we can't see which one.
            if i["identity"] in p_ids or (i.get("backend") or {}).get("asn") in p_asns
        )
    return {"node_share": round(node_share, 4), "asn_share": round(asn_share, 4),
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

    # 1. Shared backend node (CONFIRMED).
    ident_eps: dict[str, list[tuple[str, float]]] = {}
    for e in ok_eps:
        for i in e.get("identities", []):
            ident_eps.setdefault(i["identity"], []).append((e["name"], i["share"]))
    max_node_overlap = 0.0
    for ident, eps in ident_eps.items():
        if len(eps) < 2:
            continue
        names = [n for n, _ in eps]
        shares = ", ".join(f"{n} {pct(s)}" for n, s in eps)
        findings.append({
            "level": "CONFIRMED",
            "type": "shared_node",
            "endpoints": names,
            "identity": ident,
            "shares": {n: round(s, 4) for n, s in eps},
            "detail": f"{', '.join(names)} are answered by the same node identity {short(ident)} "
                      f"(share of getIdentity samples: {shares}). Same identity key means the same node, "
                      f"or one operator's fleet sharing a key.",
        })
    for a, b in combinations(ok_eps, 2):
        ov, _ = node_overlap(a, b)
        max_node_overlap = max(max_node_overlap, ov)

    # 2. Shared network (ASN), through different nodes or through front doors.
    deps = {e["name"]: asn_deps(e, count_front) for e in endpoints}
    asn_groups: dict[int, dict[str, list[dict]]] = {}
    # Only working endpoints: a vendor that refuses us isn't part of the live redundancy.
    for name, d in ((e["name"], deps[e["name"]]) for e in ok_eps):
        for asn, roles in d.items():
            asn_groups.setdefault(asn, {})[name] = roles
    asn_org: dict[int, str | None] = {}
    for e in endpoints:
        for i in e.get("identities", []):
            b = i.get("backend") or {}
            if b.get("asn"):
                asn_org.setdefault(b["asn"], b.get("org"))
        fd = e.get("front_door") or {}
        for info in fd.get("asn_info", []):
            if info.get("asn"):
                asn_org.setdefault(info["asn"], info.get("org"))

    shared_asn_found = False
    shared_asn_pairs: set[frozenset[str]] = set()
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
            back = sum(r["share"] for r in roles if r["role"] == "backend")
            if back:
                kinds.append(f"backend {pct(back)} of samples")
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
            shared_asn_found = True
            for a, b in combinations(names, 2):
                shared_asn_pairs.add(frozenset((a, b)))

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
            incident_hit = True
            for inc in incidents[asn]:
                labels = {r.get("label") for r in roles}
                level = "CONFIRMED" if "CONFIRMED" in labels else "INFERRED" if labels == {"INFERRED"} else "STRONG"
                share = sum(r["share"] for r in roles if r["role"] == "backend")
                via = [f"for {pct(min(share, 1.0))} of samples"] if share else []
                if any(r["role"] == "front" for r in roles) and share < 1.0:
                    via.append("through its front door")
                findings.append({
                    "level": level,
                    "type": "incident_network",
                    "endpoints": [e["name"]],
                    "asn": asn,
                    "incident": inc,
                    "detail": f"{e['name']} depends on AS{asn} ({inc.get('name')}) {' and '.join(via)}, "
                              f"the network behind the {inc.get('date')} incident: {inc.get('summary', '').strip()}",
                })

    # 5. Visibility findings and inferred clues.
    for e in endpoints:
        for flag in (e.get("front_door") or {}).get("dns_flags", []):
            findings.append({"level": "INFO", "type": "dns_flag", "endpoints": [e["name"]], "detail": f"{e['name']}: {flag}."})
        vis = visibility(e)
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
                             "detail": f"{e['name']} answered only {answered} of {attempted} getIdentity calls ({why}). "
                                       f"Its shares are based on those {answered}; treat them as rough."})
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
        fd = e.get("front_door") or {}
        back_asns = {(i.get("backend") or {}).get("asn") for i in e.get("identities", [])} - {None}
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
            vs = ", ".join(v.get("solana-core") or "?" for v in e["versions"])
            findings.append({"level": "INFERRED", "type": "pool", "endpoints": [e["name"]],
                             "detail": f"{e['name']} returned mixed software versions ({vs}): a pool of different nodes."})
        lag = e.get("slot_lag")
        if isinstance(lag, int) and lag >= SLOT_LAG_WARN:
            findings.append({"level": "INFO", "type": "slot_lag", "endpoints": [e["name"]], "slot_lag": lag,
                             "detail": f"{e['name']} was {lag} slots (about {round(lag * 0.4)} s) behind the freshest "
                                       f"endpoint when sampled. A stale backup fails you quietly. One sample, so recheck."})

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
            failover_out["backups"].append(ex)

    # 7. Largest shared group.
    largest = None
    for f in findings:
        if f["type"] in ("shared_node", "shared_asn") and f["level"] in STRONG_LEVELS:
            if largest is None or len(f["endpoints"]) > len(largest["endpoints"]):
                largest = {"type": f["type"], "endpoints": f["endpoints"],
                           "key": f.get("identity") or f"AS{f.get('asn')}"}

    # 8. Score.
    deductions = []
    if max_node_overlap > 0:
        deductions.append({"points": round(W_NODE * max_node_overlap, 1),
                           "reason": f"shared backend node (largest overlap {pct(max_node_overlap)})"})
    if shared_asn_found:
        deductions.append({"points": W_ASN, "reason": "shared network (ASN) across endpoints"})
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

    return {
        "findings": findings,
        "score": {"value": round(value), "max": 100, "heuristic": "fatemap v0.1", "deductions": deductions},
        "failover": failover_out,
        "largest_shared_group": largest,
        "summary": summary_lines(endpoints, findings, failover_out, largest),
    }


def summary_lines(endpoints: list[dict], findings: list[dict], failover: dict | None, largest: dict | None) -> list[str]:
    lines = []
    if failover:
        for b in failover["backups"]:
            if b["node_share"] > 0:
                lines.append(f"{pct(b['node_share'])} of {b['name']}'s getIdentity answers came from a node your primary "
                             f"({failover['primary']}) also uses.")
            elif b["asn_share"] > 0:
                lines.append(f"{pct(b['asn_share'])} of {b['name']}'s samples depend on a network your primary "
                             f"({failover['primary']}) also depends on.")
    for f in findings:
        if f["type"] == "shared_node" and not failover:
            lines.append(f"{' and '.join(f['endpoints'])} share backend node {short(f['identity'])}.")
        if f["type"] == "shared_asn" and f["level"] in STRONG_LEVELS:
            lines.append(f"{len(f['endpoints'])} of your {len(endpoints)} endpoints depend on AS{f['asn']} ({f['org']}).")
        if f["type"] == "incident_network":
            lines.append(f"{f['endpoints'][0]} runs on AS{f['asn']} ({f['incident'].get('name')}), "
                         f"the network behind the {f['incident'].get('date')} incident.")
    unknown = [e["name"] for e in endpoints if visibility(e) == "UNKNOWN"]
    no_list = any(f["type"] == "no_node_list" for f in findings)
    opaque = [] if no_list else [e["name"] for e in endpoints if visibility(e) == "OPAQUE"]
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
        or (f["type"] == "shared_asn" and f["level"] in STRONG_LEVELS),
        "any_inferred": lambda f: f["type"] in ("shared_node", "shared_asn", "shared_metro"),
    }
    if any(types[fail_on](f) for f in findings):
        return ExitCode.SHARED
    if any(visibility(e) in ("UNKNOWN", "OPAQUE", "PARTIAL") for e in endpoints):
        return ExitCode.PARTIAL
    return ExitCode.CLEAN
