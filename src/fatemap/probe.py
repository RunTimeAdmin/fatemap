"""Run every layer once and build a snapshot dict."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from . import __version__
from .asn import AsnResolver
from .cluster import fetch_cluster, fetch_stakes
from .config import Config
from .crosscheck import CrossChecker
from .datafiles import load_cdn_data, load_incidents
from .dnsinfo import detect_cdn, is_synthetic, resolve_host, resolve_system
from .graph import analyze
from .identity import sample_identity
from .opaque import get_slot, header_clues, sample_versions
from .redact import Redactor
from .rpc import RequestBudget, RpcClient

MAX_FRONT_IPS = 4
USER_AGENT = f"fatemap/{__version__}"  # so a provider can tell who is asking; an endpoint's own headers win

Progress = Callable[[str], None]


def _noop(_: str) -> None:
    pass


def run_probe(
    cfg: Config,
    http: httpx.Client | None = None,
    lookup_http: httpx.Client | None = None,
    sleep: Callable[[float], None] = time.sleep,
    system_resolver: Callable[[str], list[str]] = resolve_system,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    progress: Progress = _noop,
) -> dict[str, Any]:
    d = cfg.defaults
    own_http = http is None
    http = http or httpx.Client(follow_redirects=False, headers={"user-agent": USER_AGENT})
    lookup_http = lookup_http or http
    started = now()
    budget = RequestBudget()
    redactor = Redactor(cfg.secrets, d.redact_headers, enabled=d.redact)
    clients = {
        ep.name: RpcClient(ep, http, timeout_s=d.timeout_s, sleep=sleep, budget=budget, scrub=redactor.text)
        for ep in cfg.endpoints
    }
    cdn_data = load_cdn_data()
    incidents = load_incidents(cfg.policy.known_incident_asns, cfg.base_dir)
    asn = AsnResolver(lookup_http, d.asn_sources, timeout_s=min(d.timeout_s, 10), geo=d.geo)

    try:
        # Layer 1 (+ Layer 4 version sampling and header clues)
        records: list[dict[str, Any]] = []
        for ep in cfg.endpoints:
            progress(f"sampling getIdentity on {ep.name} ({d.samples}x)")
            check = CrossChecker(clients[ep.name], d.cross_check, d.samples, d.interval_ms, sleep) if d.cross_check else None
            res = sample_identity(clients[ep.name], d.samples, d.interval_ms, sleep,
                                  after_sample=check.after_sample if check else lambda i: None)
            rec: dict[str, Any] = {
                "name": ep.name,
                "host": ep.host,
                "status": res.status,
                "samples_attempted": res.samples_attempted,
                "samples": res.samples_ok,
                "identities": res.identities,
                "errors": res.errors,
                "headers_seen": sorted(res.headers),
                "clues": header_clues(res.headers, redactor.sensitive_headers if d.redact else ()),
                "versions": [],
                "cross_check": check.result(res.identities) if check and res.status == "ok" else None,
                "_headers": res.headers,
            }
            if res.status == "ok" and d.version_samples:
                rec["versions"] = sample_versions(clients[ep.name], d.version_samples, d.interval_ms, sleep)
            records.append(rec)

        # Slots, taken close together (weak INFERRED signal).
        slots = {r["name"]: get_slot(clients[r["name"]]) for r in records if r["status"] == "ok"}
        top = max((s for s in slots.values() if s is not None), default=None)
        for r in records:
            s = slots.get(r["name"])
            r["slot"] = s
            r["slot_lag"] = (top - s) if (s is not None and top is not None) else None

        # Layer 2
        ok_clients = [clients[r["name"]] for r in records if r["status"] == "ok"]
        progress("fetching getClusterNodes")
        cluster = fetch_cluster(ok_clients, d.cluster_source)
        progress("fetching the list of staked validators")
        stakes = fetch_stakes(ok_clients, d.cluster_source) or {}

        # Layer 3a/3b: front doors
        for r in records:
            progress(f"resolving front door for {r['name']}")
            dns = resolve_host(r["host"], lookup_http, d.dns, system_resolver)
            addrs = [a for a in dns["addresses"] if not is_synthetic(a)][:MAX_FRONT_IPS]
            infos = [asn.lookup(a) for a in addrs]
            asns = sorted({i["asn"] for i in infos if i.get("asn")})
            cdn = detect_cdn(r["_headers"], dns["cname"], asns, cdn_data)
            r["front_door"] = {
                "dns_a": addrs,
                "cname": dns["cname"],
                "dns_flags": dns["flags"],
                "asns": asns,
                "asn_info": [{k: i.get(k) for k in ("ip", "asn", "org", "city", "country", "label")} for i in infos],
                "org": next((i.get("org") for i in infos if i.get("org")), None),
                "cdn_front": cdn["cdn_front"],
                "vendors": cdn["vendors"],
                "signals": cdn["signals"],
            }

        # Layer 2 + 3d: backends
        for r in records:
            front_ips = set(r["front_door"]["dns_a"])
            # One staked validator, every time, looks like a fixed answer. In a rotating pool a member that also
            # votes is more likely a real node (Pocket has one), so those are left alone.
            named = {i["identity"] for i in [*r["identities"], *((r["cross_check"] or {}).get("nodes", []))]}
            fixed = named & stakes.keys() if len(named) == 1 else set()
            for ident in [*r["identities"], *((r["cross_check"] or {}).get("nodes", []))]:
                node = cluster.lookup(ident["identity"]) if cluster.nodes else None
                if node is None:
                    # None, not False: without the list we can't say a node is hidden.
                    ident.update({"in_cluster": False if cluster.nodes else None, "gossip_ip": None, "backend": None,
                                  "location_label": "OPAQUE" if cluster.nodes else "UNKNOWN"})
                    continue
                ident.update({"in_cluster": True, "gossip": node["gossip"], "gossip_ip": node["gossip_ip"],
                              "rpc": node["rpc"], "node_version": node["version"]})
                ip = node["gossip_ip"]
                if not ip or is_synthetic(ip):
                    ident.update({"backend": None, "location_label": "UNKNOWN"})
                    continue
                info = asn.lookup(ip)
                ident["backend"] = {k: info.get(k) for k in
                                    ("asn", "prefix", "org", "city", "region", "country", "registry_country",
                                     "asn_by_source", "label")}
                if not info.get("asn"):
                    ident["location_label"] = "UNKNOWN"
                elif ip in front_ips and not r["front_door"]["cdn_front"] and info["label"] == "STRONG":
                    ident["location_label"] = "CONFIRMED"  # DNS address == advertised gossip address
                else:
                    ident["location_label"] = info["label"]  # STRONG, or INFERRED on source disagreement
                if ident["identity"] in fixed:
                    ident["validator_stake_sol"] = round(stakes[ident["identity"]])
                    if ident.get("location_label") == "STRONG":
                        ident["location_label"] = "INFERRED"  # where the validator is, not where your calls go

        for r in records:
            r.pop("_headers", None)

        failover = {"primary": cfg.failover.primary, "backups": cfg.failover.backups} if cfg.failover else None
        analysis = analyze(records, incidents, failover, cfg.policy.count_front_door)

        return {
            "schema": "fatemap.snapshot.v1",
            "tool_version": __version__,
            "started_at": started.isoformat().replace("+00:00", "Z"),
            "finished_at": now().isoformat().replace("+00:00", "Z"),
            "probe_location": d.probe_location,
            "settings": {"samples": d.samples, "cross_check": d.cross_check, "interval_ms": d.interval_ms, "dns": d.dns,
                         "asn_sources": d.asn_sources,
                         "geo": d.geo if d.geo in ("off", "ipapi") else "file", "fail_on": cfg.policy.fail_on,
                         "count_front_door": cfg.policy.count_front_door},
            "cluster": {"source": cluster.source, "node_count": cluster.node_count,
                        "rpc_advertised": cluster.rpc_advertised, "error": cluster.error},
            "request_budget": {"rpc_requests": budget.total, "by_endpoint": budget.by_endpoint,
                               "ip_lookups": asn.lookups_sent, "lookup_source_errors": asn.source_errors},
            "endpoints": records,
            **analysis,
        }
    finally:
        if own_http:
            http.close()
