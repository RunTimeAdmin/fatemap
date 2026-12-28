"""The Solana adapter: getIdentity says who answers, getClusterNodes says where that node is."""

from __future__ import annotations

from typing import Any

from .chains import Job, Tools
from .cluster import ClusterIndex, fetch_cluster, fetch_stakes
from .crosscheck import CrossChecker
from .dnsinfo import is_synthetic
from .identity import sample_identity
from .opaque import get_slot, sample_versions
from .rpc import ALLOWED_METHODS


class SolanaAdapter:
    methods = frozenset(ALLOWED_METHODS)

    def __init__(self) -> None:
        self.cluster = ClusterIndex()
        self.stakes: dict[str, float] = {}

    def sample(self, job: Job, tools: Tools) -> dict[str, Any]:
        d, client = tools.settings, job.client
        tools.progress(f"sampling getIdentity on {job.endpoint.name} ({d.samples}x)")
        check = CrossChecker(client, d.cross_check, d.samples, d.interval_ms, tools.sleep) if d.cross_check else None
        res = sample_identity(client, d.samples, d.interval_ms, tools.sleep,
                              after_sample=check.after_sample if check else lambda i: None)
        rec: dict[str, Any] = {
            "status": res.status,
            "samples_attempted": res.samples_attempted,
            "samples": res.samples_ok,
            "identities": res.identities,
            "errors": res.errors,
            "headers_seen": sorted(res.headers),
            "clues": tools.clues(res.headers),
            "versions": [],
            "cross_check": check.result(res.identities) if check and res.status == "ok" else None,
            "_headers": res.headers,
        }
        if res.status == "ok" and d.version_samples:
            rec["versions"] = sample_versions(client, d.version_samples, d.interval_ms, tools.sleep)
        return rec

    def compare(self, jobs: list[Job], tools: Tools) -> None:
        # Slots, taken close together (weak INFERRED signal).
        slots = {j.endpoint.name: get_slot(j.client) for j in jobs if j.ok}
        top = max((s for s in slots.values() if s is not None), default=None)
        for j in jobs:
            s = slots.get(j.endpoint.name)
            j.record["slot"] = s
            j.record["slot_lag"] = (top - s) if (s is not None and top is not None) else None

        ok_clients = [j.client for j in jobs if j.ok]
        tools.progress("fetching getClusterNodes")
        self.cluster = fetch_cluster(ok_clients, tools.settings.cluster_source)
        tools.progress("fetching the list of staked validators")
        self.stakes = fetch_stakes(ok_clients, tools.settings.cluster_source) or {}

    def locate(self, jobs: list[Job], tools: Tools) -> None:
        cluster, stakes = self.cluster, self.stakes
        for r in (j.record for j in jobs):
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
                info = tools.asn.lookup(ip)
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
