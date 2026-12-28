"""Run every layer once and build a snapshot dict."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx

from . import __version__
from .asn import AsnResolver
from .chains import ChainAdapter, Job, Tools, adapter_for
from .config import Config
from .datafiles import load_cdn_data, load_incidents
from .dnsinfo import detect_cdn, is_synthetic, resolve_host, resolve_system
from .evm import EvmAdapter
from .graph import analyze_chains
from .opaque import header_clues
from .redact import Redactor, one_line
from .rpc import RequestBudget, RpcClient
from .solana import SolanaAdapter
from .ws import probe_ws, require_websockets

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
    ws_probe: Callable[..., dict[str, Any]] = probe_ws,
) -> dict[str, Any]:
    d = cfg.defaults
    own_http = http is None
    http = http or httpx.Client(follow_redirects=False, headers={"user-agent": USER_AGENT})
    lookup_http = lookup_http or http
    started = now()
    budget = RequestBudget()
    redactor = Redactor(cfg.secrets, d.redact_headers, enabled=d.redact)
    solana = SolanaAdapter()
    adapters: dict[str, ChainAdapter] = {"solana": solana, "evm": EvmAdapter()}
    family = {ep.name: adapter_for(ep.chain) for ep in cfg.endpoints}
    jobs = [
        Job(ep, RpcClient(ep, http, timeout_s=d.timeout_s, sleep=sleep, budget=budget, scrub=redactor.text,
                          methods=adapters[family[ep.name]].methods))
        for ep in cfg.endpoints
    ]
    in_use = [(adapters[f], [j for j in jobs if family[j.endpoint.name] == f]) for f in adapters if f in family.values()]
    if ws_probe is probe_ws and any(ep.ws_url for ep in cfg.endpoints):
        require_websockets()  # before anything is sent, not after minutes of sampling
    cdn_data = load_cdn_data()
    incidents = load_incidents(cfg.policy.known_incident_asns, cfg.base_dir)
    asn = AsnResolver(lookup_http, d.asn_sources, timeout_s=min(d.timeout_s, 10), geo=d.geo)

    tools = Tools(settings=d, sleep=sleep, asn=asn, progress=progress,
                  clues=lambda headers: header_clues(headers, redactor.sensitive_headers if d.redact else ()))

    try:
        # Layers 1 and 4: who answers, and what the replies give away. How depends on the chain.
        for job in jobs:
            ep = job.endpoint
            job.record = {"name": ep.name, "host": ep.host, "chain": ep.chain,
                          **({"chain_id": ep.chain_id} if ep.chain_id else {}),
                          **adapters[family[ep.name]].sample(job, tools)}
        records = [job.record for job in jobs]

        # Layer 2: what needs the endpoints side by side (heights, Solana's node list).
        for adapter, own in in_use:
            adapter.compare(own, tools)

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

        # Layer 3d: backends
        for adapter, own in in_use:
            adapter.locate(own, tools)

        # Layer 5: websockets, for endpoints that name one
        for job in jobs:
            ep = job.endpoint
            if not ep.ws_url:
                continue
            progress(f"opening the websocket of {ep.name}")
            ws = ws_probe(ep.ws_url, ep.headers, family[ep.name], min(d.timeout_s, 10), USER_AGENT,
                          clean=lambda text: one_line(redactor.text(text)), sleep=sleep,
                          count=lambda n, name=ep.name: budget.count(name, n))
            ip, source = ws["responder_ip"], "connection"
            if ws["status"] != "failed" and (not ip or is_synthetic(ip)):
                # A proxy sits in between. The DNS address is second best, and labelled as such.
                dns = resolve_host(ep.ws_host, lookup_http, d.dns, system_resolver)
                ip, source = next((a for a in dns["addresses"] if not is_synthetic(a)), None), "dns"
                ws["responder_ip"] = ip
            info = asn.lookup(ip) if ip and not is_synthetic(ip) else {}
            job.record["ws"] = {"host": ep.ws_host, **ws, "ip_source": source if ip else None,
                                "network": {k: info.get(k) for k in ("asn", "org", "label")}}

        for r in records:
            r.pop("_headers", None)

        failover = {"primary": cfg.failover.primary, "backups": cfg.failover.backups} if cfg.failover else None
        analysis = analyze_chains(records, incidents, failover, cfg.policy.count_front_door)

        cluster = solana.cluster
        return {
            "schema": "fatemap.snapshot.v1",
            "tool_version": __version__,
            "started_at": started.isoformat().replace("+00:00", "Z"),
            "finished_at": now().isoformat().replace("+00:00", "Z"),
            "probe_location": d.probe_location,
            "settings": {"samples": d.samples, "cross_check": d.cross_check, "interval_ms": d.interval_ms, "dns": d.dns,
                         "asn_sources": d.asn_sources,
                         "geo": d.geo if d.geo in ("off", "ipapi") else "file", "fail_on": cfg.policy.fail_on,
                         "count_front_door": cfg.policy.count_front_door, "redact": d.redact},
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
