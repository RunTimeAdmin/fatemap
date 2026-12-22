"""Layer 3a/3b: resolve endpoint hostnames honestly and spot CDN fronts.

The system resolver on a proxied box can lie (on the build box it returned
198.18.128.x for everything), so DNS-over-HTTPS is the default and system
DNS is only a cross-check.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any

import httpx

from .fetch import fetch
from .redact import map_strings, one_line

DOH_PROVIDERS = [
    ("cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("google", "https://dns.google/resolve"),
]
RTYPE = {"A": 1, "AAAA": 28, "CNAME": 5, "TXT": 16}

# 198.18.0.0/15 is the RFC 2544 benchmark range, used by some egress proxies
# to hand out synthetic addresses. It never identifies a real host.
SYNTHETIC_NETS = [ipaddress.ip_network("198.18.0.0/15"), ipaddress.ip_network("100.64.0.0/10")]


def is_synthetic(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    addr = getattr(addr, "ipv4_mapped", None) or addr  # ::ffff:10.0.0.1 is 10.0.0.1
    if addr.is_multicast or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
        return True
    return any(addr in net for net in SYNTHETIC_NETS if addr.version == net.version)


def doh_query(http: httpx.Client, name: str, rtype: str, timeout_s: float = 8.0) -> list[dict[str, Any]] | None:
    """Return the Answer list, [] for no records, or None if every DoH provider failed."""
    for _, url in DOH_PROVIDERS:
        try:
            resp = fetch(
                http, "GET",
                url,
                params={"name": name, "type": rtype},
                headers={"accept": "application/dns-json"},
                timeout=timeout_s,
            )
            if resp.status_code != 200:
                continue
            body = map_strings(resp.json(), one_line)
        except (httpx.HTTPError, ValueError, RecursionError):
            continue
        if not isinstance(body, dict) or body.get("Status") not in (0, 3):  # NOERROR or NXDOMAIN
            continue
        answers = body.get("Answer") or []
        if not isinstance(answers, list) or not all(isinstance(a, dict) for a in answers):
            continue  # not a DNS answer; try the next provider
        return answers
    return None


def resolve_doh(http: httpx.Client, host: str) -> dict[str, Any] | None:
    out: dict[str, Any] = {"a": [], "aaaa": [], "cname": []}
    any_ok = False
    for rtype, key in (("A", "a"), ("AAAA", "aaaa")):
        answers = doh_query(http, host, rtype)
        if answers is None:
            continue
        any_ok = True
        for ans in answers:
            data = str(ans.get("data", "")).rstrip(".")
            if ans.get("type") == RTYPE[rtype]:
                if data not in out[key]:
                    out[key].append(data)
            elif ans.get("type") == RTYPE["CNAME"]:
                if data.lower() not in out["cname"]:
                    out["cname"].append(data.lower())
    return out if any_ok else None


def resolve_system(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return []
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def resolve_host(
    host: str,
    http: httpx.Client,
    mode: str = "doh",
    system_resolver: Callable[[str], list[str]] = resolve_system,
) -> dict[str, Any]:
    result: dict[str, Any] = {"addresses": [], "cname": [], "doh": None, "system": None, "flags": []}

    # A literal IP needs no resolution.
    try:
        ipaddress.ip_address(host)
        result["addresses"] = [host]
        return result
    except ValueError:
        pass

    doh = None
    if mode in ("doh", "both"):
        doh = resolve_doh(http, host)
        result["doh"] = doh
        if doh is None:
            result["flags"].append("DoH resolution failed; falling back to system resolver")
    sys_ips: list[str] = []
    if mode in ("system", "both") or doh is None:
        sys_ips = system_resolver(host)
        result["system"] = sys_ips

    synthetic = [ip for ip in sys_ips if is_synthetic(ip)]
    if synthetic:
        result["flags"].append(
            f"system resolver returned synthetic/private addresses {synthetic}; ignored (likely an egress proxy)"
        )
    real_sys = [ip for ip in sys_ips if not is_synthetic(ip)]

    if doh is not None:
        result["addresses"] = doh["a"] + doh["aaaa"]
        result["cname"] = doh["cname"]
        if real_sys and not set(real_sys) & set(result["addresses"]):
            result["flags"].append("system DNS and DoH disagree (geo-DNS, CDN, or a tampered resolver)")
    else:
        result["addresses"] = real_sys
    return result


HEADER_CDN_SIGNALS: list[tuple[str, Callable[[dict[str, str]], bool], str]] = [
    ("Cloudflare", lambda h: "cf-ray" in h, "cf-ray"),
    ("Cloudflare", lambda h: h.get("server", "").lower().startswith("cloudflare"), "server: cloudflare"),
    ("Fastly", lambda h: "x-served-by" in h and "cache-" in h.get("x-served-by", ""), "x-served-by (Fastly)"),
    ("Fastly", lambda h: "fastly" in h.get("via", "").lower() or "x-fastly-request-id" in h, "via/x-fastly"),
    ("CloudFront", lambda h: "x-amz-cf-id" in h, "x-amz-cf-id"),
    ("CloudFront", lambda h: "cloudfront" in h.get("via", "").lower(), "via: cloudfront"),
    ("Akamai", lambda h: any(k.startswith("x-akamai") for k in h) or "akamai" in h.get("server", "").lower(), "akamai header"),
    ("Azure Front Door", lambda h: "x-azure-ref" in h, "x-azure-ref"),
    ("Google", lambda h: "google" in h.get("via", "").lower(), "via: google"),
]


def detect_cdn(
    headers: dict[str, str],
    cname_chain: list[str],
    front_asns: list[int],
    cdn_data: dict[str, Any],
) -> dict[str, Any]:
    h = {k.lower(): v for k, v in headers.items()}
    signals: list[str] = []
    vendors: set[str] = set()
    for vendor, test, label in HEADER_CDN_SIGNALS:
        try:
            if test(h):
                signals.append(label)
                vendors.add(vendor)
        except Exception:  # defensive: odd header values
            continue
    for c in cname_chain:
        for suffix in cdn_data["cname_suffixes"]:
            if c.lower().endswith(suffix):
                signals.append(f"CNAME {suffix}")
    strong_asn = False
    for asn in front_asns:
        if asn in cdn_data["asns"]:
            signals.append(f"CDN ASN AS{asn} ({cdn_data['asns'][asn]})")
            vendors.add(cdn_data["asns"][asn].split(" (")[0])
            strong_asn = True
        elif asn in cdn_data["mixed_asns"]:
            signals.append(f"cloud ASN AS{asn} ({cdn_data['mixed_asns'][asn]}), CDN only if other signals agree")
    header_or_cname = any(not s.startswith(("CDN ASN", "cloud ASN")) for s in signals)
    return {
        "cdn_front": bool(strong_asn or header_or_cname),
        "vendors": sorted(vendors),
        "signals": signals,
    }
