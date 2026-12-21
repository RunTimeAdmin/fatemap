"""Layer 3d: map IP addresses to ASN, organisation and approximate city.

Only IP addresses leave the machine here. Never endpoint URLs or keys.
Sources: RIPEstat (primary), Team Cymru over DoH (cross-check), ip-api (city).
"""

from __future__ import annotations

import ipaddress
from typing import Any

import httpx

from .dnsinfo import doh_query

RIPE = "https://stat.ripe.net/data"
IPAPI = "http://ip-api.com/json"  # free tier is HTTP only and non-commercial


def _cymru_origin_name(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        return ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    nibbles = addr.exploded.replace(":", "")
    return ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"


def _txt(answers: list[dict] | None) -> list[str]:
    out = []
    for a in answers or []:
        if a.get("type") == 16:
            out.append(str(a.get("data", "")).strip().strip('"'))
    return out


def _parse_ipapi_as(value: str | None) -> int | None:
    if not value or not value.upper().startswith("AS"):
        return None
    num = value[2:].split(" ", 1)[0]
    return int(num) if num.isdigit() else None


class AsnResolver:
    def __init__(self, http: httpx.Client, sources: list[str], timeout_s: float = 8.0):
        self.http = http
        self.sources = sources
        self.timeout_s = timeout_s
        self._ip_cache: dict[str, dict[str, Any]] = {}
        self._name_cache: dict[int, str | None] = {}
        self.lookups_sent = 0
        self.source_errors: dict[str, int] = {}

    def _get_json(self, url: str, params: dict | None = None) -> Any:
        self.lookups_sent += 1
        resp = self.http.get(url, params=params, timeout=self.timeout_s)
        resp.raise_for_status()
        return resp.json()

    def _err(self, source: str) -> None:
        self.source_errors[source] = self.source_errors.get(source, 0) + 1

    # --- individual sources -------------------------------------------------

    def _ripestat(self, ip: str) -> dict[str, Any] | None:
        try:
            body = self._get_json(f"{RIPE}/network-info/data.json", {"resource": ip})
            data = body.get("data") or {}
            asns = [int(a) for a in data.get("asns") or []]
            if not asns:
                return None
            return {"asn": asns[0], "prefix": data.get("prefix")}
        except (httpx.HTTPError, ValueError, TypeError):
            self._err("ripestat")
            return None

    def _ripestat_name(self, asn: int) -> str | None:
        try:
            body = self._get_json(f"{RIPE}/as-overview/data.json", {"resource": f"AS{asn}"})
            return (body.get("data") or {}).get("holder")
        except (httpx.HTTPError, ValueError, TypeError):
            self._err("ripestat")
            return None

    def _cymru(self, ip: str) -> dict[str, Any] | None:
        try:
            self.lookups_sent += 1
            recs = _txt(doh_query(self.http, _cymru_origin_name(ip), "TXT", self.timeout_s))
        except ValueError:
            return None
        if not recs:
            self._err("cymru_doh")
            return None
        fields = [f.strip() for f in recs[0].split("|")]
        try:
            asn = int(fields[0].split()[0])
        except (ValueError, IndexError):
            return None
        return {"asn": asn, "prefix": fields[1] if len(fields) > 1 else None,
                "country": fields[2] if len(fields) > 2 else None}

    def _cymru_name(self, asn: int) -> str | None:
        self.lookups_sent += 1
        recs = _txt(doh_query(self.http, f"AS{asn}.asn.cymru.com", "TXT", self.timeout_s))
        if not recs:
            return None
        fields = [f.strip() for f in recs[0].split("|")]
        return fields[-1] if len(fields) >= 5 else None

    def _ipapi(self, ip: str) -> dict[str, Any] | None:
        try:
            body = self._get_json(
                f"{IPAPI}/{ip}", {"fields": "status,message,country,countryCode,regionName,city,as,org,isp,hosting"}
            )
        except (httpx.HTTPError, ValueError):
            self._err("ipapi")
            return None
        if body.get("status") != "success":
            self._err("ipapi")
            return None
        return {
            "asn": _parse_ipapi_as(body.get("as")),
            "org": body.get("org") or body.get("isp"),
            "country": body.get("countryCode"),
            "region": body.get("regionName"),
            "city": body.get("city"),
            "hosting": body.get("hosting"),
        }

    # --- combined -----------------------------------------------------------

    def org_name(self, asn: int) -> str | None:
        if asn in self._name_cache:
            return self._name_cache[asn]
        name = None
        if "ripestat" in self.sources:
            name = self._ripestat_name(asn)
        if not name and "cymru_doh" in self.sources:
            name = self._cymru_name(asn)
        self._name_cache[asn] = name
        return name

    def lookup(self, ip: str) -> dict[str, Any]:
        if ip in self._ip_cache:
            return self._ip_cache[ip]
        per_source: dict[str, dict[str, Any]] = {}
        if "ripestat" in self.sources:
            r = self._ripestat(ip)
            if r:
                per_source["ripestat"] = r
        if "cymru_doh" in self.sources:
            r = self._cymru(ip)
            if r:
                per_source["cymru_doh"] = r
        if "ipapi" in self.sources:
            r = self._ipapi(ip)
            if r:
                per_source["ipapi"] = r
        self._ip_cache[ip] = combine(ip, per_source, self.org_name)
        return self._ip_cache[ip]


def combine(ip: str, per_source: dict[str, dict[str, Any]], org_name_fn=None) -> dict[str, Any]:
    """Merge per-source answers. Disagreement on ASN downgrades the label to INFERRED."""
    asns = {name: rec.get("asn") for name, rec in per_source.items() if rec.get("asn")}
    distinct = sorted(set(asns.values()))
    asn = None
    for pref in ("ripestat", "cymru_doh", "ipapi"):
        if pref in asns:
            asn = asns[pref]
            break
    geo = per_source.get("ipapi") or {}
    org = None
    if asn is not None and org_name_fn is not None:
        org = org_name_fn(asn)
    if not org:
        org = geo.get("org")
    prefix = (per_source.get("ripestat") or per_source.get("cymru_doh") or {}).get("prefix")
    if asn is None:
        label = "UNKNOWN"
    elif len(distinct) > 1:
        label = "INFERRED"
    else:
        label = "STRONG"
    return {
        "ip": ip,
        "asn": asn,
        "prefix": prefix,
        "org": org,
        "country": geo.get("country") or (per_source.get("cymru_doh") or {}).get("country"),
        "region": geo.get("region"),
        "city": geo.get("city"),
        "hosting": geo.get("hosting"),
        "asn_by_source": asns,
        "asn_disagreement": len(distinct) > 1,
        "label": label,
    }
