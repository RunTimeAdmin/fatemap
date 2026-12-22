"""Layer 3d: map IP addresses to ASN, organisation and approximate city.

Only IP addresses leave the machine here. Never endpoint URLs or keys.
Sources: RIPEstat (primary), Team Cymru over DoH (cross-check).
City/country (geo) is OFF by default. Opt in with a local CSV file, or with
ip-api, whose free tier is non-commercial, plain HTTP and rate-limited.
"""

from __future__ import annotations

import csv
import ipaddress
from pathlib import Path
from typing import Any

import httpx

from .dnsinfo import doh_query
from .fetch import fetch
from .redact import map_strings, one_line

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


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _prefix_len(fields: list[str]) -> int:
    length = fields[1].rpartition("/")[2] if len(fields) > 1 else ""
    return int(length) if length.isdecimal() else -1


def _parse_ipapi_as(value: str | None) -> int | None:
    if not value or not value.upper().startswith("AS"):
        return None
    num = value[2:].split(" ", 1)[0]
    return int(num) if num.isdecimal() else None


class GeoFile:
    """Local geo lookup. CSV rows: network,city,country (e.g. 208.91.111.0/24,Pittsburgh,US).
    Lines starting with # are ignored. Longest matching prefix wins. Nothing leaves the machine."""

    def __init__(self, path: str | Path):
        self.rows: list[tuple[ipaddress._BaseNetwork, str, str]] = []
        with open(path, newline="", encoding="utf-8-sig") as fh:
            for line_no, row in enumerate(csv.reader(fh), 1):
                if not row or row[0].strip().startswith("#") or row[0].strip().lower() == "network":
                    continue
                try:
                    net = ipaddress.ip_network(row[0].strip(), strict=False)
                except ValueError as exc:
                    raise ValueError(f"{path}:{line_no}: bad network {row[0]!r}") from exc
                city = row[1].strip() if len(row) > 1 else ""
                country = row[2].strip() if len(row) > 2 else ""
                self.rows.append((net, city, country))
        self.rows.sort(key=lambda r: r[0].prefixlen, reverse=True)

    def lookup(self, ip: str) -> dict[str, Any] | None:
        addr = ipaddress.ip_address(ip)
        for net, city, country in self.rows:
            if addr.version == net.version and addr in net:
                return {"city": city or None, "country": country or None}
        return None


class AsnResolver:
    def __init__(self, http: httpx.Client, sources: list[str], timeout_s: float = 8.0, geo: str = "off"):
        self.http = http
        self.sources = sources
        self.geo = geo
        self.geo_file = GeoFile(geo) if geo not in ("off", "ipapi") else None
        self.timeout_s = timeout_s
        self._ip_cache: dict[str, dict[str, Any]] = {}
        self._name_cache: dict[int, str | None] = {}
        self.lookups_sent = 0
        self.source_errors: dict[str, int] = {}

    def _get_json(self, url: str, params: dict | None = None) -> Any:
        self.lookups_sent += 1
        resp = fetch(self.http, "GET", url, params=params, timeout=self.timeout_s)
        resp.raise_for_status()
        try:
            body = resp.json()
        except RecursionError:
            body = None
        if not isinstance(body, dict):
            raise ValueError("lookup source didn't return a JSON object")
        return map_strings(body, one_line)

    def _ripe(self, call: str, resource: str) -> dict[str, Any]:
        data = self._get_json(f"{RIPE}/{call}/data.json", {"resource": resource}).get("data") or {}
        if not isinstance(data, dict):
            raise ValueError("RIPEstat data isn't a JSON object")
        return data

    def _err(self, source: str) -> None:
        self.source_errors[source] = self.source_errors.get(source, 0) + 1

    # --- individual sources -------------------------------------------------

    def _ripestat(self, ip: str) -> dict[str, Any] | None:
        try:
            data = self._ripe("network-info", ip)
            asns = data.get("asns") or []
            if not isinstance(asns, list):
                raise ValueError("RIPEstat asns isn't a list")
            asns = [int(a) for a in asns]
            if not asns:
                return None
            return {"asn": asns[0], "origins": asns, "prefix": _str(data.get("prefix"))}
        except (httpx.HTTPError, ValueError, TypeError):
            self._err("ripestat")
            return None

    def _ripestat_name(self, asn: int) -> str | None:
        try:
            return _str(self._ripe("as-overview", f"AS{asn}").get("holder"))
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
        # One record per covering prefix; the longest one is the route in use.
        fields = max(([f.strip() for f in r.split("|")] for r in recs), key=_prefix_len)
        try:
            asns = [int(a) for a in fields[0].split()]
            asn = asns[0]
        except (ValueError, IndexError):
            return None
        return {"asn": asn, "origins": asns, "prefix": fields[1] if len(fields) > 1 else None,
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
            "asn": _parse_ipapi_as(_str(body.get("as"))),
            "org": _str(body.get("org")) or _str(body.get("isp")),
            "country": _str(body.get("countryCode")),
            "region": _str(body.get("regionName")),
            "city": _str(body.get("city")),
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
        if self.geo == "ipapi":
            r = self._ipapi(ip)
            if r:
                per_source["ipapi"] = r
        elif self.geo_file is not None:
            r = self.geo_file.lookup(ip)
            if r:
                per_source["geo_file"] = r
        self._ip_cache[ip] = combine(ip, per_source, self.org_name)
        return self._ip_cache[ip]


def combine(ip: str, per_source: dict[str, dict[str, Any]], org_name_fn=None) -> dict[str, Any]:
    """Merge per-source answers. Disagreement on ASN, or a prefix announced by several ASNs, is INFERRED."""
    asns = {name: rec.get("asn") for name, rec in per_source.items() if rec.get("asn")}  # geo_file has none
    distinct = sorted({a for rec in per_source.values() if rec.get("asn") for a in rec.get("origins") or [rec["asn"]]})
    asn = None
    for pref in ("ripestat", "cymru_doh", "ipapi"):
        if pref in asns:
            asn = asns[pref]
            break
    geo = per_source.get("ipapi") or per_source.get("geo_file") or {}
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
        "country": geo.get("country"),
        # Where the address block is registered. Often not where the server is.
        "registry_country": (per_source.get("cymru_doh") or {}).get("country"),
        "region": geo.get("region"),
        "city": geo.get("city"),
        "hosting": geo.get("hosting"),
        "asn_by_source": asns,
        "asn_disagreement": len(distinct) > 1,
        "label": label,
    }
