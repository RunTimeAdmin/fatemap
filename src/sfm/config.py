"""Load and validate endpoints.yaml, with ${ENV_VAR} expansion.

Keys belong in environment variables, not in the file. Expansion happens
here, and every expanded value is registered as a secret so the redactor can
scrub it from all output.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")

FAIL_ON_LEVELS = ("confirmed_shared_node", "shared_asn", "any_inferred")
DNS_MODES = ("doh", "system", "both")
KNOWN_ASN_SOURCES = ("ripestat", "cymru_doh")


class ConfigError(Exception):
    """Raised for any problem with the config file. Maps to exit code 2."""


@dataclass
class Endpoint:
    name: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""


@dataclass
class Defaults:
    samples: int = 20
    interval_ms: int = 600
    timeout_s: float = 15.0
    version_samples: int = 6
    cluster_source: str | None = None
    dns: str = "doh"
    asn_sources: list[str] = field(default_factory=lambda: list(KNOWN_ASN_SOURCES))
    geo: str = "off"  # off | ipapi | path to a local CSV (network,city,country)
    redact: bool = True
    redact_headers: list[str] = field(default_factory=list)
    probe_location: str | None = None


@dataclass
class Failover:
    primary: str
    backups: list[str]


@dataclass
class Policy:
    fail_on: str = "confirmed_shared_node"
    known_incident_asns: str | None = None  # path to an incidents.yaml; None = built-in
    count_front_door: bool = True


@dataclass
class Config:
    endpoints: list[Endpoint]
    defaults: Defaults = field(default_factory=Defaults)
    failover: Failover | None = None
    policy: Policy = field(default_factory=Policy)
    secrets: list[str] = field(default_factory=list)
    base_dir: Path = field(default_factory=Path.cwd)

    def endpoint(self, name: str) -> Endpoint:
        for ep in self.endpoints:
            if ep.name == name:
                return ep
        raise KeyError(name)


def _expand(value: str, secrets: list[str], where: str) -> str:
    def repl(match: re.Match[str]) -> str:
        var = match.group(1)
        if var not in os.environ:
            raise ConfigError(f"{where}: environment variable ${{{var}}} is not set")
        val = os.environ[var]
        if val:
            secrets.append(val)
        return val

    return ENV_PATTERN.sub(repl, value)


def _looks_like_key(seg: str) -> bool:
    """Path segments like 'public' or 'solana' are not keys; long or mixed tokens are."""
    if len(seg) >= 16:
        return True
    return len(seg) >= 8 and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg)


def _url_secrets(url: str) -> list[str]:
    """Parts of a URL that may hold a key: path beyond '/', query, userinfo."""
    parts = urlsplit(url)
    out: list[str] = []
    for seg in parts.path.split("/"):
        if _looks_like_key(seg):
            out.append(seg)
    if parts.query:
        out.append(parts.query)
        for pair in parts.query.split("&"):
            _, _, val = pair.partition("=")
            if len(val) >= 4:
                out.append(val)
    if parts.username:
        out.append(parts.username)
    if parts.password:
        out.append(parts.password)
    return out


def resolve_geo(value: str, base_dir: Path) -> str:
    """'off' and 'ipapi' pass through; anything else must be an existing local geo file."""
    if value in ("off", "ipapi"):
        return value
    p = Path(value).expanduser()
    if not p.is_absolute():
        p = base_dir / p
    if not p.is_file():
        raise ConfigError(f"defaults.geo: {value!r} is not 'off', 'ipapi', or an existing geo CSV file")
    return str(p)


def parse_config(data: dict[str, Any], base_dir: Path | None = None) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("config must be a YAML mapping")
    if data.get("version", 1) != 1:
        raise ConfigError(f"unsupported config version {data.get('version')!r}")

    secrets: list[str] = []

    d_raw = data.get("defaults") or {}
    if not isinstance(d_raw, dict):
        raise ConfigError("defaults must be a mapping")
    defaults = Defaults()
    for key, val in d_raw.items():
        if not hasattr(defaults, key):
            raise ConfigError(f"defaults: unknown key {key!r}")
        setattr(defaults, key, val)
    if not isinstance(defaults.samples, int) or defaults.samples < 1:
        raise ConfigError("defaults.samples must be a positive integer")
    if not isinstance(defaults.interval_ms, int) or defaults.interval_ms < 0:
        raise ConfigError("defaults.interval_ms must be a non-negative integer")
    if defaults.dns not in DNS_MODES:
        raise ConfigError(f"defaults.dns must be one of {DNS_MODES}")
    if "ipapi" in defaults.asn_sources:
        raise ConfigError(
            "defaults.asn_sources: 'ipapi' moved to 'defaults.geo: ipapi' (off by default; "
            "ip-api's free tier is non-commercial and plain HTTP)"
        )
    bad = [s for s in defaults.asn_sources if s not in KNOWN_ASN_SOURCES]
    if bad:
        raise ConfigError(f"defaults.asn_sources: unknown source(s) {bad}")

    eps_raw = data.get("endpoints")
    if not eps_raw or not isinstance(eps_raw, list):
        raise ConfigError("endpoints: at least one endpoint is required")
    endpoints: list[Endpoint] = []
    seen: set[str] = set()
    for i, raw in enumerate(eps_raw):
        if not isinstance(raw, dict) or "name" not in raw or "url" not in raw:
            raise ConfigError(f"endpoints[{i}]: needs 'name' and 'url'")
        name = str(raw["name"])
        if name in seen:
            raise ConfigError(f"endpoints[{i}]: duplicate name {name!r}")
        seen.add(name)
        url = _expand(str(raw["url"]), secrets, f"endpoints[{name}].url")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ConfigError(f"endpoints[{name}]: url must be http(s)://host/...")
        secrets.extend(_url_secrets(url))
        headers: dict[str, str] = {}
        for hk, hv in (raw.get("headers") or {}).items():
            val = _expand(str(hv), secrets, f"endpoints[{name}].headers.{hk}")
            headers[str(hk)] = val
            if val:
                secrets.append(val)
        endpoints.append(Endpoint(name=name, url=url, headers=headers))

    if defaults.geo in (False, None):  # YAML reads a bare `off` as false
        defaults.geo = "off"
    defaults.geo = resolve_geo(str(defaults.geo), base_dir or Path.cwd())

    if defaults.cluster_source is not None and defaults.cluster_source not in seen:
        raise ConfigError(f"defaults.cluster_source {defaults.cluster_source!r} is not an endpoint name")

    failover = None
    if data.get("failover"):
        f = data["failover"]
        primary = f.get("primary")
        backups = list(f.get("backups") or [])
        for n in [primary, *backups]:
            if n not in seen:
                raise ConfigError(f"failover: {n!r} is not an endpoint name")
        failover = Failover(primary=primary, backups=backups)

    policy = Policy()
    for key, val in (data.get("policy") or {}).items():
        if not hasattr(policy, key):
            raise ConfigError(f"policy: unknown key {key!r}")
        setattr(policy, key, val)
    if policy.fail_on not in FAIL_ON_LEVELS:
        raise ConfigError(f"policy.fail_on must be one of {FAIL_ON_LEVELS}")

    # Longest first so the redactor replaces whole keys before fragments.
    uniq = sorted({s for s in secrets if s}, key=len, reverse=True)
    return Config(
        endpoints=endpoints,
        defaults=defaults,
        failover=failover,
        policy=policy,
        secrets=uniq,
        base_dir=base_dir or Path.cwd(),
    )


def load_config(path: str | Path) -> Config:
    p = Path(path)
    try:
        text = p.read_text()
    except OSError as exc:
        raise ConfigError(f"cannot read config {p}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {p}: {exc}") from exc
    return parse_config(data, base_dir=p.parent)
