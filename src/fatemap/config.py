"""Load and validate endpoints.yaml, with ${ENV_VAR} expansion.

Keys belong in environment variables, not in the file. Expansion happens
here, and every expanded value is registered as a secret so the redactor can
scrub it from all output.
"""

from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import unquote, unquote_plus, urlsplit

import httpx
import yaml

from .redact import basic_login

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
    cross_check: int = 8  # rounds asking the same question without a plain getIdentity; 0 = off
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
    warnings: list[str] = field(default_factory=list)  # legal, but probably not what was meant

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


# Words that URL paths are made of. Masking them would blank ordinary report text and endpoint names.
_PLAIN_WORDS = {"", "api", "archive", "beta", "devnet", "http", "https", "json", "jsonrpc", "mainnet", "node", "public",
                "rpc", "solana", "testnet", "v1", "v2", "v3"}


def _looks_like_key(seg: str) -> bool:
    """Anything of 8 characters or more, unless it's made of ordinary words like 'mainnet-beta'."""
    return len(seg) >= 8 and not all(w in _PLAIN_WORDS for w in re.split(r"[-_.]", seg.lower()))


# Ordinary Solana RPC options. Masking their values would blank words like 'confirmed' everywhere.
_PLAIN_PARAMS = {"commitment", "encoding", "network", "cluster", "chain"}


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
            param, _, val = pair.partition("=")
            if len(val) >= 4 and param.lower() not in _PLAIN_PARAMS:
                out.append(val)
    if parts.username:
        out.append(parts.username)
    if parts.password:
        out.append(parts.password)
    if parts.username or parts.password:
        # What actually goes over the wire, and so what a provider can echo: an Authorization: Basic header.
        login = f"{unquote(parts.username or '')}:{unquote(parts.password or '')}"
        out.append(base64.b64encode(login.encode()).decode().rstrip("="))
    # A provider may echo the decoded key.
    return [form for s in out for form in (s, unquote(s), unquote_plus(s))]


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


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)  # `samples: true` is never meant as 1


def _is_str_list(v: Any) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


# key -> (check, human description). Anything not listed here is rejected as unknown.
_DEFAULT_CHECKS: dict[str, tuple[Any, str]] = {
    "samples": (lambda v: _is_int(v) and v >= 1, "an integer >= 1"),
    "interval_ms": (lambda v: _is_int(v) and v >= 0, "an integer >= 0"),
    "timeout_s": (lambda v: (_is_int(v) or isinstance(v, float)) and v > 0, "a number > 0"),
    "version_samples": (lambda v: _is_int(v) and v >= 0, "an integer >= 0"),
    "cross_check": (lambda v: _is_int(v) and v >= 0, "an integer >= 0"),
    "cluster_source": (lambda v: v is None or isinstance(v, str), "an endpoint name or null"),
    "dns": (lambda v: v in DNS_MODES, f"one of {DNS_MODES}"),
    "asn_sources": (_is_str_list, "a list of source names"),
    "geo": (lambda v: v in (False, None) or isinstance(v, str), "'off', 'ipapi' or a file path"),
    "redact": (lambda v: isinstance(v, bool), "true or false"),
    "redact_headers": (_is_str_list, "a list of header names"),
    "probe_location": (lambda v: v is None or isinstance(v, str), "text or null"),
}
_POLICY_CHECKS: dict[str, tuple[Any, str]] = {
    "fail_on": (lambda v: v in FAIL_ON_LEVELS, f"one of {FAIL_ON_LEVELS}"),
    "known_incident_asns": (lambda v: v is None or isinstance(v, str), "a file path or null"),
    "count_front_door": (lambda v: isinstance(v, bool), "true or false"),
}
assert set(_DEFAULT_CHECKS) == {f.name for f in fields(Defaults)}
assert set(_POLICY_CHECKS) == {f.name for f in fields(Policy)}


def _apply(section: str, raw: Any, target: Any, checks: dict[str, tuple[Any, str]]) -> None:
    if not isinstance(raw, dict):
        raise ConfigError(f"{section} must be a mapping")
    for key, val in raw.items():
        if key not in checks:  # not hasattr(): that would let `__class__` and friends through
            raise ConfigError(f"{section}: unknown key {key!r}")
        check, desc = checks[key]
        if not check(val):
            raise ConfigError(f"{section}.{key} must be {desc}, got {val!r}")
        setattr(target, key, val)


def parse_config(data: dict[str, Any], base_dir: Path | None = None) -> Config:
    if not isinstance(data, dict):
        raise ConfigError("config must be a YAML mapping")
    if data.get("version", 1) != 1:
        raise ConfigError(f"unsupported config version {data.get('version')!r}")

    secrets: list[str] = []

    defaults = Defaults()
    _apply("defaults", data.get("defaults") or {}, defaults, _DEFAULT_CHECKS)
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
        try:
            parts = urlsplit(url)
            valid = parts.scheme in ("http", "https") and bool(parts.hostname) and parts.port != 0
            httpx.URL(url)
        except (ValueError, httpx.InvalidURL):  # don't chain or quote it: the message can hold the key
            valid = False
        if not valid:
            raise ConfigError(f"endpoints[{name}]: url must be http(s)://host/...")
        secrets.extend(_url_secrets(url))
        headers: dict[str, str] = {}
        headers_raw = raw.get("headers") or {}
        if not isinstance(headers_raw, dict):
            raise ConfigError(f"endpoints[{name}].headers must be a mapping")
        for hk, hv in headers_raw.items():
            val = _expand(str(hv), secrets, f"endpoints[{name}].headers.{hk}")
            headers[str(hk)] = val
            if val:
                secrets.append(val)
                # "Bearer <token>": a provider may echo the token without the scheme.
                secrets.extend(tok for tok in val.split()[1:] if len(tok) >= 8)
                if val.lower().startswith("basic "):  # or the login inside it
                    login = basic_login(val.split()[-1]) or ""
                    secrets += [login, login.partition(":")[2]]
        endpoints.append(Endpoint(name=name, url=url, headers=headers))

    if defaults.geo in (False, None):  # YAML reads a bare `off` as false
        defaults.geo = "off"
    defaults.geo = resolve_geo(str(defaults.geo), base_dir or Path.cwd())

    if defaults.cluster_source is not None and defaults.cluster_source not in seen:
        raise ConfigError(f"defaults.cluster_source {defaults.cluster_source!r} is not one of your endpoints "
                          f"({', '.join(e.name for e in endpoints)}). Use one of those, or null")

    failover = None
    if data.get("failover"):
        f = data["failover"]
        if not isinstance(f, dict):
            raise ConfigError("failover must be a mapping with primary and backups")
        primary = f.get("primary")
        backups = f.get("backups") or []
        if not isinstance(backups, list):
            raise ConfigError("failover.backups must be a list of endpoint names")
        for n in [primary, *backups]:
            if n not in seen:
                raise ConfigError(f"failover names {n!r}, but your endpoints are {', '.join(e.name for e in endpoints)}. "
                                  f"Use those names under failover, or delete the failover block")
        failover = Failover(primary=primary, backups=backups)

    policy = Policy()
    _apply("policy", data.get("policy") or {}, policy, _POLICY_CHECKS)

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


def _duplicate_keys(node: yaml.Node | None) -> list[str]:
    """YAML keeps only the last of two equal keys and says nothing, so a second policy: block drops the first."""
    out: list[str] = []
    todo, seen = [node], set()
    while todo:
        n = todo.pop()
        if n is None or id(n) in seen:  # aliases can point back up the tree
            continue
        seen.add(id(n))
        if isinstance(n, yaml.SequenceNode):
            todo += n.value
        elif isinstance(n, yaml.MappingNode):
            lines: dict[str, list[int]] = {}
            for key, value in n.value:
                todo.append(value)
                if isinstance(key, yaml.ScalarNode) and key.value != "<<":
                    lines.setdefault(key.value, []).append(key.start_mark.line + 1)
            out += [f"{k!r} is set more than once in the same block (lines {', '.join(map(str, at))}); only the last one counts"
                    for k, at in lines.items() if len(at) > 1]
    return out


def load_config(path: str | Path) -> Config:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read config {p}: {exc}") from exc
    try:
        data = yaml.safe_load(text)
        duplicates = _duplicate_keys(yaml.compose(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as exc:
        # PyYAML's message quotes the offending line, which may hold a key.
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise ConfigError(f"invalid YAML in {p}{where}") from None
    cfg = parse_config(data, base_dir=p.parent)
    cfg.warnings = [f"{p.name}: {d}" for d in duplicates]
    return cfg
