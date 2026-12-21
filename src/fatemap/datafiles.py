"""Load the bundled data files (CDN networks, incident history)."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

import yaml


def _load_bundled(name: str) -> dict[str, Any]:
    return yaml.safe_load(resources.files("fatemap").joinpath("data", name).read_text()) or {}


def load_cdn_data() -> dict[str, Any]:
    data = _load_bundled("cdn_asns.yaml")
    return {
        "asns": {int(k): v for k, v in (data.get("asns") or {}).items()},
        "mixed_asns": {int(k): v for k, v in (data.get("mixed_asns") or {}).items()},
        "cname_suffixes": [s.lower() for s in data.get("cname_suffixes") or []],
    }


def load_incidents(path: str | Path | None = None, base_dir: Path | None = None) -> dict[int, list[dict]]:
    if path:
        p = Path(path)
        if not p.is_absolute() and base_dir is not None:
            p = base_dir / p
        data = yaml.safe_load(p.read_text()) or {}
    else:
        data = _load_bundled("incidents.yaml")
    out: dict[int, list[dict]] = {}
    for inc in data.get("incidents") or []:
        rec = dict(inc)
        rec["date"] = str(rec.get("date"))
        out.setdefault(int(inc["asn"]), []).append(rec)
    return out
