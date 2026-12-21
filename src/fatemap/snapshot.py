"""Save, load and diff snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .graph import visibility
from .redact import Redactor

SCHEMA = "fatemap.snapshot.v1"

# A node both snapshots saw counts as drift when its share of an endpoint's samples
# moves by at least this much (0.10 = 10 percentage points). Pools rotate, so small
# moves are noise; a 20% -> 5% overlap change is not.
SHARE_DRIFT = 0.10


def save(snapshot: dict[str, Any], path: str | Path, redactor: Redactor) -> None:
    Path(path).write_text(redactor.dumps(snapshot, indent=2) + "\n", encoding="utf-8")


_REQUIRED = {"schema": str, "settings": dict, "endpoints": list, "findings": list, "score": dict}
_REQUIRED_ENDPOINT = {"name": str, "status": str, "identities": list, "samples": int}


def load(path: str | Path) -> dict[str, Any]:
    """Load a snapshot. A malformed file raises ValueError (exit 2), not a KeyError deep in a renderer."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc.msg})") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not an {SCHEMA} file")
    problems = [f"{k} (expected {t.__name__})" for k, t in _REQUIRED.items() if not isinstance(data.get(k), t)]
    for i, ep in enumerate(data.get("endpoints") or []):
        if not isinstance(ep, dict):
            problems.append(f"endpoints[{i}] is not an object")
            continue
        problems += [f"endpoints[{i}].{k}" for k, t in _REQUIRED_ENDPOINT.items() if not isinstance(ep.get(k), t)]
        for j, ident in enumerate(ep["identities"] if isinstance(ep.get("identities"), list) else []):
            if not (isinstance(ident, dict) and isinstance(ident.get("identity"), str) and isinstance(ident.get("count"), int)
                    and isinstance(ident.get("share"), (int, float))):
                problems.append(f"endpoints[{i}].identities[{j}]")
    for i, f in enumerate(data["findings"] if isinstance(data.get("findings"), list) else []):
        if not (isinstance(f, dict) and all(isinstance(f.get(k), str) for k in ("level", "type", "detail"))):
            problems.append(f"findings[{i}]")
    if isinstance(data.get("settings"), dict) and "samples" not in data["settings"]:
        problems.append("settings.samples")
    if isinstance(data.get("score"), dict):
        problems += [f"score.{k}" for k, t in {"value": (int, float), "heuristic": str, "deductions": list}.items()
                     if not isinstance(data["score"].get(k), t)]
    if problems:
        raise ValueError(f"{path}: malformed snapshot: missing or wrong type: {', '.join(problems)}")
    return data


def _ep_view(ep: dict) -> dict[str, Any]:
    return {
        "status": visibility(ep),
        "identities": {i["identity"] for i in ep.get("identities", [])},
        "shares": {i["identity"]: float(i.get("share") or 0) for i in ep.get("identities", [])},
        "backend_asns": {(i.get("backend") or {}).get("asn") for i in ep.get("identities", [])} - {None},
        "front_asns": set((ep.get("front_door") or {}).get("asns", [])),
        "cdn_front": bool((ep.get("front_door") or {}).get("cdn_front")),
    }


def _finding_key(f: dict) -> tuple:
    return (f["type"], tuple(sorted(f.get("endpoints", []))), f.get("identity") or f.get("asn") or f.get("metro"))


def diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    o = {e["name"]: e for e in old.get("endpoints", [])}
    n = {e["name"]: e for e in new.get("endpoints", [])}
    changes: list[str] = []
    for name in sorted(set(o) | set(n)):
        if name not in o:
            changes.append(f"{name}: new endpoint")
            continue
        if name not in n:
            changes.append(f"{name}: endpoint removed")
            continue
        a, b = _ep_view(o[name]), _ep_view(n[name])
        if a["status"] != b["status"]:
            changes.append(f"{name}: visibility {a['status']} -> {b['status']}")
        added = b["identities"] - a["identities"]
        gone = a["identities"] - b["identities"]
        if added:
            changes.append(f"{name}: new backend node(s) {', '.join(sorted(x[:8] + '…' for x in added))}")
        if gone:
            changes.append(f"{name}: backend node(s) no longer seen {', '.join(sorted(x[:8] + '…' for x in gone))}")
        for ident in sorted(a["shares"].keys() & b["shares"].keys()):
            sa, sb = a["shares"][ident], b["shares"][ident]
            if abs(sb - sa) >= SHARE_DRIFT - 1e-9:
                changes.append(f"{name}: node {ident[:8]}… share {round(sa * 100)}% -> {round(sb * 100)}%")
        if a["backend_asns"] != b["backend_asns"]:
            changes.append(f"{name}: backend networks {_asns(a['backend_asns'])} -> {_asns(b['backend_asns'])}")
        if a["front_asns"] != b["front_asns"] or a["cdn_front"] != b["cdn_front"]:
            changes.append(f"{name}: front door {_asns(a['front_asns'])} -> {_asns(b['front_asns'])}")

    of = {_finding_key(f): f for f in old.get("findings", []) if f["type"] in _SHARED}
    nf = {_finding_key(f): f for f in new.get("findings", []) if f["type"] in _SHARED}
    new_findings = [nf[k] for k in nf.keys() - of.keys()]
    resolved = [of[k] for k in of.keys() - nf.keys()]
    so, sn = (old.get("score") or {}).get("value"), (new.get("score") or {}).get("value")
    return {
        "changes": changes,
        "new_findings": new_findings,
        "resolved_findings": resolved,
        "score": {"old": so, "new": sn},
        "drift": bool(changes or new_findings or resolved),
    }


_SHARED = {"shared_node", "shared_asn", "shared_metro", "incident_network"}


def _asns(s: set) -> str:
    return "{" + ", ".join(f"AS{x}" for x in sorted(s)) + "}" if s else "{}"
