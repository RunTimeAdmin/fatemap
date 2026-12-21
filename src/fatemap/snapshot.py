"""Save, load and diff snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .graph import visibility
from .redact import Redactor

SCHEMA = "fatemap.snapshot.v1"


def save(snapshot: dict[str, Any], path: str | Path, redactor: Redactor) -> None:
    Path(path).write_text(redactor.dumps(snapshot, indent=2) + "\n")


def load(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text())
    if data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not an {SCHEMA} file")
    return data


def _ep_view(ep: dict) -> dict[str, Any]:
    return {
        "status": visibility(ep),
        "identities": {i["identity"] for i in ep.get("identities", [])},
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
