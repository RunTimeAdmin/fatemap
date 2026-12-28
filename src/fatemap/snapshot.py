"""Save, load and diff snapshots."""

from __future__ import annotations

import contextlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from .graph import cross_nodes, visibility
from .redact import Redactor, map_strings, one_line
from .stats import ALPHA, distance, p_value

SCHEMA = "fatemap.snapshot.v1"

# An endpoint's node mix counts as drift only when it moved by at least this much
# (0.10 = 10 percentage points) AND by more than luck explains (stats.p_value).
# At 20 samples luck alone turns 20% into 5%, so the size rule can't work by itself.
SHARE_DRIFT = 0.10


def save(snapshot: dict[str, Any], path: str | Path, redactor: Redactor) -> None:
    write_private(path, redactor.dumps(snapshot, indent=2) + "\n")


def _open_private(path: str, flags: int) -> int:
    fd = os.open(path, flags, 0o600)
    # The mode above only counts for a new file. Leave devices alone: as root this would lock /dev/null for everyone.
    if os.name == "posix" and stat.S_ISREG(os.fstat(fd).st_mode):
        with contextlib.suppress(OSError):  # someone else's file that we may write but not chmod
            os.fchmod(fd, 0o600)
    return fd


def write_private(path: str | Path, text: str) -> None:
    """Write a file that holds hostnames, readable by its owner only, also when it replaces one (Windows ignores the mode)."""
    with open(path, "w", encoding="utf-8", opener=_open_private) as fh:
        fh.write(text)


_REQUIRED = {"schema": str, "settings": dict, "endpoints": list, "findings": list, "score": dict}
_REQUIRED_ENDPOINT = {"name": str, "status": str, "identities": list}
MAX_COUNT = 1_000_000_000


def _count(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_COUNT


def _bad_nodes(nodes: Any) -> list[int]:
    """Positions of entries in a node list that can't be right. diff does arithmetic on these."""
    return [j for j, i in enumerate(nodes if isinstance(nodes, list) else [])
            if not (isinstance(i, dict) and isinstance(i.get("identity"), str) and _count(i.get("count"))
                    and isinstance(i.get("share"), (int, float)) and 0 <= i["share"] <= 1.000001)]


def _bad_extras(ep: dict) -> list[str]:
    """Parts only some endpoints have: a chain, EVM readings, a websocket check."""
    bad = [] if isinstance(ep.get("chain", "solana"), str) else ["chain"]
    evm, ws = ep.get("evm"), ep.get("ws")
    ids = evm.get("chain_ids") if isinstance(evm, dict) else []
    if (evm is not None and not isinstance(evm, dict)) or not isinstance(ids, list) or not all(
            isinstance(c, dict) and isinstance(c.get("chain_id"), int) for c in ids):
        bad.append("evm")
    if ws is not None and not (isinstance(ws, dict) and isinstance(ws.get("network") or {}, dict)):
        bad.append("ws")
    return bad


def load(path: str | Path) -> dict[str, Any]:
    """Load a snapshot. A malformed file raises ValueError (exit 2), not a KeyError deep in a renderer."""
    try:
        # It may come from someone else, so it gets the same cleaning as a provider's reply.
        data = map_strings(json.loads(Path(path).read_text(encoding="utf-8")), one_line, keys=True)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc.msg})") from exc
    except RecursionError:
        raise ValueError(f"{path}: JSON is nested too deeply") from None
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError(f"{path}: not an {SCHEMA} file")
    problems = [f"{k} (expected {t.__name__})" for k, t in _REQUIRED.items() if not isinstance(data.get(k), t)]
    for i, ep in enumerate(data.get("endpoints") or []):
        if not isinstance(ep, dict):
            problems.append(f"endpoints[{i}] is not an object")
            continue
        problems += [f"endpoints[{i}].{k}" for k, t in _REQUIRED_ENDPOINT.items() if not isinstance(ep.get(k), t)]
        if not _count(ep.get("samples")):
            problems.append(f"endpoints[{i}].samples")
        problems += [f"endpoints[{i}].identities[{j}]" for j in _bad_nodes(ep.get("identities"))]
        problems += [f"endpoints[{i}].{k}" for k in _bad_extras(ep)]
        cross = ep.get("cross_check")
        if cross is not None and not (isinstance(cross, dict) and isinstance(cross.get("nodes", []), list)):
            problems.append(f"endpoints[{i}].cross_check")
        elif cross:
            problems += [f"endpoints[{i}].cross_check.nodes[{j}]" for j in _bad_nodes(cross.get("nodes"))]
    for i, f in enumerate(data["findings"] if isinstance(data.get("findings"), list) else []):
        if not (isinstance(f, dict) and all(isinstance(f.get(k), str) for k in ("level", "type", "detail"))):
            problems.append(f"findings[{i}]")
    if isinstance(data.get("settings"), dict) and "samples" not in data["settings"]:
        problems.append("settings.samples")
    if isinstance(data.get("score"), dict):
        problems += [f"score.{k}" for k, t in {"value": (int, float, type(None)), "heuristic": str, "deductions": list}.items()
                     if not isinstance(data["score"].get(k), t)]
        if data["score"].get("value") is None and not isinstance(data["score"].get("reason"), str):
            problems.append("score.value")  # "no score" always says why
    if problems:
        raise ValueError(f"{path}: malformed snapshot: missing or wrong type: {', '.join(problems)}")
    return data


def _ep_view(ep: dict) -> dict[str, Any]:
    nodes = {i["identity"]: i for i in [*cross_nodes(ep), *ep.get("identities", [])]}
    return {
        "answers": ep.get("status") == "ok",
        "status": visibility(ep),
        "counts": {
            "getIdentity": {i["identity"]: i["count"] for i in ep.get("identities", [])},
            "batched": {i["identity"]: i.get("count", 0) for i in cross_nodes(ep)},
        },
        "asn_of": {k: (i.get("backend") or {}).get("asn") for k, i in nodes.items()},
        "front_asns": set((ep.get("front_door") or {}).get("asns", [])),
        "cdn_front": bool((ep.get("front_door") or {}).get("cdn_front")),
        "chain_ids": {c["chain_id"] for c in (ep.get("evm") or {}).get("chain_ids", [])},
        "ws": (ep.get("ws") or {}).get("status"),
        "ws_asn": ((ep.get("ws") or {}).get("network") or {}).get("asn"),
    }


def _finding_key(f: dict) -> tuple:
    return (f["type"], tuple(sorted(f.get("endpoints", []))), f.get("identity") or f.get("asn") or f.get("metro"))


def _node_changes(name: str, how: str, a: dict[str, int], b: dict[str, int], alpha: float) -> tuple[list[str], list[str]]:
    """(changes, notes) for one endpoint's node mix. A change has to be bigger than sampling luck explains."""
    moved = []
    na, nb = sum(a.values()), sum(b.values())
    if not na or not nb or distance(a, b) < SHARE_DRIFT - 1e-9:
        return [], []
    for ident in sorted(set(a) | set(b), key=lambda k: (-(a.get(k, 0) / na + b.get(k, 0) / nb), k)):
        sa, sb = a.get(ident, 0) / na, b.get(ident, 0) / nb
        if abs(sb - sa) >= SHARE_DRIFT - 1e-9 or not sa or not sb:
            moved.append(f"{ident[:8]}… {round(sa * 100)}% -> {round(sb * 100)}%")
    label = f"{name}: nodes changed" if how == "getIdentity" else f"{name}: nodes answering batched calls changed"
    if p_value(a, b) < alpha:
        return [f"{label}: {', '.join(moved)}"], []
    if p_value({"a": na}, {"b": nb}) >= alpha:
        return [], [f"{label}, but {na} and {nb} answers are too few to tell from luck: {', '.join(moved)}"]
    return [], []


def _depends_on(f: dict, ep: dict) -> set[str] | None:
    """Node identities that tie this endpoint to the finding. None = something other than sampled nodes does."""
    if f["type"] == "shared_node":
        return {f.get("identity") or ""}
    if f["type"] in ("shared_asn", "incident_network"):
        if f.get("asn") in ((ep.get("front_door") or {}).get("asns") or []):
            return None
        return {i["identity"] for i in [*ep.get("identities", []), *cross_nodes(ep)]
                if (i.get("backend") or {}).get("asn") == f.get("asn")}
    return {i["identity"] for i in ep.get("identities", []) if (i.get("backend") or {}).get("city") == (f.get("metro") or "").split(", ")[0]}


def diff(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    o = {e["name"]: e for e in old.get("endpoints", [])}
    n = {e["name"]: e for e in new.get("endpoints", [])}
    changes: list[str] = []
    notes: list[str] = []
    changed: set[str] = set()  # endpoints that really changed
    both = [name for name in sorted(set(o) & set(n))]
    views = {name: (_ep_view(o[name]), _ep_view(n[name])) for name in both}
    # Every comparison is another chance to be fooled by luck, so they split one 1% budget.
    tests = sum(1 for a, b in views.values() for how in a["counts"] if a["counts"][how] and b["counts"][how])
    alpha = ALPHA / max(1, tests)
    for name in sorted(set(o) | set(n)):
        found: list[str] = []
        if name not in o:
            found.append(f"{name}: new endpoint")
        elif name not in n:
            found.append(f"{name}: endpoint removed")
        else:
            a, b = views[name]
            if a["answers"] != b["answers"]:
                found.append(f"{name}: visibility {a['status']} -> {b['status']}")
            for how in a["counts"]:
                c, m = _node_changes(name, how, a["counts"][how], b["counts"][how], alpha)
                found += c
                notes += m
            for ident in sorted(a["asn_of"].keys() & b["asn_of"].keys()):
                x, y = a["asn_of"][ident], b["asn_of"][ident]
                if x and y and x != y:
                    found.append(f"{name}: node {ident[:8]}… moved from AS{x} to AS{y}")
            if a["front_asns"] != b["front_asns"] or a["cdn_front"] != b["cdn_front"]:
                found.append(f"{name}: front door {_asns(a['front_asns'])} -> {_asns(b['front_asns'])}")
            if a["chain_ids"] and b["chain_ids"] and a["chain_ids"] != b["chain_ids"]:
                found.append(f"{name}: chain ID {sorted(a['chain_ids'])} -> {sorted(b['chain_ids'])}")
            if a["ws"] and b["ws"] and a["ws"] != b["ws"]:
                found.append(f"{name}: websocket {a['ws']} -> {b['ws']}")
            if a["ws_asn"] and b["ws_asn"] and a["ws_asn"] != b["ws_asn"]:
                found.append(f"{name}: websocket moved from AS{a['ws_asn']} to AS{b['ws_asn']}")
        if found:
            changed.add(name)
            changes += found

    of = {_finding_key(f): f for f in old.get("findings", []) if f["type"] in _SHARED}
    nf = {_finding_key(f): f for f in new.get("findings", []) if f["type"] in _SHARED}

    def luck(f: dict, here: dict[str, dict], there: dict[str, dict]) -> bool:
        """True if the finding is missing from the other run only because a node wasn't drawn there."""
        for name in f.get("endpoints", []):
            if name in changed or name not in here or name not in there:
                continue
            needs = _depends_on(f, here[name])
            seen = {i["identity"] for i in [*there[name].get("identities", []), *cross_nodes(there[name])]}
            if needs and not needs & seen:
                return True
        return False

    new_findings, resolved = [], []
    for key in sorted(nf.keys() - of.keys(), key=str):
        if luck(nf[key], n, o):
            notes.append(f"seen this time, not last time: {nf[key]['detail']}")
        else:
            new_findings.append(nf[key])
    for key in sorted(of.keys() - nf.keys(), key=str):
        if luck(of[key], o, n):
            notes.append(f"seen last time, not this time (it may still be there): {of[key]['detail']}")
        else:
            resolved.append(of[key])
    so, sn = (old.get("score") or {}).get("value"), (new.get("score") or {}).get("value")
    return {
        "changes": changes,
        "new_findings": new_findings,
        "resolved_findings": resolved,
        "notes": notes,
        "score": {"old": so, "new": sn},
        "drift": bool(changes or new_findings or resolved),
    }


_SHARED = {"shared_node", "shared_asn", "shared_metro", "incident_network"}


def _asns(s: set) -> str:
    return "{" + ", ".join(f"AS{x}" for x in sorted(s)) + "}" if s else "{}"
