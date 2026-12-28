"""The EVM adapter: Ethereum, Base, Arbitrum, BNB Chain and anything else that speaks the same JSON-RPC.

EVM has no getIdentity. None of the public read calls names the node that answers, so FateMap can't show that
two EVM endpoints share a node, or where a node is hosted. web3_clientVersion is a software version: thousands
of unrelated nodes return the same one. What can be checked:

- the front door (DNS and network), which every call goes through;
- whether an endpoint is on the chain you think it's on, and keeps up with the others;
- whether single calls and batches look like they are answered by different software. As with Solana's
  cross-check, a difference means something and agreement proves little.
"""

from __future__ import annotations

import re
import statistics
from collections import Counter
from itertools import combinations
from typing import Any

from .chains import Job, Tools
from .config import EVM_CHAIN_IDS
from .identity import MAX_CONSECUTIVE_FAILURES, METHOD_NOT_FOUND
from .rpc import RpcResult
from .stats import ALPHA, p_value

BATCH = ["eth_chainId", "eth_blockNumber", "web3_clientVersion"]
MAX_FAILURES = 2  # a provider that refuses a call will keep refusing it

# How far behind counts as stale: about a minute of blocks. Block times as of December 2026:
# 12 s, 2 s, 0.25 s, 0.45 s. Set defaults.max_block_lag to override.
BLOCK_LAG_LIMIT = {"ethereum": 5, "base": 30, "arbitrum": 240, "bnb": 130}
BLOCK_LAG_OTHER = 30

_QUANTITY_RE = re.compile(r"0x[0-9a-fA-F]{1,16}")


def quantity(value: Any) -> int | None:
    """An EVM hex number ("0x1b4") that fits in 64 bits, else None."""
    return int(value, 16) if isinstance(value, str) and _QUANTITY_RE.fullmatch(value) else None


def _client(value: Any) -> str | None:
    return value[:120] if isinstance(value, str) and value.strip() else None


def _due(i: int, wanted: int, samples: int) -> bool:
    """Spread `wanted` extra calls evenly over the samples."""
    return (i + 1) * wanted // samples > i * wanted // samples


def lag_limit(chain: str, setting: Any) -> int:
    if isinstance(setting, dict):
        setting = setting.get(chain)
    return setting if setting is not None else BLOCK_LAG_LIMIT.get(chain, BLOCK_LAG_OTHER)


class _Sampler:
    def __init__(self, job: Job, tools: Tools):
        self.client, self.d, self.sleep = job.client, tools.settings, tools.sleep
        self.headers: dict[str, str] = {}
        self.errors: list[dict] = []
        self.extra_errors: list[dict] = []
        self.fails: Counter[str] = Counter()
        self.latencies: list[float] = []
        self.chain_ids = {"single": Counter(), "batch": Counter()}
        self.versions = {"single": Counter(), "batch": Counter()}
        self.reads = {"single": 0, "batch": 0}
        self.behind = {"single": 0, "batch": 0}  # reads below a height a single read had already returned
        self.max_drop = 0
        self.seen = 0  # the highest block a single read returned

    def _pause(self) -> None:
        if self.d.interval_ms:
            self.sleep(self.d.interval_ms / 1000)

    def _height(self, how: str, n: int) -> None:
        self.reads[how] += 1
        if n < self.seen:
            self.behind[how] += 1
            self.max_drop = max(self.max_drop, self.seen - n)
        elif how == "single":
            self.seen = n

    def _extra(self, call: str, r: RpcResult, usable: bool) -> None:
        if usable:
            self.fails[call] = 0
            return
        self.fails[call] += 1
        rec = {"call": call, "http_status": r.http_status, "code": r.error_code,
               "message": r.error_message or "no usable answer"}
        if rec not in self.extra_errors:
            self.extra_errors.append(rec)

    def chain_id(self) -> None:
        r = self.client.call("eth_chainId")
        self.headers = self.headers or dict(r.headers)
        n = quantity(r.result) if r.ok else None
        self._extra("eth_chainId", r, n is not None)
        if n is not None:
            self.chain_ids["single"][n] += 1

    def version(self) -> None:
        if self.fails["web3_clientVersion"] >= MAX_FAILURES:
            return
        self._pause()
        r = self.client.call("web3_clientVersion")
        v = _client(r.result) if r.ok else None
        self._extra("web3_clientVersion", r, v is not None)
        if v:
            self.versions["single"][v] += 1

    def batch(self) -> None:
        if self.fails["batch"] >= MAX_FAILURES:
            return
        self._pause()
        r = self.client.call_batch(BATCH)
        chain, height, version = (quantity(r.result[0]), quantity(r.result[1]), _client(r.result[2])) if r.ok else (None,) * 3
        self._extra("batch", r, any(x is not None for x in (chain, height, version)))
        if chain is not None:
            self.chain_ids["batch"][chain] += 1
        if height is not None:
            self._height("batch", height)
        if version:
            self.versions["batch"][version] += 1

    def run(self) -> tuple[int, int]:
        """(attempted, answered) eth_blockNumber samples."""
        d = self.d
        self.chain_id()
        rounds = min(d.cross_check, d.samples)
        singles = min(max(d.version_samples, rounds), d.samples)
        attempted = answered = in_a_row = 0
        for i in range(d.samples):
            if i:
                self._pause()
            r = self.client.call("eth_blockNumber")
            attempted += 1
            self.headers = self.headers or dict(r.headers)
            n = quantity(r.result) if r.ok else None
            if n is None:
                in_a_row += 1
                rec = {"http_status": r.http_status, "code": r.error_code,
                       "message": r.error_message or "answered something that isn't a block number"}
                if rec not in self.errors:
                    self.errors.append(rec)
                if r.error_code == METHOD_NOT_FOUND or in_a_row >= MAX_CONSECUTIVE_FAILURES:
                    break
                continue
            in_a_row = 0
            answered += 1
            if r.latency_ms is not None:
                self.latencies.append(r.latency_ms)
            self._height("single", n)
            if _due(i, singles, d.samples):
                self.version()
            if _due(i, rounds, d.samples):
                self.batch()
        return attempted, answered

    def cross_check(self) -> dict[str, Any]:
        """Do batches look like they are answered by whatever answers single calls?"""
        single, batch = self.versions["single"], self.versions["batch"]
        ids = {how: set(c) for how, c in self.chain_ids.items()}
        differs = []
        if ids["single"] and ids["batch"] and ids["single"] != ids["batch"]:
            differs.append("chain_id")
        if p_value(single, batch) < ALPHA:
            differs.append("client_version")
        if differs:
            status = "differs"
        elif not self.reads["batch"] and not batch and not ids["batch"]:
            status = "unavailable"
        elif not single or not batch:
            status = "partial"  # nothing to compare but the chain ID
        elif p_value({"a": sum(single.values())}, {"b": sum(batch.values())}) >= ALPHA:
            status = "too_few"  # even a total mismatch would not have stood out
        else:
            status = "no_difference"
        return {"status": status, "differs_by": differs, "batched_answers": self.reads["batch"],
                "single_versions": _counts(single, "client"), "batched_versions": _counts(batch, "client")}


def _counts(c: Counter, key: str) -> list[dict]:
    return [{key: k, "count": n} for k, n in c.most_common()]


class EvmAdapter:
    methods = frozenset({"eth_chainId", "eth_blockNumber", "eth_syncing", "web3_clientVersion"})

    def sample(self, job: Job, tools: Tools) -> dict[str, Any]:
        ep, d = job.endpoint, tools.settings
        tools.progress(f"sampling eth_blockNumber on {ep.name} ({d.samples}x)")
        s = _Sampler(job, tools)
        attempted, answered = s.run()
        syncing = None
        if answered:
            r = job.client.call("eth_syncing")
            syncing = (isinstance(r.result, dict) or None) if r.result is not False else False
            syncing = syncing if r.ok else None
        expected = EVM_CHAIN_IDS.get(ep.chain, ep.chain_id)
        seen = s.chain_ids["single"] + s.chain_ids["batch"]
        # An endpoint that only ever answers for another chain is no backup on this one.
        wrong = expected is not None and bool(seen) and expected not in seen
        return {
            "status": "unknown" if not answered else "wrong_chain" if wrong else "ok",
            "samples_attempted": attempted,
            "samples": answered,
            "identities": [],  # no EVM call names the node that answers
            "errors": s.errors,
            "headers_seen": sorted(s.headers),
            "clues": tools.clues(s.headers),
            "versions": _counts(s.versions["single"] + s.versions["batch"], "client"),
            "cross_check": None,  # Solana's compares node identities; this chain's is under evm
            "evm": {
                "expected_chain_id": expected,
                "chain_ids": _counts(seen, "chain_id"),
                "syncing": syncing,
                "median_latency_ms": round(statistics.median(s.latencies), 1) if s.latencies else None,
                "height": None,
                "height_lag": None,
                "lag_limit": lag_limit(ep.chain, d.max_block_lag),
                "reads": s.reads,
                "reads_behind": s.behind,
                "max_drop": s.max_drop,
                "cross_check": s.cross_check() if d.cross_check and answered else None,
                "errors": s.extra_errors,
            },
            "_headers": s.headers,
        }

    def compare(self, jobs: list[Job], tools: Tools) -> None:
        """How far each endpoint is behind the others on its chain, at least.

        Blocks keep coming while we ask around, so asking later looks fresher. Asked twice in the same order,
        an endpoint is only held to heights the others had already returned before its second answer.
        """
        ok = [j for j in jobs if j.ok]
        tools.progress("comparing block heights")
        before: dict[int | str, dict[str, int]] = {}
        for second in (False, True):
            for j in ok:
                r = j.client.call("eth_blockNumber")
                n = quantity(r.result) if r.ok else None
                if n is None:
                    continue
                name, evm = j.endpoint.name, j.record["evm"]
                chain = evm["chain_ids"][0]["chain_id"] if evm["chain_ids"] else (evm["expected_chain_id"] or "evm")
                heights = before.setdefault(chain, {})
                others = [h for k, h in heights.items() if k != name]
                if second:
                    evm["height"] = n
                    evm["height_lag"] = max(0, max(others) - n) if others else None
                heights[name] = max(n, heights.get(name, 0))

    def locate(self, jobs: list[Job], tools: Tools) -> None:
        """Nothing to do: with no node identity there is no backend to look up."""


# ---------------------------------------------------------------- findings


def _mix(rows: list[dict], key: str) -> str:
    return ", ".join(f"{r[key]} ({r['count']}x)" for r in rows)


def findings(endpoints: list[dict]) -> list[dict]:
    """What the EVM reads show, for endpoints meant to serve one chain. Pure, like graph.analyze()."""
    eps = [e for e in endpoints if e.get("evm")]
    out: list[dict] = []
    for e in eps:
        out += _endpoint_findings(e)
    # chain: evm without a chain_id has nothing to be checked against except the other endpoints.
    open_eps = [e for e in eps if not e["evm"].get("expected_chain_id") and e["evm"].get("chain_ids")]
    ids = {e["name"]: {c["chain_id"] for c in e["evm"]["chain_ids"]} for e in open_eps}
    if any(ids[a["name"]].isdisjoint(ids[b["name"]]) for a, b in combinations(open_eps, 2)):
        said = "; ".join(f"{e['name']}: {_mix(e['evm']['chain_ids'], 'chain_id')}" for e in open_eps)
        out.append({"level": "CONFIRMED", "type": "chain_mismatch", "endpoints": [e["name"] for e in open_eps],
                    "detail": f"These endpoints are on different chains, so they can't back each other up. Chain IDs: {said}. "
                              f"If that's intended, give each one its chain_id."})
    ok = [e["name"] for e in eps if e.get("status") == "ok"]
    if ok:
        out.append({"level": "OPAQUE", "type": "no_node_identity", "endpoints": ok,
                    "detail": f"No EVM call names the node that answers, so which machines and networks sit behind "
                              f"{', '.join(ok)} can't be seen. Only front doors are compared."
                              + (" They could still share a node." if len(ok) > 1 else "")})
    return out


def _endpoint_findings(e: dict) -> list[dict]:
    name, evm = e["name"], e["evm"]
    out: list[dict] = []

    def add(level: str, kind: str, detail: str, **extra: Any) -> None:
        out.append({"level": level, "type": kind, "endpoints": [name], "detail": detail, **extra})

    expected, seen = evm.get("expected_chain_id"), evm.get("chain_ids", [])
    if expected and any(c["chain_id"] != expected for c in seen):
        always = all(c["chain_id"] != expected for c in seen)
        add("CONFIRMED", "chain_mismatch",
            f"{name} should be on chain ID {expected}, but answered {_mix(seen, 'chain_id')}. "
            + ("It serves another chain, so it isn't counted as a working endpoint." if always
               else "Some of its calls reach another chain."), expected_chain_id=expected)
    elif len(seen) > 1:
        add("CONFIRMED", "chain_mismatch", f"{name} answered with more than one chain ID: {_mix(seen, 'chain_id')}.")
    if not e.get("samples"):
        return out
    if not seen:
        add("UNKNOWN", "chain_unverified", f"{name} gave no usable eth_chainId, so which chain it serves is unverified.")
    if e.get("status") != "ok":
        return out

    cc = evm.get("cross_check") or {}
    if cc.get("status") == "differs":
        said = []
        if "client_version" in cc["differs_by"]:
            said.append(f"Software named by single calls: {_mix(cc['single_versions'], 'client')}. "
                        f"By batches: {_mix(cc['batched_versions'], 'client')}.")
        if "chain_id" in cc["differs_by"]:
            said.append("The chain IDs differ too." if said else "The chain IDs differ.")
        add("STRONG", "split_routing", f"{name} answers batches differently from single calls. {' '.join(said)} "
                                       f"Something else answers the batches: other nodes, or a gateway in front of them.")
    elif cc.get("status") in ("unavailable", "partial", "too_few"):
        err = next((x for x in evm.get("errors", []) if x["call"] in ("batch", "web3_clientVersion")), {})
        why = {"unavailable": f"batched calls failed: {err.get('message')}",
               "partial": f"web3_clientVersion gave nothing to compare: {err.get('message', 'no answer')}",
               "too_few": "too few answers to tell; raise --samples"}[cc["status"]]
        add("UNKNOWN", "cross_check_incomplete", f"Couldn't check whether {name}'s batches are answered by what answers its "
                                                 f"single calls ({why}).")
    elif cc.get("status") == "no_difference":
        add("INFO", "cross_check_agrees", f"{name} names the same software in batches and in single calls. That rules out little: "
                                          f"different nodes often run the same version.")

    behind, reads = evm.get("reads_behind") or {}, evm.get("reads") or {}
    if behind.get("single") or behind.get("batch"):
        which = " and ".join(f"{behind[k]} of {reads[k]} {label}" for k, label in
                             (("single", "single reads"), ("batch", "batched reads")) if behind.get(k))
        add("INFERRED", "height_went_back",
            f"{name}'s block number went backwards: {which} returned a block below one it had already given, by up to "
            f"{evm['max_drop']}. Several nodes, out of step with each other, probably answer it. A reorg can look the same.")
    if evm.get("syncing"):
        add("INFO", "syncing", f"{name} says it is still syncing (eth_syncing), so its data may be behind.")
    lag = evm.get("height_lag")
    if isinstance(lag, int) and lag > evm["lag_limit"]:
        add("INFO", "block_lag", f"{name} was at least {lag} blocks behind another endpoint on this chain (your limit is "
                                 f"{evm['lag_limit']}). A stale backup fails you quietly. One sample, so recheck.", block_lag=lag)
    return out
