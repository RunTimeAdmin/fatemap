"""Layer 1b: is the node that answers getIdentity the node that answers other calls?

Some providers route getIdentity on its own path. On 2026-12-21 PublicNode answered every single
getIdentity from one node hidden from gossip, and everything else we could check from two others.
So we ask two more ways:

- a batch of getIdentity + minimumLedgerSlot: which node says it is answering, and its fingerprint;
- a single minimumLedgerSlot: an ordinary read, whose value we can match against those fingerprints.

minimumLedgerSlot is the oldest slot a node still stores. Nodes start and prune at different times, so
the value differs from node to node. It also moves as a node prunes, so values are only compared within
one probe, and two nodes built from the same snapshot could share a value. A match is a hint, not proof.

The batch alone is weak: a gateway that puts one fixed name on getIdentity does it in a batch too. If the
minimumLedgerSlot half gives nothing to compare, the result is "partial", never "no_difference". Helius did
that on 2026-12-21: every call was answered, and no value was usable.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable
from typing import Any

from .rpc import RpcClient, RpcResult
from .stats import ALPHA, p_value

MAX_FAILURES = 2  # a provider that refuses batches will keep refusing them


def _slot(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


class CrossChecker:
    """Runs its rounds in between the getIdentity samples, so pool rotation hits both alike."""

    def __init__(self, client: RpcClient, rounds: int, samples: int, interval_ms: int,
                 sleep: Callable[[float], None] = time.sleep):
        self.client = client
        self.rounds = min(rounds, samples)
        self.samples = samples
        self.interval_ms = interval_ms
        self.sleep = sleep
        self.single: Counter[int] = Counter()
        self.batched: Counter[str] = Counter()
        self.batch_slots: Counter[int] = Counter()
        self.pairs: set[tuple[int, str]] = set()
        self.errors: list[dict] = []
        self._fails = {"single": 0, "batch": 0}
        self._last_failed = False

    def after_sample(self, i: int) -> None:
        if (i + 1) * self.rounds // self.samples > i * self.rounds // self.samples:
            self._round()

    def _ask(self, kind: str, send: Callable[[], RpcResult]) -> Any:
        if self._fails[kind] >= MAX_FAILURES:
            return None
        if self.interval_ms:
            self.sleep(self.interval_ms / 1000)
        r = send()
        self._last_failed = not r.ok
        if r.ok:
            return r.result
        self._failed(kind, {"http_status": r.http_status, "code": r.error_code, "message": r.error_message})
        return None

    def _failed(self, kind: str, err: dict) -> None:
        self._fails[kind] += 1
        rec = {"call": kind, **err}
        if rec not in self.errors:
            self.errors.append(rec)

    def _round(self) -> None:
        answer = self._ask("single", lambda: self.client.call("minimumLedgerSlot"))
        slot = _slot(answer)
        if slot:
            self.single[slot] += 1
        elif self._fails["single"] < MAX_FAILURES and not self._last_failed:
            # Answered, but not with a slot. Say what came back; only a number is safe to quote.
            what = str(answer) if isinstance(answer, int) and not isinstance(answer, bool) else type(answer).__name__
            self._failed("single", {"http_status": 200, "code": None, "message": f"answered {what}, not a usable slot"})
        answer = self._ask("batch", lambda: self.client.call_batch(["getIdentity", "minimumLedgerSlot"]))
        if answer is None:
            return
        who = answer[0].get("identity") if isinstance(answer[0], dict) else None
        if not who or not isinstance(who, str):
            self._failed("batch", {"http_status": 200, "code": None, "message": "batch had no identity in it"})
            return
        self._fails["batch"] = 0
        self.batched[who] += 1
        slot = _slot(answer[1])
        if slot:
            self.batch_slots[slot] += 1
            self.pairs.add((slot, who))

    def result(self, identities: list[dict]) -> dict[str, Any]:
        """identities: what plain getIdentity sampling saw, from sample_identity()."""
        plain = {i["identity"]: i["count"] for i in identities}
        n_batched = sum(self.batched.values())
        p_id = p_value(plain, self.batched)
        p_slot = p_value({str(k): v for k, v in self.single.items()}, {str(k): v for k, v in self.batch_slots.items()})
        if not n_batched:
            status = "unavailable"
        elif min(p_id, p_slot) < ALPHA / 2:  # two tests, so half each
            status = "differs"
        elif p_value({"a": sum(plain.values())}, {"b": n_batched}) >= ALPHA / 2:
            status = "too_few"  # even a total mismatch would not have stood out
        elif p_value({"a": sum(self.single.values())}, {"b": sum(self.batch_slots.values())}) >= ALPHA / 2:
            status = "partial"  # names agree, but too few fingerprints to test the other calls
        else:
            status = "no_difference"

        # Name the node behind each single read, where exactly one node showed that fingerprint.
        owners: dict[int, set[str]] = {}
        for slot, who in self.pairs:
            owners.setdefault(slot, set()).add(who)
        # One value next to two names: the provider may split a batch across nodes (Alchemy appears to), and
        # then a name and a value from one batch don't belong together. So name nobody.
        split = any(len(who) > 1 for who in owners.values())
        named: Counter[str] = Counter()
        for slot, n in self.single.items():
            if not split and slot in owners:
                named[next(iter(owners[slot]))] += n
        return {
            "status": status,
            "differs_by": [k for k, p in (("identity", p_id), ("fingerprint", p_slot)) if p < ALPHA / 2]
            if status == "differs" else [],
            "nodes": [{"identity": k, "count": n, "share": n / n_batched} for k, n in self.batched.most_common()],
            "batched_answers": n_batched,
            "batch_may_be_split": split,
            "batched_reads": sum(self.batch_slots.values()),
            "single_reads": sum(self.single.values()),
            "single_reads_by_node": dict(named.most_common()),
            "fingerprints": sorted(set(self.single) | set(self.batch_slots)),
            "errors": self.errors,
        }
