"""One question, asked in two places: could two sets of samples have come from the same pool?"""

from __future__ import annotations

import random

ALPHA = 0.01  # accept a 1% chance of calling plain sampling luck a difference
_MAX_WORK = 4_000_000
_MAX_HAND = 2_500  # answers per side that the test deals out


def distance(a: dict[str, int], b: dict[str, int]) -> float:
    """0 = same mix, 1 = nothing in common (total variation distance)."""
    na, nb = sum(a.values()), sum(b.values())
    if not na or not nb:
        return 0.0
    return sum(abs(a.get(k, 0) / na - b.get(k, 0) / nb) for k in set(a) | set(b)) / 2


def _cap(hand: dict[str, int]) -> dict[str, int]:
    """Shrink a very large set in proportion. Fewer answers prove less, so this can hide a tiny change, never invent one.

    Without it the cost follows a number in the snapshot file: two million answers take over ten minutes.
    """
    n = sum(hand.values())
    return hand if n <= _MAX_HAND else {k: v * _MAX_HAND // n for k, v in hand.items()}


def p_value(a: dict[str, int], b: dict[str, int], seed: int = 0) -> float:
    """Chance that one unchanged pool would give two sets of answers at least this different.

    Permutation test: pool all the answers, deal them back out at random many times, and count how
    often the two hands differ as much as the real ones do. No assumption about the pool's shape.
    The seed is fixed, so the same two snapshots always give the same result.
    """
    a, b = _cap(a), _cap(b)
    na, nb = sum(a.values()), sum(b.values())
    if not na or not nb:
        return 1.0
    observed = distance(a, b)
    if observed <= 0:
        return 1.0
    keys = sorted(set(a) | set(b))
    total = [a.get(k, 0) + b.get(k, 0) for k in keys]
    pool = [n for n, t in enumerate(total) for _ in range(t)]
    # distance() again, on plain lists because this runs thousands of times.
    limit = 2 * (observed - 1e-9)
    rng = random.Random(seed)
    rounds = max(2000, min(10_000, _MAX_WORK // len(pool)))
    hits = 0
    for n in range(1, rounds + 1):
        hand = [0] * len(keys)
        for k in rng.sample(pool, na):
            hand[k] += 1
        if sum(abs(h / na - (t - h) / nb) for h, t in zip(hand, total, strict=True)) >= limit:
            hits += 1
            if hits >= 100:  # clearly not rare; stop early
                return (hits + 1) / (n + 1)
    return (hits + 1) / (rounds + 1)
