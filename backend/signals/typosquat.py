"""The `typosquat` signal: is this name a near-miss of a popular package?

Computes Levenshtein edit distance from the package name to each name in a seed
list of popular npm packages, plus a length-normalized `distance_ratio`. An exact
match means this *is* the popular package (safe). A distance of one or two,
without an exact match, is the classic typosquat / dependency-confusion pattern,
reported as a `suspicious` candidate.

`suspicious` is a candidate flag, NOT a verdict. Edit distance alone cannot tell
a real intentional riff (preact vs react, vuex vs vue) from a squat (raect vs
react): many legitimate popular packages sit one edit from another. Suppressing
those false positives requires corroboration -- does the candidate itself have
real downloads, age, and a matching repo? -- which is the scoring layer's job
(Step 4) and the reasoning layer's (Step 6), not this deterministic signal's.

Pure and deterministic: no network. The seed list is injected so the tool never
hard-depends on any single list, which keeps it easy to test.
"""

from __future__ import annotations

import time
from typing import Sequence

from signals.base import Signal
from signals.popular_npm import POPULAR_NPM

# One or two edits from a popular name is the typosquat danger zone. Zero is an
# exact match (the real package); three or more is a different name.
SUSPICIOUS_MAX_DISTANCE = 2


def _levenshtein(a: str, b: str) -> int:
    """Edit distance between two strings (insertions, deletions, substitutions)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            current.append(
                min(
                    previous[j] + 1,       # deletion
                    current[j - 1] + 1,    # insertion
                    previous[j - 1] + cost,  # substitution
                )
            )
        previous = current
    return previous[-1]


async def typosquat(pkg: str, seeds: Sequence[str] | None = None) -> Signal:
    started = time.perf_counter()
    seed_list = tuple(seeds) if seeds is not None else POPULAR_NPM

    nearest = None
    best_distance = None
    for candidate in seed_list:
        distance = _levenshtein(pkg, candidate)
        if best_distance is None or distance < best_distance:
            best_distance = distance
            nearest = candidate
            if distance == 0:
                break

    is_known_popular = best_distance == 0
    suspicious = (not is_known_popular) and best_distance is not None and best_distance <= SUSPICIOUS_MAX_DISTANCE

    # Length-normalized: edits over the longer of the two names. Lets scoring
    # weigh a 2-edit miss on a short name differently from one on a long name.
    distance_ratio = None
    if best_distance is not None and nearest is not None:
        longest = max(len(pkg), len(nearest)) or 1
        distance_ratio = round(best_distance / longest, 3)

    value = {
        "nearest": nearest,
        "distance": best_distance,
        "distance_ratio": distance_ratio,
        "is_known_popular": is_known_popular,
        "suspicious": suspicious,
    }

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="typosquat",
        source="edit_distance",
        value=value,
        latency_ms=latency_ms,
    )
