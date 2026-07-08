"""The `scorecard` signal: the project's OpenSSF Scorecard, if any.

Takes the resolved GitHub repo URL and queries the public OpenSSF Scorecard API
for an aggregate security-posture score (0-10) covering practices like branch
protection, pinned dependencies, and dangerous workflows. Many packages have no
scorecard on file; that is normal and reported as unavailable, not an error.
Collect and normalize only; scoring decides what a low score is worth.
"""

from __future__ import annotations

import time

from signals.base import Signal
from signals.github import github_owner_repo
from signals.http import fetch

SCORECARD_API = "https://api.securityscorecards.dev/projects/github.com"


def _unavailable_value() -> dict:
    return {"available": False, "score": None}


async def scorecard(repository_url: str | None) -> Signal:
    started = time.perf_counter()

    owner_repo = github_owner_repo(repository_url)
    if owner_repo is None:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="scorecard",
            source="openssf_scorecard",
            value=_unavailable_value(),
            latency_ms=latency_ms,
        )

    owner, name = owner_repo
    url = f"{SCORECARD_API}/{owner}/{name}"

    try:
        response = await fetch("GET", url)
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="scorecard",
            source="openssf_scorecard",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    # No scorecard on file (404) is normal, not a tool failure.
    if response.status_code == 404:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="scorecard",
            source="openssf_scorecard",
            value=_unavailable_value(),
            latency_ms=latency_ms,
        )

    try:
        response.raise_for_status()
        doc = response.json()
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="scorecard",
            source="openssf_scorecard",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    value = {"available": True, "score": doc.get("score")}

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="scorecard",
        source="openssf_scorecard",
        value=value,
        raw=doc,
        latency_ms=latency_ms,
    )
