"""The `downloads` signal: how much is this package actually used?

Hits the npm downloads range API for the last month, then normalizes it into a
weekly total, a monthly total, and a recent-vs-prior ratio (last seven days over
the previous seven). Near-zero downloads on a package that claims to be useful,
or a sudden spike on a brand-new package, are both risk signals; scoring reads
these normalized numbers later. This tool only collects and normalizes.
"""

from __future__ import annotations

import time

from signals.base import Signal
from signals.http import fetch

DOWNLOADS_BASE = "https://api.npmjs.org/downloads/range/last-month"


async def downloads(pkg: str) -> Signal:
    started = time.perf_counter()
    url = f"{DOWNLOADS_BASE}/{pkg}"

    try:
        response = await fetch("GET", url)
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="downloads",
            source="npm_downloads",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    # npm returns 404 for a package with no download history yet. That is the
    # brand-new package we most want to flag: a near-zero finding, not a failure.
    if response.status_code == 404:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="downloads",
            source="npm_downloads",
            value={
                "last_week": 0,
                "last_month": 0,
                "recent_vs_prior_ratio": None,
                "spiked_from_zero": False,
                "no_data": True,
            },
            latency_ms=latency_ms,
        )

    try:
        response.raise_for_status()
        doc = response.json()
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="downloads",
            source="npm_downloads",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    daily = [int(d.get("downloads", 0)) for d in doc.get("downloads", [])]
    last_week = sum(daily[-7:])
    last_month = sum(daily)

    # Compare the last seven days against the seven before them. Needs two full
    # weeks of history; otherwise the ratio is not meaningful. When the prior
    # week was zero the ratio is undefined, so a spike from nothing (the classic
    # brand-new-package spike) is carried by a dedicated flag instead.
    recent_vs_prior_ratio = None
    spiked_from_zero = False
    if len(daily) >= 14:
        recent = sum(daily[-7:])
        prior = sum(daily[-14:-7])
        if prior > 0:
            recent_vs_prior_ratio = round(recent / prior, 3)
        elif recent > 0:
            spiked_from_zero = True

    value = {
        "last_week": last_week,
        "last_month": last_month,
        "recent_vs_prior_ratio": recent_vs_prior_ratio,
        "spiked_from_zero": spiked_from_zero,
        "no_data": False,
    }

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="downloads",
        source="npm_downloads",
        value=value,
        raw=doc,
        latency_ms=latency_ms,
    )
