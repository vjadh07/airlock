"""The `osv` signal: known advisories for this exact version, from OSV.dev.

Queries the OSV.dev API for the exact (package, version). OSV aggregates
GitHub advisories, npm audit data, and crucially a malware feed: a package
flagged as known-malicious carries a "MAL-" advisory id. That flag is the single
strongest deterministic signal we can get, so the tool surfaces it explicitly.
Normalization only; scoring decides what to do with it.
"""

from __future__ import annotations

import time

from signals.base import Signal
from signals.http import fetch

OSV_QUERY_URL = "https://api.osv.dev/v1/query"

# CWE-506 is "Embedded Malicious Code". GitHub advisories for sabotaged/backdoored
# packages carry it even when there is no MAL- id (e.g. node-ipc@10.1.1), so we
# treat it as a malware signal alongside OSV's own MAL- malware feed.
MALWARE_CWE = "CWE-506"


def _is_malicious(vuln: dict) -> bool:
    """A vuln marks the package as known-malicious if it is from OSV's malware
    feed (MAL- id, sometimes carried as an alias) or classified CWE-506."""
    identifiers = [vuln.get("id"), *vuln.get("aliases", [])]
    if any(str(i).startswith("MAL-") for i in identifiers if i):
        return True
    cwe_ids = vuln.get("database_specific", {}).get("cwe_ids", []) or []
    return MALWARE_CWE in cwe_ids


async def osv(pkg: str, version: str) -> Signal:
    started = time.perf_counter()
    body = {"version": version, "package": {"name": pkg, "ecosystem": "npm"}}

    try:
        response = await fetch("POST", OSV_QUERY_URL, json=body)
        response.raise_for_status()
        doc = response.json()
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="osv_advisories",
            source="osv",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    vulns = doc.get("vulns", []) or []
    ids = [v.get("id") for v in vulns if v.get("id")]
    malicious = any(_is_malicious(v) for v in vulns)

    value = {
        "vuln_count": len(vulns),
        "ids": ids,
        "malicious": malicious,
    }

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="osv_advisories",
        source="osv",
        value=value,
        raw=doc,
        latency_ms=latency_ms,
    )
