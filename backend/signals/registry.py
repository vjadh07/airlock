"""The `registry` signal: who is this package, per the npm registry.

Hits https://registry.npmjs.org/{pkg}, normalizes the document into a small,
predictable dict, and returns a Signal. This is a deterministic tool: the same
registry document always produces the same Signal. Risk scoring happens later
in a separate layer; here we only collect and normalize evidence.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from signals.base import Signal

REGISTRY_BASE = "https://registry.npmjs.org"
TIMEOUT_SECONDS = 10.0


def _normalize_repository_url(repository: Any) -> str | None:
    """npm's repository field can be a string or an object with a `url`.

    Normalize either form to a plain https URL: drop a leading `git+` and a
    trailing `.git` so downstream tools can resolve the GitHub repo.
    """
    if isinstance(repository, dict):
        url = repository.get("url")
    elif isinstance(repository, str):
        url = repository
    else:
        url = None

    if not url:
        return None

    if url.startswith("git+"):
        url = url[len("git+"):]
    if url.endswith(".git"):
        url = url[: -len(".git")]
    return url


async def registry(pkg: str, version: str) -> Signal:
    started = time.perf_counter()
    url = f"{REGISTRY_BASE}/{pkg}"

    try:
        async with httpx.AsyncClient(timeout=TIMEOUT_SECONDS) as client:
            response = await client.get(url)
            response.raise_for_status()
            doc = response.json()
    except Exception as exc:  # network error, bad status, bad JSON
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="registry_metadata",
            source="npm_registry",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    versions = doc.get("versions", {})
    dist_tags = doc.get("dist-tags", {})
    latest_version = dist_tags.get("latest")
    times = doc.get("time", {})
    maintainers = [m.get("name") for m in doc.get("maintainers", []) if m.get("name")]

    latest_meta = versions.get(latest_version, {}) if latest_version else {}
    deprecated = bool(latest_meta.get("deprecated") or doc.get("deprecated"))

    value = {
        "latest_version": latest_version,
        "version_count": len(versions),
        "maintainers": maintainers,
        "first_published": times.get("created"),
        "last_published": times.get("modified"),
        "requested_version_exists": version in versions,
        "deprecated": deprecated,
        "repository_url": _normalize_repository_url(doc.get("repository")),
    }

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="registry_metadata",
        source="npm_registry",
        value=value,
        raw=doc,
        latency_ms=latency_ms,
    )
