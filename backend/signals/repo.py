"""The `repo` signal: does the claimed source repository check out?

Takes the repository URL that the registry tool normalized, resolves the GitHub
owner/name, and pulls repo metadata from the GitHub API: stars, creation date,
last push, archived state, whether the repo exists at all. A package that claims
an open-source home whose repo is missing or non-GitHub is a red flag. (Deeper
checks like package/repo name mismatch are left to the scoring layer.) This tool
collects and normalizes; scoring judges it.
"""

from __future__ import annotations

import time

from config import GITHUB_TOKEN
from signals.base import Signal
from signals.github import github_owner_repo
from signals.http import fetch

GITHUB_API = "https://api.github.com/repos"


def _not_github_value() -> dict:
    return {
        "is_github": False,
        "exists": False,
        "full_name": None,
        "stars": None,
        "created_at": None,
        "pushed_at": None,
        "archived": None,
        "open_issues": None,
    }


async def repo(repository_url: str | None) -> Signal:
    started = time.perf_counter()

    owner_repo = github_owner_repo(repository_url)
    if owner_repo is None:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="repo_metadata",
            source="github",
            value=_not_github_value(),
            latency_ms=latency_ms,
        )

    owner, name = owner_repo
    url = f"{GITHUB_API}/{owner}/{name}"
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"

    try:
        # GitHub 301-redirects renamed/moved repos to their canonical URL, so
        # follow redirects or a legitimate renamed repo reads as missing.
        response = await fetch("GET", url, headers=headers, follow_redirects=True)
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="repo_metadata",
            source="github",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    # A 404 is a finding (the claimed repo does not exist), not a tool failure.
    if response.status_code == 404:
        latency_ms = int((time.perf_counter() - started) * 1000)
        value = _not_github_value()
        value["is_github"] = True
        return Signal(
            name="repo_metadata",
            source="github",
            value=value,
            latency_ms=latency_ms,
        )

    try:
        response.raise_for_status()
        doc = response.json()
    except Exception as exc:
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(
            name="repo_metadata",
            source="github",
            value=None,
            latency_ms=latency_ms,
            error=str(exc),
        )

    value = {
        "is_github": True,
        "exists": True,
        "full_name": doc.get("full_name"),
        "stars": doc.get("stargazers_count"),
        "created_at": doc.get("created_at"),
        "pushed_at": doc.get("pushed_at"),
        "archived": doc.get("archived"),
        "open_issues": doc.get("open_issues_count"),
    }

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="repo_metadata",
        source="github",
        value=value,
        raw=doc,
        latency_ms=latency_ms,
    )
