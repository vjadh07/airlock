"""Shared GitHub URL parsing for the repo and scorecard signals.

npm's `repository` field appears in many forms. All of these must resolve to the
same (owner, repo) or a legitimate package is falsely reported as having no
source repo:

    https://github.com/owner/repo(.git)
    http://www.github.com/owner/repo
    git://github.com/owner/repo.git
    ssh://git@github.com/owner/repo         (userinfo in the authority)
    git@github.com:owner/repo.git            (scp-like remote)
    github:owner/repo                        (npm shorthand)
    owner/repo                               (bare, defaults to GitHub)

Anything not on github.com resolves to None.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

GITHUB_HOSTS = ("github.com", "www.github.com")

# scp-like remote: user@host:owner/repo (no scheme, single colon before path).
_SCP_RE = re.compile(r"^[\w.-]+@([\w.-]+):(.+)$")
# provider shorthand: github:owner/repo (npm supports github/gitlab/bitbucket/gist).
_SHORTHAND_RE = re.compile(r"^([A-Za-z]+):(.+)$")
# bare owner/repo with no scheme or host.
_BARE_RE = re.compile(r"^[\w.-]+/[\w.-]+$")


def _clean_repo(name: str) -> str:
    if name.endswith(".git"):
        name = name[: -len(".git")]
    return name


def _from_path(path: str) -> tuple[str, str] | None:
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        return None
    return parts[0], _clean_repo(parts[1])


def github_owner_repo(repository_url: str | None) -> tuple[str, str] | None:
    if not repository_url:
        return None
    url = repository_url.strip()
    if not url:
        return None

    # Proper URL with a scheme (https, git, ssh, git+ssh, ...).
    if "://" in url:
        parsed = urlparse(url)
        # hostname strips userinfo and port and lowercases, unlike netloc.
        if parsed.hostname not in GITHUB_HOSTS:
            return None
        return _from_path(parsed.path)

    # scp-like remote: git@github.com:owner/repo.git
    scp = _SCP_RE.match(url)
    if scp:
        host, path = scp.group(1), scp.group(2)
        if host.lower() not in GITHUB_HOSTS:
            return None
        return _from_path(path)

    # provider shorthand: github:owner/repo (only GitHub resolves here).
    shorthand = _SHORTHAND_RE.match(url)
    if shorthand:
        provider, path = shorthand.group(1).lower(), shorthand.group(2)
        if provider != "github":
            return None
        return _from_path(path)

    # bare owner/repo defaults to GitHub.
    if _BARE_RE.match(url):
        return _from_path(url)

    return None
