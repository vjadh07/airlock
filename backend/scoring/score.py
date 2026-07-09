"""Deterministic risk assessment for the non-blocked cases.

When no hard rule fires, this decides FLAG vs ALLOW from the signals, again with
no model involved. The design is conservative on purpose:

- An "established" package (lots of downloads, a real starred repo, or years of
  history) is given the benefit of the doubt and only the strongest concerns can
  raise it above ALLOW -- this is the protection for esbuild/sharp/puppeteer,
  which legitimately ship postinstall builds and minified code.
- For everything else, only *combinations* of concerns raise a FLAG. The weak
  scan_contents booleans never FLAG on their own; they need an install hook or
  another corroborating signal, per the council's guidance.
- If essentially no evidence came back, the package cannot be cleared, so it is
  a FLAG for "insufficient evidence" -- never a false ALLOW.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

NEW_PACKAGE_DAYS = 30
NEAR_ZERO_WEEKLY_DOWNLOADS = 50
ESTABLISHED_WEEKLY_DOWNLOADS = 10_000
ESTABLISHED_STARS = 500


def _age_days(values: dict) -> Optional[float]:
    reg = values.get("registry_metadata") or {}
    published = reg.get("first_published")
    if not published:
        return None
    try:
        dt = datetime.fromisoformat(published.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).total_seconds() / 86400


def is_established(values: dict) -> bool:
    """Established means actually used/trusted -- real download volume or a real
    starred repo. Age alone does NOT count: a squatter can sit unused for years,
    and treating "old" as trusted would skip the very checks that catch it.
    """
    dl = values.get("downloads") or {}
    if (dl.get("last_week") or 0) >= ESTABLISHED_WEEKLY_DOWNLOADS:
        return True
    repo = values.get("repo_metadata") or {}
    if (repo.get("stars") or 0) >= ESTABLISHED_STARS:
        return True
    return False


def usable_count(values: dict) -> int:
    return sum(1 for v in values.values() if v is not None)


def assess(values: dict) -> tuple[str, list[str]]:
    """Return (decision, reasons) for a package no hard rule blocked."""
    if usable_count(values) == 0:
        return "FLAG", ["Insufficient evidence: every signal failed to load."]

    reasons: list[str] = []
    established = is_established(values)

    inst = values.get("install_scripts") or {}
    scan = values.get("scan_contents") or {}
    typo = values.get("typosquat") or {}
    repo = values.get("repo_metadata") or {}
    osv = values.get("osv_advisories") or {}
    dl = values.get("downloads") or {}

    has_hooks = bool(inst.get("has_install_hooks"))
    scan_flag_count = len(scan.get("flags", []))

    # Known (non-malicious) advisories are worth surfacing regardless of standing.
    if (osv.get("vuln_count") or 0) > 0:
        reasons.append(f"Has {osv['vuln_count']} known OSV advisory(ies).")

    if not established:
        if typo.get("suspicious"):
            reasons.append(
                f"Name is {typo.get('distance')} edit(s) from the popular package "
                f"'{typo.get('nearest')}'."
            )

        if repo.get("is_github") and repo.get("exists") is False:
            reasons.append("Claims a GitHub repository that does not exist.")

        age = _age_days(values)
        near_zero = (dl.get("last_week") or 0) < NEAR_ZERO_WEEKLY_DOWNLOADS
        if age is not None and age < NEW_PACKAGE_DAYS and near_zero and has_hooks:
            reasons.append(
                "Brand-new package with almost no downloads that runs an install script."
            )

        if has_hooks and (scan.get("obfuscation") or scan.get("credential_access")):
            reasons.append("Install hook alongside obfuscated or credential-accessing code.")

        if has_hooks and scan_flag_count >= 2:
            reasons.append("Install hook alongside multiple suspicious content signals.")

    if reasons:
        return "FLAG", reasons
    return "ALLOW", []


def confidence_level(values: dict, decided_by_hard_rule: bool) -> str:
    if decided_by_hard_rule:
        return "high"
    usable = usable_count(values)
    if usable <= 2:
        return "low"
    if is_established(values):
        return "high"
    return "medium"
