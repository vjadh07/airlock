"""Deterministic hard rules: the auto-BLOCK decisions.

These fire before any model is involved and encode only unambiguous, conjunctive
evidence -- the kind of thing that is malicious with essentially no legitimate
explanation. A single weak signal never blocks; that is what keeps the false-
positive rate defensible. The model can never override these.
"""

from __future__ import annotations

from typing import Optional


def hard_block(values: dict[str, Optional[dict]]) -> Optional[tuple[str, str]]:
    """Return (reason, deciding_signal) if the package must be BLOCKed, else None."""
    inst = values.get("install_scripts")
    if inst and inst.get("runs_remote_code"):
        return (
            "An install script fetches a remote resource and executes it.",
            "install_scripts",
        )

    osv = values.get("osv_advisories")
    if osv and osv.get("malicious"):
        return ("Listed as known-malicious in the OSV database.", "osv_advisories")

    return None
