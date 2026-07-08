"""The Verdict schema and a builder.

A Verdict is what an investigation returns: a decision (ALLOW / FLAG / BLOCK),
a confidence, the evidence that supports it, a plain-English reason, and who
decided (a hard rule, the agent, or -- for now -- a stub). Real scoring and
reasoning fill this in during later steps.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Verdict:
    package: str
    version: str
    ecosystem: str
    decision: str  # ALLOW | FLAG | BLOCK
    confidence: float
    evidence: list[dict[str, Any]] = field(default_factory=list)
    reasoning: str = ""
    recommended_action: str = ""
    decided_by: str = "stub"  # rule | agent | stub

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evidence_from_signal(signal) -> dict[str, Any]:
    """Turn a Signal into one evidence row for the verdict."""
    detail = signal.error if signal.error else _summarize(signal.value)
    return {
        "signal": signal.name,
        "severity": signal.severity,
        "detail": detail,
        "source": signal.source,
    }


def _summarize(value: Any) -> str:
    if isinstance(value, dict):
        return ", ".join(f"{k}={value[k]}" for k in list(value)[:4])
    return str(value)


def build_stub_verdict(ecosystem: str, pkg: str, version: str, signals: list) -> Verdict:
    """Step 1 stub: collect evidence, do not judge risk yet.

    Scoring and hard rules arrive in step 4; until then every package comes back
    as FLAG with decided_by = "stub" so it is obvious no real decision was made.
    """
    return Verdict(
        package=pkg,
        version=version,
        ecosystem=ecosystem,
        decision="FLAG",
        confidence=0.0,
        evidence=[evidence_from_signal(s) for s in signals],
        reasoning="Stub verdict: signals collected, scoring layer not implemented yet.",
        recommended_action="Review manually. Airlock scoring is not wired up yet.",
        decided_by="stub",
    )
