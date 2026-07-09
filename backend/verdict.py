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
    confidence: str  # low | medium | high  (ordinal, derived from signal coverage)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    reasoning: str = ""
    recommended_action: str = ""
    report: str = ""  # the agent's plain-English incident narration (explanation only)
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


_RECOMMENDED_ACTION = {
    "BLOCK": "Do not install. This package shows behavior consistent with malware.",
    "FLAG": "Review before installing. Airlock found concerns worth a human look.",
    "ALLOW": "No blocking concerns found by static inspection.",
}


def build_verdict(ecosystem: str, pkg: str, version: str, signals: list) -> Verdict:
    """Turn collected signals into a deterministic ALLOW / FLAG / BLOCK verdict.

    Hard rules run first (auto-BLOCK on unambiguous evidence); otherwise the risk
    rubric decides FLAG vs ALLOW. No model is involved, so the result is fully
    reproducible.
    """
    # Import here to keep the verdict schema import-light and avoid cycles.
    from scoring.rules import hard_block
    from scoring.score import assess, confidence_level

    # Only a dict value is usable by scoring; anything else (an error, or a
    # malformed non-dict value) is treated as a missing signal so the layer
    # degrades gracefully instead of raising.
    values = {
        s.name: (s.value if (s.error is None and isinstance(s.value, dict)) else None)
        for s in signals
    }

    blocked = hard_block(values)
    if blocked is not None:
        reason, _ = blocked
        decision, reasons = "BLOCK", [reason]
        decided_by = "rule"
    else:
        decision, reasons = assess(values)
        decided_by = "rule"

    confidence = confidence_level(values, decided_by_hard_rule=blocked is not None)
    reasoning = " ".join(reasons) if reasons else "No blocking or suspicious signals found."

    return Verdict(
        package=pkg,
        version=version,
        ecosystem=ecosystem,
        decision=decision,
        confidence=confidence,
        evidence=[evidence_from_signal(s) for s in signals],
        reasoning=reasoning,
        recommended_action=_RECOMMENDED_ACTION[decision],
        decided_by=decided_by,
    )
