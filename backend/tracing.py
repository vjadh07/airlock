"""Structured investigation trace: one event per step, human-readable, so the
loop, the SSE stream (Phase 3), and Sargeant Air (Phase 4) all read the same feed.

Named `tracing` (not `trace`) to avoid shadowing Python's stdlib `trace` module.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class TraceEvent:
    kind: str  # agent_thought | tool_started | tool_result | verdict
    data: dict = field(default_factory=dict)


class TraceCollector:
    def __init__(self) -> None:
        self.events: list[TraceEvent] = []

    def emit(self, kind: str, **data) -> None:
        self.events.append(TraceEvent(kind=kind, data=data))
