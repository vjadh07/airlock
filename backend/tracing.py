"""Structured investigation trace: one event per step, human-readable, so the
loop, the SSE stream (Phase 3), and Sargeant Air (Phase 4) all read the same feed.

Named `tracing` (not `trace`) to avoid shadowing Python's stdlib `trace` module.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional


@dataclass
class TraceEvent:
    kind: str  # agent_thought | tool_started | tool_result | verdict
    data: dict = field(default_factory=dict)


class TraceCollector:
    """Accumulates trace events and, optionally, streams them live.

    `.events` always holds the full ordered history (used by the JSON path and
    tests). `on_emit`, if given, is called with each TraceEvent the instant it is
    emitted, which is how the SSE endpoint pushes events to the client as the
    investigation runs instead of waiting for it to finish.
    """

    def __init__(self, on_emit: Optional[Callable[[TraceEvent], None]] = None) -> None:
        self.events: list[TraceEvent] = []
        self._on_emit = on_emit

    def emit(self, kind: str, **data) -> None:
        event = TraceEvent(kind=kind, data=data)
        self.events.append(event)
        if self._on_emit is not None:
            self._on_emit(event)
