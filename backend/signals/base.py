"""The Signal contract and the Ecosystem protocol.

Every tool returns the same Signal envelope. A uniform shape is what makes
streaming, scoring, testing, and graceful degradation clean. When a tool fails,
it sets `error` and the agent proceeds with partial evidence instead of crashing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Protocol


# Allowed severity levels, low to high. Kept here so every layer agrees on them.
SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Signal:
    name: str  # e.g. "registry_metadata"
    source: str  # e.g. "npm_registry"
    value: Any = None  # normalized finding, or None if the tool failed
    severity: str = "info"  # info | low | medium | high | critical
    weight: float = 0.0  # contribution to the risk score (set by scoring later)
    raw: Any = None  # raw payload, kept for the trace and debugging
    latency_ms: int = 0
    error: Optional[str] = None  # set if the tool failed


class Ecosystem(Protocol):
    """The tool layer behind a protocol so PyPI can be added later.

    Only npm is implemented for now. Each method is a signal tool that returns
    the uniform Signal envelope. The protocol grows as tools are added.
    """

    name: str

    # Metadata signals: who is this package?
    async def registry(self, pkg: str, version: str) -> Signal: ...
    async def downloads(self, pkg: str) -> Signal: ...
    async def osv(self, pkg: str, version: str) -> Signal: ...
    async def typosquat(self, pkg: str) -> Signal: ...
    # repo and scorecard chain off the repository URL that `registry` resolves,
    # so they take that URL rather than the package name.
    async def repo(self, repository_url: str | None) -> Signal: ...
    async def scorecard(self, repository_url: str | None) -> Signal: ...
