"""The investigation loop.

Step 1 is deliberately bare: run the tools we have, cache each signal by the
immutable (ecosystem, package, version), and return a stub verdict. Later steps
make the loop agentic (the LLM chooses tool order and branches) and replace the
stub with real scoring. Tools are injected so the loop stays easy to test.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Awaitable, Callable, Optional

from cache import Cache
from signals.base import Signal
from signals.registry import registry
from verdict import Verdict, build_stub_verdict

# name -> async tool(pkg, version) -> Signal. Only registry exists so far.
Tool = Callable[[str, str], Awaitable[Signal]]
DEFAULT_TOOLS: dict[str, Tool] = {"registry_metadata": registry}


async def investigate(
    ecosystem: str,
    pkg: str,
    version: str,
    cache: Optional[Cache] = None,
    tools: Optional[dict[str, Tool]] = None,
) -> Verdict:
    tools = tools if tools is not None else DEFAULT_TOOLS
    signals: list[Signal] = []

    for name, tool in tools.items():
        signal = _from_cache(cache, ecosystem, pkg, version, name)
        if signal is None:
            signal = await tool(pkg, version)
            # An immutable version caches forever, but never cache a failure.
            if cache is not None and signal.error is None:
                cache.set(ecosystem, pkg, version, name, asdict(signal))
        signals.append(signal)

    return build_stub_verdict(ecosystem, pkg, version, signals)


def _from_cache(
    cache: Optional[Cache], ecosystem: str, pkg: str, version: str, name: str
) -> Optional[Signal]:
    if cache is None:
        return None
    cached = cache.get(ecosystem, pkg, version, name)
    if cached is None:
        return None
    return Signal(**cached)
