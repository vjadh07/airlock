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
from signals.downloads import downloads
from signals.osv import osv
from signals.registry import registry
from signals.typosquat import typosquat
from verdict import Verdict, build_stub_verdict

# name -> async tool(pkg, version) -> Signal.
Tool = Callable[[str, str], Awaitable[Signal]]


# Some tools only need the name; wrap them to the uniform (pkg, version) shape so
# the bare loop can run them side by side. The repo and scorecard tools chain off
# the registry's resolved repository URL, so they are driven by the agentic
# orchestrator (a later step), not this flat default set.
async def _downloads(pkg: str, version: str) -> Signal:
    return await downloads(pkg)


async def _typosquat(pkg: str, version: str) -> Signal:
    return await typosquat(pkg)


DEFAULT_TOOLS: dict[str, Tool] = {
    "registry_metadata": registry,
    "downloads": _downloads,
    "osv_advisories": osv,
    "typosquat": _typosquat,
}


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
