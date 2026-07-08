"""Tests for the bare investigation loop.

Step 1 loop: given the tools it has (only `registry` for now), collect signals,
use the cache so an immutable version is never re-fetched, and return a stub
verdict. Real scoring and reasoning arrive in later steps. Tools are injected so
these tests need no network.
"""

from cache import Cache
from agent.loop import investigate
from signals.base import Signal


def _fake_signal():
    return Signal(
        name="registry_metadata",
        source="npm_registry",
        value={"latest_version": "1.3.0", "version_count": 3},
        latency_ms=1,
    )


async def test_investigate_returns_a_stub_verdict_with_evidence():
    async def fake_registry(pkg, version):
        return _fake_signal()

    verdict = await investigate(
        "npm", "leftpad", "1.3.0", tools={"registry_metadata": fake_registry}
    )

    assert verdict.package == "leftpad"
    assert verdict.version == "1.3.0"
    assert verdict.ecosystem == "npm"
    assert verdict.decision in ("ALLOW", "FLAG", "BLOCK")
    assert verdict.decided_by == "stub"
    assert len(verdict.evidence) == 1
    assert verdict.evidence[0]["signal"] == "registry_metadata"


async def test_investigate_serves_the_second_run_from_cache(tmp_path):
    calls = {"n": 0}

    async def counting_registry(pkg, version):
        calls["n"] += 1
        return _fake_signal()

    cache = Cache(tmp_path)
    tools = {"registry_metadata": counting_registry}

    await investigate("npm", "leftpad", "1.3.0", cache=cache, tools=tools)
    await investigate("npm", "leftpad", "1.3.0", cache=cache, tools=tools)

    # The version is immutable, so the tool runs once and the cache serves the rest.
    assert calls["n"] == 1


async def test_investigate_does_not_cache_failed_signals(tmp_path):
    calls = {"n": 0}

    async def failing_registry(pkg, version):
        calls["n"] += 1
        return Signal(
            name="registry_metadata",
            source="npm_registry",
            value=None,
            error="connection refused",
        )

    cache = Cache(tmp_path)
    tools = {"registry_metadata": failing_registry}

    await investigate("npm", "leftpad", "1.3.0", cache=cache, tools=tools)
    await investigate("npm", "leftpad", "1.3.0", cache=cache, tools=tools)

    # A failed signal must not be cached, so the second run tries again.
    assert calls["n"] == 2
