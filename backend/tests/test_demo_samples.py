"""Tests for the built-in demo samples.

These let the companion show a real catch offline: the sample is investigated
through the exact same pipeline as a real package, but its tarball and metadata
are served locally, so the demo needs no network and always tells the same story.
"""

from agent.investigator import investigate_agentic
from demo_samples import DEMO_SAMPLES, demo_tool, is_demo
from llm import FakeLLM, LLMResponse


def test_is_demo_recognizes_registered_samples():
    (name, version), _ = next(iter(DEMO_SAMPLES.items()))
    assert is_demo(name, version) is True
    assert is_demo("left-pad", "1.3.0") is False


async def test_demo_fetch_extracts_locally_and_sets_package_root():
    (name, version), _ = next(iter(DEMO_SAMPLES.items()))
    context = {}
    sig = await demo_tool("fetch_tarball", name, version, context)

    assert sig is not None and sig.error is None
    assert "package_root" in context
    assert sig.value["package_root"].endswith("package") or context["package_root"]


async def test_demo_metadata_is_synthetic_and_needs_no_network():
    (name, version), _ = next(iter(DEMO_SAMPLES.items()))
    reg = await demo_tool("registry_metadata", name, version, {})
    dl = await demo_tool("downloads", name, version, {})
    osv = await demo_tool("osv_advisories", name, version, {})

    assert reg.error is None and "first_published" in reg.value
    assert dl.error is None and dl.value["last_week"] < 50  # brand new, near-zero
    assert osv.error is None and osv.value["malicious"] is False


async def test_demo_tool_returns_none_for_non_demo_package():
    assert await demo_tool("fetch_tarball", "left-pad", "1.3.0", {}) is None


async def test_agent_blocks_the_demo_malware_fully_offline():
    # No httpx_mock: a correct demo path must touch the network zero times.
    fake = FakeLLM(script=[LLMResponse()])  # model stops immediately; backfill does the work

    verdict = await investigate_agentic("npm", "chalk-themes", "1.0.0", llm=fake)

    assert verdict.decision == "BLOCK"
    assert verdict.decided_by == "rule"
    assert any(e["signal"] == "deobfuscate" for e in verdict.evidence)


async def test_agent_flags_the_suspicious_but_benign_sample_offline():
    # Same shape of sample (install hook + obfuscation) but the decoded payload
    # is harmless, so no hard rule fires: FLAG, not BLOCK. The low-false-positive
    # story, fully offline.
    fake = FakeLLM(script=[LLMResponse()])

    verdict = await investigate_agentic("npm", "fast-json-parse", "2.0.1", llm=fake)

    assert verdict.decision == "FLAG"
    assert verdict.decided_by == "rule"
