"""Tests for the LLM provider seam.

The agent loop talks to this seam, not to any vendor SDK, so tests stay offline
by driving a FakeLLM that replays scripted responses deterministically.
"""

from llm import FakeLLM, LLMResponse, ToolCall


async def test_fake_llm_returns_scripted_responses_in_order():
    fake = FakeLLM(script=[
        LLMResponse(text=None, tool_calls=[ToolCall(id="1", name="registry_metadata", input={})]),
        LLMResponse(text="done", tool_calls=[]),
    ])

    first = await fake.decide("sys", [], [])
    assert first.tool_calls[0].name == "registry_metadata"

    second = await fake.decide("sys", [], [])
    assert second.tool_calls == []
    assert second.text == "done"
