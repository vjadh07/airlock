"""LLM provider seam.

The agent loop talks to this, not to any vendor SDK, so the provider is
swappable and tests stay offline. `decide` returns either tool calls to run or
a final text answer (no tool calls). FakeLLM replays a scripted list for
deterministic tests; AnthropicLLM is the real implementation for the demo.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional, Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict


@dataclass
class LLMResponse:
    text: Optional[str] = None
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMClient(Protocol):
    async def decide(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


class FakeLLM:
    """Replays a scripted list of responses in order, for offline tests."""

    def __init__(self, script: list[LLMResponse]):
        self._script = list(script)
        self._i = 0

    async def decide(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        resp = self._script[self._i]  # IndexError if the loop over-consumes
        self._i += 1
        return resp


class NoLLM:
    """A no-op client: never calls a tool, never narrates.

    Used by the streaming path when no API key is set. The agent loop breaks on
    the first turn, then runs all mandatory signals in the backfill, so the trace
    and the deterministic verdict still stream to the UI without a real model.
    """

    async def decide(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        return LLMResponse()


def get_llm() -> Optional[LLMClient]:
    """The real Anthropic client if a key is set, else None (deterministic path)."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        from llm_anthropic import AnthropicLLM  # lazy import; never loaded in tests

        return AnthropicLLM()
    return None
