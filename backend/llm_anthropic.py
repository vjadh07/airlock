"""Real LLM: the Anthropic Messages API, translated to the llm.py seam.

Low temperature; used only when ANTHROPIC_API_KEY is set. Never imported in
tests -- get_llm() imports it lazily, so the default (offline) environment does
not need the `anthropic` package installed.
"""

from __future__ import annotations

import os

from anthropic import AsyncAnthropic

from llm import LLMResponse, ToolCall

MODEL = os.environ.get("AIRLOCK_MODEL", "claude-sonnet-5")


class AnthropicLLM:
    def __init__(self) -> None:
        self._client = AsyncAnthropic()

    async def decide(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        resp = await self._client.messages.create(
            model=MODEL,
            max_tokens=1024,
            temperature=0,
            system=system,
            tools=tools,
            messages=_to_anthropic(messages),
        )
        text = None
        calls: list[ToolCall] = []
        for block in resp.content:
            if block.type == "text":
                text = block.text
            elif block.type == "tool_use":
                calls.append(ToolCall(id=block.id, name=block.name, input=dict(block.input)))
        return LLMResponse(text=text, tool_calls=calls)


def _to_anthropic(messages: list[dict]) -> list[dict]:
    """Translate our internal message shape into Anthropic content blocks."""
    out = []
    for m in messages:
        if "tool_results" in m:
            out.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": r["tool_use_id"], "content": r["content"]}
                for r in m["tool_results"]]})
        elif "tool_calls" in m:
            out.append({"role": "assistant", "content": [
                {"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["input"]}
                for c in m["tool_calls"]]})
        else:
            out.append(m)
    return out
