"""The agentic investigation loop (ReAct).

The LLM chooses which tool to run next based on findings so far; each tool runs
deterministically and its result is fed back. When the LLM stops (or the cap is
hit), any mandatory signals not yet gathered are run so detection is never
skipped, and the deterministic build_verdict makes the decision. The model
explains; it never decides. Any LLM failure degrades to the deterministic path.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Optional

from cache import Cache
from signals.base import Signal
from tracing import TraceCollector
from verdict import Verdict, build_verdict
from agent.tools import MANDATORY, TOOL_SCHEMAS, run_tool

SYSTEM_PROMPT = (
    "You are Airlock, a malware analyst vetting an npm package before install. "
    "Investigate by calling tools. Prioritize suspicious findings: a brand-new "
    "package, a typosquat name, or an install script means you should fetch the "
    "tarball and read the install scripts. You never execute code. When you have "
    "enough evidence, stop and summarize what the package does and why. You do "
    "not decide the verdict; the system does that from the evidence."
)


async def investigate_agentic(
    ecosystem: str,
    pkg: str,
    version: str,
    llm,
    cache: Optional[Cache] = None,
    collector: Optional[TraceCollector] = None,
    max_iters: int = 8,
) -> Verdict:
    collector = collector or TraceCollector()
    context: dict = {}
    signals: dict[str, Signal] = {}

    async def do_tool(name: str) -> Signal:
        collector.emit("tool_started", name=name)
        # fetch_tarball is never cached: its value points at a per-run temp dir
        # and it sets context["package_root"] only while running, so a cache hit
        # would leave the behavioral tools with nowhere to look.
        cacheable = cache is not None and name != "fetch_tarball"
        sig = _from_cache(cache, ecosystem, pkg, version, name) if cacheable else None
        if sig is None:
            sig = await run_tool(name, pkg, version, context)
            if cacheable and sig.error is None:
                cache.set(ecosystem, pkg, version, name, asdict(sig))
        signals[name] = sig
        collector.emit("tool_result", name=name, error=sig.error, summary=_summarize(sig))
        return sig

    messages: list[dict] = [
        {"role": "user", "content": f"Investigate {pkg}@{version} on {ecosystem}."}
    ]
    last_text = ""
    try:
        for _ in range(max_iters):
            resp = await llm.decide(SYSTEM_PROMPT, messages, TOOL_SCHEMAS)
            if resp.text:
                last_text = resp.text
                collector.emit("agent_thought", text=resp.text)
            if not resp.tool_calls:
                break
            tool_results = []
            for call in resp.tool_calls:
                sig = await do_tool(call.name)
                tool_results.append({"tool_use_id": call.id, "content": _summarize(sig)})
            messages.append({"role": "assistant", "tool_calls": [c.__dict__ for c in resp.tool_calls]})
            messages.append({"role": "user", "tool_results": tool_results})
    except Exception as exc:  # LLM down/misbehaving: degrade gracefully
        collector.emit("agent_thought", text=f"(agent unavailable: {exc}; running full deterministic scan)")

    # Guarantee detection: run any mandatory signal not yet gathered.
    for name in MANDATORY:
        if name not in signals:
            await do_tool(name)

    verdict = build_verdict(ecosystem, pkg, version, list(signals.values()))
    verdict.report = last_text  # the model narrates; it never decides
    _cleanup(context)
    collector.emit("verdict", decision=verdict.decision, confidence=verdict.confidence,
                   reasoning=verdict.reasoning)
    return verdict


def _summarize(sig: Signal) -> str:
    if sig.error:
        return f"{sig.name}: error: {sig.error}"
    v = sig.value
    if isinstance(v, dict):
        return f"{sig.name}: " + ", ".join(f"{k}={v[k]}" for k in list(v)[:5])
    return f"{sig.name}: {v}"


def _from_cache(cache, ecosystem, pkg, version, name):
    if cache is None:
        return None
    cached = cache.get(ecosystem, pkg, version, name)
    return Signal(**cached) if cached is not None else None


def _cleanup(context: dict) -> None:
    import shutil

    d = context.get("extract_dir")
    if d:
        shutil.rmtree(d, ignore_errors=True)
