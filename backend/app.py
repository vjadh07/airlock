"""Airlock FastAPI app.

Serves the Sargeant Air UI (the browser page at / and the desktop overlay at
/overlay), the JSON verdict endpoint, and the live SSE stream that both UIs read.
The BLOCK / FLAG / ALLOW decision is always made by the rules layer, never the
model.
"""

import asyncio
import json

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from agent.loop import investigate
from agent.investigator import investigate_agentic
from cache import Cache
from config import CACHE_DIR, STATIC_DIR
from llm import NoLLM, get_llm
from overlay import OVERLAY_HTML
from sargeant_air import AIR_HTML
from tracing import TraceEvent, TraceCollector

app = FastAPI(title="Airlock", version="0.1.0")

# Character art (Sargeant Air poses) and any other static assets. The directory
# is under version control with a README, so this mount always resolves.
app.mount("/assets", StaticFiles(directory=str(STATIC_DIR)), name="assets")


def _sse(kind: str, data: dict) -> str:
    """Format one Server-Sent Event: an event type plus a JSON data line."""
    return f"event: {kind}\ndata: {json.dumps(data)}\n\n"


@app.get("/", response_class=HTMLResponse)
def index():
    """Sargeant Air: the live investigation UI, narrating over the SSE stream."""
    return AIR_HTML


@app.get("/overlay", response_class=HTMLResponse)
def overlay():
    """The compact, transparent companion page the Electron overlay floats on top."""
    return OVERLAY_HTML


@app.get("/health")
def health():
    return {"status": "ok", "service": "airlock"}


@app.get("/investigate")
async def investigate_endpoint(package: str, version: str, ecosystem: str = "npm"):
    """Investigate one package and return its verdict as JSON.

    Try it interactively at /docs. When an Anthropic key is configured, the agent
    investigates (choosing which tools to run and how deep to dig); otherwise the
    deterministic loop runs. Either way the BLOCK/ALLOW/FLAG decision is made by
    the rules layer, never the model.
    """
    cache = Cache(CACHE_DIR)
    llm = get_llm()
    if llm is not None:
        verdict = await investigate_agentic(ecosystem, package, version, llm=llm, cache=cache)
    else:
        verdict = await investigate(ecosystem, package, version, cache=cache)
    return verdict.to_dict()


@app.get("/investigate/stream")
async def investigate_stream(package: str, version: str, ecosystem: str = "npm"):
    """Stream the investigation live as Server-Sent Events.

    Each trace event (agent_thought, tool_started, tool_result, verdict) is
    pushed to the client the instant it happens, so the UI can narrate the
    investigation in real time. With an API key the agent narrates; without one
    a no-op model still drives every mandatory signal, so the trace and the
    deterministic verdict stream either way. The decision is still the rules'.
    """
    cache = Cache(CACHE_DIR)
    llm = get_llm() or NoLLM()

    async def event_source():
        queue: asyncio.Queue = asyncio.Queue()
        done = object()
        collector = TraceCollector(on_emit=queue.put_nowait)

        async def run():
            try:
                await investigate_agentic(ecosystem, package, version, llm=llm, cache=cache, collector=collector)
            except Exception as exc:  # surface a failure to the client instead of hanging
                # not "error": EventSource reserves that name for connection errors.
                collector.emit("agent_error", message=str(exc))
            finally:
                queue.put_nowait(done)

        task = asyncio.create_task(run())
        while True:
            event = await queue.get()
            if event is done:
                break
            assert isinstance(event, TraceEvent)
            yield _sse(event.kind, event.data)
        await task  # let any unexpected exception propagate after the stream drains
        yield _sse("done", {})

    return StreamingResponse(event_source(), media_type="text/event-stream")
