"""Airlock FastAPI app.

Exposes a health check and a simple investigate endpoint that runs the loop and
returns the current (stub) verdict, so the backend is visible from a browser via
the auto-generated docs at /docs. The live SSE trace (Step 7) and the polished
dashboard (Step 8) come later; this is just a viewport onto what already works.
"""

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from agent.loop import investigate
from agent.investigator import investigate_agentic
from cache import Cache
from config import CACHE_DIR
from dashboard import INDEX_HTML
from llm import get_llm

app = FastAPI(title="Airlock", version="0.1.0")


@app.get("/", response_class=HTMLResponse)
def index():
    """A minimal visual viewport: type a package, see a real verdict render."""
    return INDEX_HTML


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
