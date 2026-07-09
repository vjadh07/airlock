"""Airlock FastAPI app.

Exposes a health check and a simple investigate endpoint that runs the loop and
returns the current (stub) verdict, so the backend is visible from a browser via
the auto-generated docs at /docs. The live SSE trace (Step 7) and the polished
dashboard (Step 8) come later; this is just a viewport onto what already works.
"""

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from agent.loop import investigate
from cache import Cache
from config import CACHE_DIR
from dashboard import INDEX_HTML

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

    Try it interactively at /docs. Returns a real deterministic ALLOW / FLAG /
    BLOCK verdict from the rules + scoring layer (no model in the decision path).
    The agentic reasoning and live trace arrive in later steps.
    """
    verdict = await investigate(ecosystem, package, version, cache=Cache(CACHE_DIR))
    return verdict.to_dict()
