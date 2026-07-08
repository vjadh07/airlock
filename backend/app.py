"""Airlock FastAPI app.

Step 1 exposes only a health check. The investigation endpoint and the live SSE
trace are added in later steps, once the deterministic core and scoring exist.
"""

from fastapi import FastAPI

app = FastAPI(title="Airlock", version="0.1.0")


@app.get("/health")
def health():
    return {"status": "ok", "service": "airlock"}
