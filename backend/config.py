"""Airlock configuration.

Kept tiny for now. The on-disk cache lives next to the backend by default and
is content-addressed, so it is safe to keep across runs.
"""

from __future__ import annotations

import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent

# Character art and other static assets the UI serves at /assets.
STATIC_DIR = BACKEND_DIR / "static"

CACHE_DIR = Path(os.environ.get("AIRLOCK_CACHE_DIR", BACKEND_DIR / "cache_data"))

# Optional. GitHub's unauthenticated API allows only 60 requests/hour; a token
# raises that to 5000. The repo and scorecard tools use it when present.
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
