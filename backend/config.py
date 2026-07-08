"""Airlock configuration.

Kept tiny for now. The on-disk cache lives next to the backend by default and
is content-addressed, so it is safe to keep across runs.
"""

from __future__ import annotations

import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent

CACHE_DIR = Path(os.environ.get("AIRLOCK_CACHE_DIR", BACKEND_DIR / "cache_data"))
