"""Content-addressed on-disk cache.

A published npm version is immutable, so a signal computed for
(ecosystem, package, version, tool) is valid forever. We key each entry by a
sha256 of those four parts, so the same inputs always resolve to the same file
and different versions never collide. Values are stored as JSON.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Optional


class Cache:
    def __init__(self, root: str | Path):
        self.root = Path(root)

    def path_for(self, ecosystem: str, pkg: str, version: str, name: str) -> Path:
        key = f"{ecosystem}/{pkg}/{version}/{name}"
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        # Shard by the first two hex chars to keep directories small.
        return self.root / digest[:2] / f"{digest}.json"

    def get(self, ecosystem: str, pkg: str, version: str, name: str) -> Optional[Any]:
        path = self.path_for(ecosystem, pkg, version, name)
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def set(self, ecosystem: str, pkg: str, version: str, name: str, value: Any) -> None:
        path = self.path_for(ecosystem, pkg, version, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
