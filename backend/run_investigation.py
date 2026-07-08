"""Terminal entry point: investigate one real npm package end to end.

    uv run python run_investigation.py left-pad 1.3.0

This proves the Step 1 flow: the loop runs the registry tool against the real
npm registry, caches the signal by the immutable version, and prints a stub
verdict. Scoring and reasoning are not wired up yet, so the decision is a stub.
"""

from __future__ import annotations

import argparse
import asyncio
import json

from agent.loop import investigate
from cache import Cache
from config import CACHE_DIR


async def main() -> None:
    parser = argparse.ArgumentParser(description="Investigate an npm package.")
    parser.add_argument("package", help="npm package name, e.g. left-pad")
    parser.add_argument("version", help="exact version, e.g. 1.3.0")
    parser.add_argument("--ecosystem", default="npm")
    parser.add_argument("--no-cache", action="store_true", help="skip the on-disk cache")
    args = parser.parse_args()

    cache = None if args.no_cache else Cache(CACHE_DIR)
    verdict = await investigate(args.ecosystem, args.package, args.version, cache=cache)

    print(json.dumps(verdict.to_dict(), indent=2))


if __name__ == "__main__":
    asyncio.run(main())
