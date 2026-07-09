"""The `scan_contents` signal: static heuristics over the package files.

Walks a local extracted package directory and looks, without executing anything,
for the patterns that distinguish malware from ordinary code: outbound network
use, obfuscation (eval + large base64/hex blobs), credential/exfil access, and
minified code shipped as source. Each category is raw evidence -- a boolean plus
a few example files -- not a verdict; the scoring layer decides what a given
combination is worth. Reading is bounded (file count and per-file size) so a
hostile tree cannot exhaust memory.
"""

from __future__ import annotations

import os
import re
import time

from signals.base import Signal

MAX_FILES = 5000
MAX_FILE_BYTES = 2 * 1024 * 1024
MINIFIED_LINE_LEN = 1000
MINIFIED_SUFFIXES = (".js", ".ts", ".mjs", ".cjs")
_SKIP_DIRS = {"node_modules", ".git"}
_EXAMPLES_PER_CATEGORY = 5

_CATEGORY_PATTERNS = {
    # Real network use is a code construct (importing a net/http module, fetch,
    # a socket). A bare https:// URL in a README or manifest is not a network
    # call, so it is deliberately excluded to avoid false positives on docs.
    "network_calls": re.compile(
        r"require\(\s*['\"](https?|net|dgram|dns|tls|http2|axios|got|node-fetch|undici|superagent|request)['\"]\s*\)"
        r"|from\s+['\"](https?|net|dgram|dns|tls|http2|axios|got|node-fetch|undici)['\"]"
        r"|fetch\s*\(|XMLHttpRequest|WebSocket|\bhttps?\.(get|request)\s*\(",
        re.IGNORECASE,
    ),
    # eval uses a lookbehind so member/DOM calls like .$eval() and .eval() (real
    # Puppeteer/Cheerio APIs) do not read as obfuscation.
    "obfuscation": re.compile(
        r"(?<![\w.$])eval\s*\(|\bFunction\s*\(\s*['\"]|\batob\s*\(|Buffer\.from\([^)]*['\"]base64['\"]"
        r"|[A-Za-z0-9+/]{200,}={0,2}|(\\x[0-9a-fA-F]{2}){8,}|\bunescape\s*\(",
    ),
    "credential_access": re.compile(
        r"process\.env\.[A-Z0-9_]*(SECRET|TOKEN|KEY|PASSWORD|PASS|CREDENTIAL)"
        r"|JSON\.stringify\(\s*process\.env"
        r"|\bid_rsa\b|/etc/passwd|\.ssh\b|\.npmrc\b|\.aws\b|AWS_SECRET",
    ),
}


def _is_minified(text: str) -> bool:
    return any(len(line) > MINIFIED_LINE_LEN for line in text.splitlines())


async def scan_contents(package_dir: str) -> Signal:
    started = time.perf_counter()

    examples: dict[str, list[str]] = {}
    files_scanned = 0

    for root, dirs, files in os.walk(package_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for filename in files:
            if files_scanned >= MAX_FILES:
                break
            # TypeScript declaration files are types and doc comments, not
            # runtime code; scanning them only produces false positives.
            if filename.endswith(".d.ts"):
                continue
            full = os.path.join(root, filename)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                text = open(full, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue  # binary or unreadable: nothing to statically scan

            files_scanned += 1
            rel = os.path.relpath(full, package_dir)

            for category, pattern in _CATEGORY_PATTERNS.items():
                if pattern.search(text):
                    _record(examples, category, rel)

            if filename.endswith(MINIFIED_SUFFIXES) and _is_minified(text):
                _record(examples, "minified_code", rel)

    value = {
        "network_calls": "network_calls" in examples,
        "obfuscation": "obfuscation" in examples,
        "credential_access": "credential_access" in examples,
        "minified_code": "minified_code" in examples,
        "flags": sorted(examples.keys()),
        "examples": examples,
        "files_scanned": files_scanned,
    }

    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="scan_contents",
        source="tarball",
        value=value,
        latency_ms=latency_ms,
    )


def _record(examples: dict[str, list[str]], category: str, rel_path: str) -> None:
    bucket = examples.setdefault(category, [])
    if len(bucket) < _EXAMPLES_PER_CATEGORY and rel_path not in bucket:
        bucket.append(rel_path)
