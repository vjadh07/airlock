"""The `deobfuscate` signal: decode hidden payloads, then look at what they do.

Malware hides its fetch-and-execute payload from the plaintext scanners by
encoding it: a base64 blob handed to Buffer.from, hex escapes fed to eval, or a
String.fromCharCode sequence. The plaintext of such a file has no "curl" or
"http" in it, so install_scripts and scan_contents see only "obfuscation" and
cannot prove intent. This tool closes that gap. It finds encoded blobs, decodes
them within strict bounds (it never executes anything), and runs the same
fetch-and-execute conjunction over the DECODED text. If a decoded payload both
reaches out to the network and executes what it gets, that is reported as
`reveals_remote_code`, which is unambiguous enough for a hard rule to BLOCK on.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import time

from signals.base import Signal

MAX_FILES = 2000
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_BLOBS_PER_FILE = 40
MAX_DECODED_BYTES = 64 * 1024
_SKIP_DIRS = {"node_modules", ".git"}
_SCAN_SUFFIXES = (".js", ".ts", ".mjs", ".cjs", ".json")

# Encoded-blob extractors. Each yields candidate encoded strings from source.
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_ESCAPE_RUN = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_PLAIN_RUN = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_CHARCODE = re.compile(r"fromCharCode\s*\(([0-9,\s]+)\)")

# Fetch-and-execute conjunction over DECODED text. Kept local (not imported from
# inspect_scripts) so this signal owns exactly what it means by "remote code".
_REMOTE_FETCH = re.compile(
    r"\b(curl|wget)\b|https?://|fetch\s*\(|https?\.get\b|require\(\s*['\"]https?['\"]\s*\)",
    re.IGNORECASE,
)
_EXECUTE = re.compile(
    r"\|\s*(sh|bash|zsh|node|deno|python[0-9.]*|pwsh|ruby|perl)\b"
    r"|\b(sh|bash|zsh)\s+-c\b|\beval\s*\(|child_process|exec(File|FileSync|Sync)?\s*\("
    r"|spawn(Sync)?\s*\(|\bnode\s+-e\b|chmod\s+\+x",
    re.IGNORECASE,
)


def _looks_like_text(data: bytes) -> bool:
    """True if the decoded bytes are mostly printable, so worth scanning as code."""
    if not data:
        return False
    printable = sum(1 for b in data if 9 <= b <= 13 or 32 <= b <= 126)
    return printable / len(data) >= 0.85


def _decode_candidates(text: str):
    """Yield (encoding, decoded_text) for each decodable blob in one file."""
    count = 0
    for m in _B64_RUN.finditer(text):
        if count >= MAX_BLOBS_PER_FILE:
            return
        blob = m.group(0)
        if len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(raw) <= MAX_DECODED_BYTES and _looks_like_text(raw):
            count += 1
            yield "base64", raw.decode("utf-8", "replace")

    for m in _HEX_ESCAPE_RUN.finditer(text):
        if count >= MAX_BLOBS_PER_FILE:
            return
        pairs = re.findall(r"\\x([0-9a-fA-F]{2})", m.group(0))
        raw = bytes(int(h, 16) for h in pairs[:MAX_DECODED_BYTES])
        if _looks_like_text(raw):
            count += 1
            yield "hex-escape", raw.decode("utf-8", "replace")

    for m in _HEX_PLAIN_RUN.finditer(text):
        if count >= MAX_BLOBS_PER_FILE:
            return
        hexstr = m.group(0)[: MAX_DECODED_BYTES * 2]
        try:
            raw = bytes.fromhex(hexstr)
        except ValueError:
            continue
        if _looks_like_text(raw):
            count += 1
            yield "hex", raw.decode("utf-8", "replace")

    for m in _CHARCODE.finditer(text):
        if count >= MAX_BLOBS_PER_FILE:
            return
        nums = [int(n) for n in re.findall(r"\d+", m.group(1))][:MAX_DECODED_BYTES]
        raw = bytes(n & 0xFF for n in nums)
        if _looks_like_text(raw):
            count += 1
            yield "charcode", raw.decode("utf-8", "replace")


def _classify(decoded: str) -> list[str]:
    patterns = []
    if _REMOTE_FETCH.search(decoded):
        patterns.append("remote_fetch")
    if _EXECUTE.search(decoded):
        patterns.append("execute")
    return patterns


async def deobfuscate(package_dir: str) -> Signal:
    started = time.perf_counter()

    if not os.path.isdir(package_dir):
        latency_ms = int((time.perf_counter() - started) * 1000)
        return Signal(name="deobfuscate", source="tarball", value=None,
                      latency_ms=latency_ms, error=f"not a directory: {package_dir}")

    findings: list[dict] = []
    files_scanned = 0
    blobs_decoded = 0
    reveals = False

    for root, dirs, files in os.walk(package_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for filename in files:
            if files_scanned >= MAX_FILES:
                break
            if not filename.endswith(_SCAN_SUFFIXES) or filename.endswith(".d.ts"):
                continue
            full = os.path.join(root, filename)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                text = open(full, encoding="utf-8").read()
            except (OSError, UnicodeDecodeError):
                continue

            files_scanned += 1
            rel = os.path.relpath(full, package_dir)

            for encoding, decoded in _decode_candidates(text):
                blobs_decoded += 1
                patterns = _classify(decoded)
                if not patterns:
                    continue
                findings.append({
                    "file": rel,
                    "encoding": encoding,
                    "preview": decoded[:200],
                    "patterns": patterns,
                })
                if "remote_fetch" in patterns and "execute" in patterns:
                    reveals = True

    value = {
        "reveals_remote_code": reveals,
        "decoded_findings": findings,
        "files_scanned": files_scanned,
        "blobs_decoded": blobs_decoded,
    }
    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(name="deobfuscate", source="tarball", value=value, latency_ms=latency_ms)
