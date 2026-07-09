"""The `inspect_install_scripts` signal: the top npm malware vector.

Reads package.json from a local extracted package directory and reports which
lifecycle install hooks exist (preinstall/install/postinstall) and what they do.
The decisive, low-false-positive signal is a conjunction: a hook that both
fetches a remote resource AND executes it (pipe-to-shell or eval/exec). That is
`runs_remote_code`, and it is what a later hard rule can auto-BLOCK on. A hook
that merely builds a native module (node-gyp) fetches nothing and executes no
remote code, so it is reported as a hook but never as remote code -- keeping
legitimate native packages out of the block path.

Static only: it reads the manifest, it never runs anything.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from signals.base import Signal

INSTALL_HOOKS = ("preinstall", "install", "postinstall")

# A hook often just runs a local script ("node setup.js"); the real payload
# lives in that file. Resolve referenced .js/.cjs/.mjs paths and scan them too.
_SCRIPT_REF = re.compile(r"[\w./\-]+\.(?:js|cjs|mjs)\b")
_MAX_SCRIPTS = 10
_MAX_SCRIPT_BYTES = 512 * 1024

# Command patterns, grouped. Names are reported so evidence is legible.
_PATTERNS = {
    "remote_fetch": re.compile(
        r"\b(curl|wget)\b|https?://|fetch\s*\(|https?\.get\b|require\(\s*['\"]https?['\"]\s*\)",
        re.IGNORECASE,
    ),
    # Piping a fetched payload to any interpreter (not only a POSIX shell) is the
    # same fetch-and-execute attack, so node/deno/python/etc. count as targets.
    "pipe_to_shell": re.compile(
        r"\|\s*(sh|bash|zsh|node|deno|python[0-9.]*|pwsh|ruby|perl)\b|\b(sh|bash|zsh)\s+-c\b",
        re.IGNORECASE,
    ),
    "base64_decode": re.compile(r"\bbase64\b|\batob\s*\(|Buffer\.from\([^)]*base64", re.IGNORECASE),
    "eval_exec": re.compile(
        r"\beval\s*\(|child_process|exec(File|FileSync|Sync)?\s*\(|spawn(Sync)?\s*\(|\bnode\s+-e\b|\s-e\s+['\"]|chmod\s+\+x",
        re.IGNORECASE,
    ),
}


def _scan_command(command: str) -> set[str]:
    return {name for name, pattern in _PATTERNS.items() if pattern.search(command)}


def _read_referenced_script(package_dir: str, rel: str) -> str | None:
    """Read a hook-referenced local script, contained within package_dir."""
    base = os.path.realpath(package_dir)
    target = os.path.realpath(os.path.join(base, rel))
    if target != base and not target.startswith(base + os.sep):
        return None  # refuses to read outside the package
    try:
        if os.path.getsize(target) > _MAX_SCRIPT_BYTES:
            return None
        return open(target, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        return None


def _empty_value(note: str | None = None) -> dict:
    value = {
        "has_install_hooks": False,
        "hooks": {},
        "inspected_scripts": [],
        "suspicious_patterns": [],
        "runs_remote_code": False,
    }
    if note:
        value["note"] = note
    return value


async def inspect_install_scripts(package_dir: str) -> Signal:
    started = time.perf_counter()

    manifest = Path(package_dir) / "package.json"
    try:
        doc = json.loads(manifest.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _signal(_empty_value("no package.json"), started)
    except (ValueError, OSError) as exc:
        # Unparseable manifest is a finding, not a tool failure.
        return _signal(_empty_value(f"unreadable package.json: {exc}"), started)

    scripts = doc.get("scripts") or {}
    hooks = {h: scripts[h] for h in INSTALL_HOOKS if isinstance(scripts.get(h), str)}

    matched: set[str] = set()
    inspected_scripts: list[str] = []
    for command in hooks.values():
        matched |= _scan_command(command)
        # Follow the hook into any local script it runs -- that is where the
        # real fetch-and-execute payload usually hides.
        for rel in _SCRIPT_REF.findall(command)[:_MAX_SCRIPTS]:
            content = _read_referenced_script(package_dir, rel)
            if content is not None:
                inspected_scripts.append(rel)
                matched |= _scan_command(content)

    runs_remote_code = "remote_fetch" in matched and bool(
        {"pipe_to_shell", "eval_exec"} & matched
    )

    value = {
        "has_install_hooks": bool(hooks),
        "hooks": hooks,
        "inspected_scripts": sorted(set(inspected_scripts)),
        "suspicious_patterns": sorted(matched),
        "runs_remote_code": runs_remote_code,
    }
    return _signal(value, started)


def _signal(value: dict, started: float) -> Signal:
    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(
        name="install_scripts",
        source="tarball",
        value=value,
        latency_ms=latency_ms,
    )
