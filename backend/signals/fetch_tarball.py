"""The `fetch_tarball` signal: get the package's actual bytes, safely.

Resolves the immutable dist.tarball URL from the npm registry, downloads the
archive, and safe-extracts it into an isolated temp directory. It returns the
local extraction path so the inspect/scan tools can work on real files. Every
failure -- a hostile archive (caught by safe_extract), a network error, or a
missing tarball URL -- comes back as an error Signal, never a crash. Nothing in
the archive is ever executed; this only writes bytes to disk for static review.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from urllib.parse import urlparse

from signals.base import Signal
from signals.http import DownloadTooLarge, download_capped, fetch
from signals.tarball import UnsafeTarball, safe_extract

REGISTRY_BASE = "https://registry.npmjs.org"
# npm serves tarballs from the registry host. Pin scheme + host as SSRF depth so
# a hostile/mirrored registry response can't point us at an arbitrary server.
ALLOWED_TARBALL_HOSTS = ("registry.npmjs.org",)
# Compressed-body ceiling. safe_extract still caps the decompressed size; this
# just stops an oversized download from exhausting memory before extraction.
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024


def _error(started: float, message: str) -> Signal:
    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(name="tarball", source="npm_registry", value=None,
                  latency_ms=latency_ms, error=message)


async def fetch_tarball(pkg: str, version: str) -> Signal:
    started = time.perf_counter()

    # Resolve the immutable tarball URL for this exact version.
    try:
        reg = await fetch("GET", f"{REGISTRY_BASE}/{pkg}")
        reg.raise_for_status()
        doc = reg.json()
    except Exception as exc:
        return _error(started, f"registry lookup failed: {exc}")

    tarball_url = (
        doc.get("versions", {}).get(version, {}).get("dist", {}).get("tarball")
    )
    if not tarball_url:
        return _error(started, f"no tarball URL for {pkg}@{version}")

    parsed = urlparse(tarball_url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_TARBALL_HOSTS:
        return _error(started, f"refusing non-registry tarball URL: {tarball_url}")

    # Download the archive bytes, capped so an oversized body cannot exhaust
    # memory before safe_extract's decompressed-size caps engage.
    try:
        archive = await download_capped(tarball_url, MAX_DOWNLOAD_BYTES)
    except DownloadTooLarge as exc:
        return _error(started, f"tarball too large: {exc}")
    except Exception as exc:
        return _error(started, f"tarball download failed: {exc}")

    # Extract into an isolated temp dir. The caller owns cleanup on success; on
    # any failure we clean it up here so a hostile archive leaks nothing.
    extract_dir = tempfile.mkdtemp(prefix="airlock-")
    tar_path = os.path.join(extract_dir, "package.tgz")
    try:
        with open(tar_path, "wb") as out:
            out.write(archive)
        extracted = safe_extract(tar_path, extract_dir)
    except UnsafeTarball as exc:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return _error(started, f"unsafe tarball: {exc}")
    except Exception as exc:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return _error(started, f"extraction failed: {exc}")
    finally:
        if os.path.exists(tar_path):
            os.remove(tar_path)

    # npm archives conventionally nest everything under a top-level "package/".
    candidate = os.path.join(extract_dir, "package")
    package_root = candidate if os.path.isdir(candidate) else extract_dir

    total_bytes = 0
    for name in extracted:
        path = os.path.join(extract_dir, name)
        if os.path.isfile(path):
            total_bytes += os.path.getsize(path)

    value = {
        "tarball_url": tarball_url,
        "file_count": len(extracted),
        "total_bytes": total_bytes,
        "extract_dir": extract_dir,
        "package_root": package_root,
    }
    latency_ms = int((time.perf_counter() - started) * 1000)
    return Signal(name="tarball", source="npm_registry", value=value, latency_ms=latency_ms)
