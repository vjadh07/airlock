"""Safe extraction of an npm tarball.

Every tarball is hostile until proven otherwise. `safe_extract` opens a local
.tgz and writes its regular files into a destination directory under strict
limits:

- path traversal (zip-slip) and absolute paths are rejected outright -- an
  active attack, so we fail loudly rather than skip;
- the file count and the total and per-file uncompressed sizes are capped, to
  guard against archive bombs;
- symlinks, hardlinks, and device/fifo members are never materialized (they are
  a classic write-outside-the-sandbox vector), only skipped.

Nothing here executes anything; it only writes bytes to disk for later static
inspection.
"""

from __future__ import annotations

import os
import tarfile

# Large legit packages (aws-sdk, core-js) ship well over 2000 files, so the file
# count is generous; the total- and per-file uncompressed size caps are the real
# archive-bomb guard.
DEFAULT_MAX_FILES = 15000
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MB uncompressed
DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024  # 16 MB per file
_CHUNK = 65536


class UnsafeTarball(Exception):
    """Raised when a tarball tries something hostile (traversal or a bomb)."""


def _safe_target(dest_real: str, member_name: str) -> str | None:
    """Resolve where a member would land, or None if it escapes dest."""
    target = os.path.realpath(os.path.join(dest_real, member_name))
    if target == dest_real or target.startswith(dest_real + os.sep):
        return target
    return None


def safe_extract(
    tar_path: str,
    dest_dir: str,
    *,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[str]:
    """Extract regular files from tar_path into dest_dir, safely.

    Returns the list of extracted member names (as they appear in the archive).
    Raises UnsafeTarball on traversal or any size/count cap breach.
    """
    dest_real = os.path.realpath(dest_dir)
    os.makedirs(dest_real, exist_ok=True)

    extracted: list[str] = []
    file_count = 0
    total_bytes = 0

    with tarfile.open(tar_path, "r:*") as tar:
        for member in tar:
            # Only regular files and directories are ever written; symlinks,
            # hardlinks, and device/fifo members are skipped, not materialized.
            if member.isdir():
                target = _safe_target(dest_real, member.name)
                if target is None:
                    raise UnsafeTarball(f"path traversal in directory: {member.name!r}")
                os.makedirs(target, exist_ok=True)
                continue
            if not member.isfile():
                continue

            target = _safe_target(dest_real, member.name)
            if target is None:
                raise UnsafeTarball(f"path traversal in member: {member.name!r}")

            file_count += 1
            if file_count > max_files:
                raise UnsafeTarball(f"too many files (> {max_files})")
            if member.size > max_file_bytes:
                raise UnsafeTarball(f"file over cap: {member.name!r} ({member.size} bytes)")
            total_bytes += member.size
            if total_bytes > max_total_bytes:
                raise UnsafeTarball(f"total size over cap (> {max_total_bytes} bytes)")

            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tar.extractfile(member)
            if src is None:
                continue
            # The real size protection is the member.size check above plus
            # tarfile bounding its own reads to the declared size; this bounded
            # copy is belt-and-suspenders in case that ever changes.
            remaining = max_file_bytes
            with open(target, "wb") as out:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise UnsafeTarball(f"file exceeded declared size: {member.name!r}")
                    out.write(chunk)

            extracted.append(member.name)

    return extracted
