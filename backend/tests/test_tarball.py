"""Tests for safe tarball extraction.

Every tarball is treated as hostile. safe_extract must reject path traversal
(zip-slip) and absolute paths, cap the file count and total/per-file uncompressed
size (archive-bomb guard), and never materialize symlinks or special files. It
works on a LOCAL tarball so the eval can inspect DataDog samples directly, never
executing anything. These tests build adversarial tarballs in-memory and run
fully offline.
"""

import io
import tarfile

import pytest

from signals.tarball import UnsafeTarball, safe_extract


def _make_tarball(path, entries, specials=None):
    """entries: {name: bytes}. specials: list of tarfile.TarInfo to add raw."""
    with tarfile.open(path, "w:gz") as tar:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in specials or []:
            tar.addfile(info)


def test_extracts_a_normal_package(tmp_path):
    tgz = tmp_path / "pkg.tgz"
    _make_tarball(tgz, {
        "package/package.json": b'{"name":"x"}',
        "package/index.js": b"module.exports = 1;",
    })
    dest = tmp_path / "out"

    extracted = safe_extract(str(tgz), str(dest))

    assert sorted(extracted) == ["package/index.js", "package/package.json"]
    assert (dest / "package" / "package.json").read_bytes() == b'{"name":"x"}'


def test_rejects_a_zip_slip_traversal(tmp_path):
    tgz = tmp_path / "evil.tgz"
    _make_tarball(tgz, {"package/../../escape.txt": b"pwned"})
    dest = tmp_path / "out"

    with pytest.raises(UnsafeTarball):
        safe_extract(str(tgz), str(dest))


def test_rejects_an_absolute_path_member(tmp_path):
    tgz = tmp_path / "evil.tgz"
    _make_tarball(tgz, {"/etc/passwd": b"root:x:0:0"})
    dest = tmp_path / "out"

    with pytest.raises(UnsafeTarball):
        safe_extract(str(tgz), str(dest))


def test_rejects_too_many_files(tmp_path):
    tgz = tmp_path / "bomb.tgz"
    _make_tarball(tgz, {f"package/f{i}.js": b"x" for i in range(10)})
    dest = tmp_path / "out"

    with pytest.raises(UnsafeTarball):
        safe_extract(str(tgz), str(dest), max_files=5)


def test_rejects_total_size_over_cap(tmp_path):
    tgz = tmp_path / "bomb.tgz"
    _make_tarball(tgz, {"package/a.js": b"a" * 1000, "package/b.js": b"b" * 1000})
    dest = tmp_path / "out"

    with pytest.raises(UnsafeTarball):
        safe_extract(str(tgz), str(dest), max_total_bytes=1500)


def test_rejects_a_single_file_over_cap(tmp_path):
    tgz = tmp_path / "bomb.tgz"
    _make_tarball(tgz, {"package/big.js": b"x" * 2000})
    dest = tmp_path / "out"

    with pytest.raises(UnsafeTarball):
        safe_extract(str(tgz), str(dest), max_file_bytes=1000)


def test_rejects_a_directory_member_traversal(tmp_path):
    tgz = tmp_path / "evil.tgz"
    escape_dir = tarfile.TarInfo(name="package/../../evil")
    escape_dir.type = tarfile.DIRTYPE
    _make_tarball(tgz, {}, specials=[escape_dir])
    dest = tmp_path / "out"

    with pytest.raises(UnsafeTarball):
        safe_extract(str(tgz), str(dest))


def test_skips_hardlink_and_special_members(tmp_path):
    tgz = tmp_path / "special.tgz"
    hardlink = tarfile.TarInfo(name="package/hard")
    hardlink.type = tarfile.LNKTYPE
    hardlink.linkname = "package/index.js"
    fifo = tarfile.TarInfo(name="package/pipe")
    fifo.type = tarfile.FIFOTYPE
    chardev = tarfile.TarInfo(name="package/dev")
    chardev.type = tarfile.CHRTYPE
    _make_tarball(tgz, {"package/index.js": b"ok"}, specials=[hardlink, fifo, chardev])
    dest = tmp_path / "out"

    extracted = safe_extract(str(tgz), str(dest))

    assert extracted == ["package/index.js"]
    assert not (dest / "package" / "hard").exists()
    assert not (dest / "package" / "pipe").exists()
    assert not (dest / "package" / "dev").exists()


def test_skips_symlinks_without_materializing_them(tmp_path):
    tgz = tmp_path / "link.tgz"
    link = tarfile.TarInfo(name="package/evil-link")
    link.type = tarfile.SYMTYPE
    link.linkname = "/etc/passwd"
    _make_tarball(tgz, {"package/index.js": b"ok"}, specials=[link])
    dest = tmp_path / "out"

    extracted = safe_extract(str(tgz), str(dest))

    assert extracted == ["package/index.js"]
    assert not (dest / "package" / "evil-link").exists()
    assert not (dest / "package" / "evil-link").is_symlink()
