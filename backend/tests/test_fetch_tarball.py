"""Tests for fetch_tarball.

Resolves the immutable dist.tarball URL from the npm registry, downloads it, and
safe-extracts it to an isolated temp dir, returning the local path so the
inspect/scan tools can work on it. Every failure mode -- a hostile archive, a
network error, a missing tarball URL -- returns an error Signal, never a crash,
and package code is never executed. Mocked HTTP, offline.
"""

import io
import tarfile

from signals.base import Signal
from signals.fetch_tarball import fetch_tarball

REGISTRY_URL = "https://registry.npmjs.org/demo"
TARBALL_URL = "https://registry.npmjs.org/demo/-/demo-1.0.0.tgz"


def _registry_doc(tarball_url):
    return {"versions": {"1.0.0": {"dist": {"tarball": tarball_url}}}}


def _tgz_bytes(entries, specials=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info in specials or []:
            tar.addfile(info)
    return buf.getvalue()


async def test_downloads_and_extracts_a_package(httpx_mock):
    httpx_mock.add_response(url=REGISTRY_URL, json=_registry_doc(TARBALL_URL))
    httpx_mock.add_response(url=TARBALL_URL, content=_tgz_bytes({
        "package/package.json": b'{"name":"demo"}',
        "package/index.js": b"module.exports = 1;",
    }))

    signal = await fetch_tarball("demo", "1.0.0")

    assert isinstance(signal, Signal)
    assert signal.name == "tarball"
    assert signal.error is None
    value = signal.value
    assert value["file_count"] == 2
    assert value["tarball_url"] == TARBALL_URL

    import os
    assert os.path.isfile(os.path.join(value["package_root"], "package.json"))


async def test_hostile_archive_returns_an_error_signal_not_a_crash(httpx_mock):
    httpx_mock.add_response(url=REGISTRY_URL, json=_registry_doc(TARBALL_URL))
    httpx_mock.add_response(url=TARBALL_URL, content=_tgz_bytes({"package/../../escape": b"pwn"}))

    signal = await fetch_tarball("demo", "1.0.0")

    assert signal.value is None
    assert signal.error is not None


async def test_missing_tarball_url_is_an_error_signal(httpx_mock):
    httpx_mock.add_response(url=REGISTRY_URL, json={"versions": {"1.0.0": {"dist": {}}}})

    signal = await fetch_tarball("demo", "1.0.0")

    assert signal.value is None
    assert signal.error is not None


async def test_network_failure_returns_an_error_signal(httpx_mock):
    httpx_mock.add_response(url=REGISTRY_URL, json=_registry_doc(TARBALL_URL))
    httpx_mock.add_exception(Exception("connection refused"), url=TARBALL_URL)

    signal = await fetch_tarball("demo", "1.0.0")

    assert signal.value is None
    assert signal.error is not None


async def test_refuses_a_non_registry_tarball_host(httpx_mock):
    # A hostile/mirrored registry response points the tarball at another server.
    httpx_mock.add_response(url=REGISTRY_URL, json=_registry_doc("https://evil.example/x.tgz"))

    signal = await fetch_tarball("demo", "1.0.0")

    assert signal.value is None
    assert "refusing" in signal.error


async def test_rejects_an_oversized_download(httpx_mock, monkeypatch):
    monkeypatch.setattr("signals.fetch_tarball.MAX_DOWNLOAD_BYTES", 10)
    httpx_mock.add_response(url=REGISTRY_URL, json=_registry_doc(TARBALL_URL))
    httpx_mock.add_response(url=TARBALL_URL, content=b"x" * 5000)

    signal = await fetch_tarball("demo", "1.0.0")

    assert signal.value is None
    assert "too large" in signal.error


async def test_cleans_up_temp_dir_on_a_hostile_archive(httpx_mock, tmp_path, monkeypatch):
    # A valid file followed by a traversal member: safe_extract writes the first,
    # then raises. The extract dir (with its partial file) must not be left behind.
    made = {}

    def fake_mkdtemp(*args, **kwargs):
        d = tmp_path / "airlock-victim"
        d.mkdir()
        made["dir"] = str(d)
        return str(d)

    monkeypatch.setattr("signals.fetch_tarball.tempfile.mkdtemp", fake_mkdtemp)
    httpx_mock.add_response(url=REGISTRY_URL, json=_registry_doc(TARBALL_URL))
    httpx_mock.add_response(url=TARBALL_URL, content=_tgz_bytes({
        "package/good.js": b"ok",
        "package/../../escape": b"pwn",
    }))

    signal = await fetch_tarball("demo", "1.0.0")

    assert signal.error is not None
    import os
    assert not os.path.exists(made["dir"])  # no leaked partial extraction
