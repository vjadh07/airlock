"""Tests for the shared HTTP helper.

The degradation contract requires every external call to have a timeout and one
retry with backoff, so a single transient blip does not turn a healthy package
into an error signal (and a spurious FLAG). Retries apply to transport errors
and 5xx; a 4xx is a definitive answer and must not be retried. Backoff is set to
zero in tests to keep them fast.
"""

import httpx
import pytest

from signals.http import DownloadTooLarge, download_capped, fetch


async def test_retries_once_on_a_5xx_then_succeeds(httpx_mock):
    httpx_mock.add_response(url="https://example.test/x", status_code=503)
    httpx_mock.add_response(url="https://example.test/x", status_code=200, json={"ok": True})

    response = await fetch("GET", "https://example.test/x", backoff=0)

    assert response.status_code == 200
    assert response.json() == {"ok": True}


async def test_retries_once_on_a_transport_error_then_succeeds(httpx_mock):
    httpx_mock.add_exception(httpx.ConnectError("boom"))
    httpx_mock.add_response(url="https://example.test/x", status_code=200, json={"ok": True})

    response = await fetch("GET", "https://example.test/x", backoff=0)

    assert response.status_code == 200


async def test_gives_up_after_the_retry_is_exhausted(httpx_mock):
    httpx_mock.add_exception(httpx.ConnectError("boom"))
    httpx_mock.add_exception(httpx.ConnectError("boom again"))

    with pytest.raises(httpx.RequestError):
        await fetch("GET", "https://example.test/x", backoff=0)


async def test_does_not_retry_a_4xx(httpx_mock):
    # Exactly one response is registered. If fetch retried the 404, a second,
    # unmatched request would raise -- so this passing proves no retry happened.
    httpx_mock.add_response(url="https://example.test/x", status_code=404)

    response = await fetch("GET", "https://example.test/x", backoff=0)

    assert response.status_code == 404


async def test_download_capped_returns_the_body_when_under_cap(httpx_mock):
    httpx_mock.add_response(url="https://example.test/f.tgz", content=b"hello world")

    body = await download_capped("https://example.test/f.tgz", max_bytes=1000, backoff=0)

    assert body == b"hello world"


async def test_download_capped_rejects_a_body_over_cap(httpx_mock):
    httpx_mock.add_response(url="https://example.test/big.tgz", content=b"x" * 5000)

    with pytest.raises(DownloadTooLarge):
        await download_capped("https://example.test/big.tgz", max_bytes=1000, backoff=0)


async def test_download_capped_rejects_an_oversized_content_length(httpx_mock):
    # An honest but huge Content-Length must be refused before streaming bytes.
    httpx_mock.add_response(
        url="https://example.test/huge.tgz",
        content=b"x" * 10,
        headers={"Content-Length": "999999999"},
    )

    with pytest.raises(DownloadTooLarge):
        await download_capped("https://example.test/huge.tgz", max_bytes=1000, backoff=0)
