"""Shared HTTP helper: timeout plus one retry with backoff.

Every external call in Airlock goes through here so the degradation contract is
uniform. A single transient failure -- a dropped connection or a 5xx -- should
not turn a healthy package into an error signal, so the helper retries once with
a short backoff. A 4xx is a definitive answer from the server (e.g. a 404 that a
tool reads as a "not found" finding), so it is never retried. The caller still
wraps this in its own try/except to build an error Signal if all attempts fail.
"""

from __future__ import annotations

import asyncio

import httpx

DEFAULT_TIMEOUT = 10.0
DEFAULT_RETRIES = 1
DEFAULT_BACKOFF = 0.5


class DownloadTooLarge(Exception):
    """Raised when a download exceeds its byte budget (declared or streamed)."""


async def fetch(
    method: str,
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    backoff: float = DEFAULT_BACKOFF,
    follow_redirects: bool = False,
    **kwargs,
) -> httpx.Response:
    """Perform an HTTP request, retrying once on a transport error or 5xx.

    Returns the final Response (including a 4xx or a 5xx that survived the last
    attempt). Raises the last httpx.RequestError if every attempt failed to get
    a response at all.
    """
    last_exc: httpx.RequestError | None = None

    for attempt in range(retries + 1):
        try:
            async with httpx.AsyncClient(
                timeout=timeout, follow_redirects=follow_redirects
            ) as client:
                response = await client.request(method, url, **kwargs)
        except httpx.RequestError as exc:
            last_exc = exc
            if attempt < retries:
                await asyncio.sleep(backoff * (attempt + 1))
                continue
            raise

        # Retry a transient server error, but return anything else (2xx, 4xx).
        if response.status_code >= 500 and attempt < retries:
            await asyncio.sleep(backoff * (attempt + 1))
            continue
        return response

    # Unreachable: the loop either returns, retries, or raises.
    raise last_exc if last_exc else RuntimeError("fetch exhausted without a result")


async def download_capped(
    url: str,
    max_bytes: int,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = DEFAULT_RETRIES,
    backoff: float = DEFAULT_BACKOFF,
    follow_redirects: bool = False,
) -> bytes:
    """Stream a body into memory, refusing to exceed max_bytes.

    Rejects up front on an oversized Content-Length, then enforces the budget
    chunk-by-chunk so a lying or absent Content-Length cannot exhaust memory.
    Keeps the same one-retry-on-transient-failure contract as `fetch`.
    """
    last_exc: httpx.RequestError | None = None

    for attempt in range(retries + 1):
        try:
            async with httpx.AsyncClient(
                timeout=timeout, follow_redirects=follow_redirects
            ) as client:
                async with client.stream("GET", url) as response:
                    if response.status_code >= 500 and attempt < retries:
                        await asyncio.sleep(backoff * (attempt + 1))
                        continue
                    response.raise_for_status()

                    declared = response.headers.get("Content-Length")
                    if declared is not None and declared.isdigit() and int(declared) > max_bytes:
                        raise DownloadTooLarge(
                            f"Content-Length {declared} exceeds cap {max_bytes}"
                        )

                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise DownloadTooLarge(f"body exceeded cap {max_bytes} bytes")
                        chunks.append(chunk)
                    return b"".join(chunks)
        except httpx.RequestError as exc:
            last_exc = exc
            if attempt < retries:
                await asyncio.sleep(backoff * (attempt + 1))
                continue
            raise

    raise last_exc if last_exc else RuntimeError("download exhausted without a result")
