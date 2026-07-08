"""Tests for the npm registry signal tool.

The registry tool hits https://registry.npmjs.org/{pkg}, normalizes the
document, and returns a Signal. Detection logic lives here (deterministic),
so these tests use mocked HTTP and are fully offline.
"""

from signals.base import Signal
from signals.registry import registry


# A trimmed but realistic npm registry document.
LEFTPAD_DOC = {
    "_id": "leftpad",
    "name": "leftpad",
    "dist-tags": {"latest": "1.3.0"},
    "versions": {
        "1.0.0": {"name": "leftpad", "version": "1.0.0"},
        "1.2.0": {"name": "leftpad", "version": "1.2.0"},
        "1.3.0": {"name": "leftpad", "version": "1.3.0"},
    },
    "time": {
        "created": "2015-01-01T00:00:00.000Z",
        "modified": "2016-03-01T00:00:00.000Z",
        "1.0.0": "2015-01-01T00:00:00.000Z",
        "1.2.0": "2015-06-01T00:00:00.000Z",
        "1.3.0": "2016-03-01T00:00:00.000Z",
    },
    "maintainers": [{"name": "alice", "email": "alice@example.com"}],
    "repository": {"type": "git", "url": "git+https://github.com/stevemao/left-pad.git"},
}


async def test_registry_normalizes_a_typical_package(httpx_mock):
    httpx_mock.add_response(
        url="https://registry.npmjs.org/leftpad",
        json=LEFTPAD_DOC,
    )

    signal = await registry("leftpad", "1.3.0")

    assert isinstance(signal, Signal)
    assert signal.name == "registry_metadata"
    assert signal.source == "npm_registry"
    assert signal.error is None

    value = signal.value
    assert value["latest_version"] == "1.3.0"
    assert value["version_count"] == 3
    assert value["maintainers"] == ["alice"]
    assert value["first_published"] == "2015-01-01T00:00:00.000Z"
    assert value["last_published"] == "2016-03-01T00:00:00.000Z"
    assert value["requested_version_exists"] is True
    assert value["deprecated"] is False
    # repository URL is normalized: git+ prefix and .git suffix stripped.
    assert value["repository_url"] == "https://github.com/stevemao/left-pad"

    assert signal.latency_ms >= 0


async def test_registry_flags_missing_requested_version(httpx_mock):
    httpx_mock.add_response(
        url="https://registry.npmjs.org/leftpad",
        json=LEFTPAD_DOC,
    )

    signal = await registry("leftpad", "9.9.9")

    assert signal.error is None
    assert signal.value["requested_version_exists"] is False


async def test_registry_returns_error_signal_on_network_failure(httpx_mock):
    # Simulate the registry being unreachable. The tool must not raise; it
    # returns a Signal with error set so the agent proceeds with partial evidence.
    httpx_mock.add_exception(Exception("connection refused"))

    signal = await registry("leftpad", "1.3.0")

    assert isinstance(signal, Signal)
    assert signal.name == "registry_metadata"
    assert signal.source == "npm_registry"
    assert signal.error is not None
    assert signal.value is None
