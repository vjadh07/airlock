"""Tests for the MCP tool wrapper.

Skipped unless the optional `mcp` group is installed (`uv sync --group mcp`), so
the default offline suite stays lean. When it is installed, the tool must run the
full investigation and block the demo malware fully offline.
"""

import pytest

pytest.importorskip("mcp")

from mcp_server import investigate_package  # noqa: E402


async def test_investigate_package_blocks_demo_malware_offline():
    result = await investigate_package("chalk-themes", "1.0.0")

    assert result["decision"] == "BLOCK"
    assert result["decided_by"] == "rule"
    assert any(e["signal"] == "deobfuscate" for e in result["evidence"])


async def test_investigate_package_returns_a_verdict_shape():
    result = await investigate_package("chalk-themes", "1.0.0")

    for key in ("package", "version", "decision", "confidence", "evidence", "recommended_action"):
        assert key in result
