"""Airlock as an MCP tool.

Exposes `investigate_package` over the Model Context Protocol so an AI coding
agent (Claude Code, Cursor, and the like) can vet an npm package before it
installs it. This is the product wedge: the agent calls Airlock, reads the
verdict, and refuses to install on BLOCK. The agent never has to trust the
package, and Airlock never runs the package code.

Run it (stdio transport):
    cd backend && uv run --group mcp python mcp_server.py

Wire it into Claude Code:
    claude mcp add airlock -- uv run --group mcp --directory /path/to/airlock/backend python mcp_server.py
"""

from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from agent.investigator import investigate_agentic
from cache import Cache
from config import CACHE_DIR
from llm import NoLLM, get_llm

mcp = FastMCP("airlock")


@mcp.tool()
async def investigate_package(package: str, version: str, ecosystem: str = "npm") -> dict:
    """Vet an npm package BEFORE installing it, by static behavioral analysis.

    Call this before running `npm install <package>`. Airlock downloads the
    package and inspects what it does (install scripts, obfuscated payloads,
    network and credential access, typosquatting, known-malware advisories)
    without ever executing it.

    Returns a verdict dict: `decision` is "ALLOW", "FLAG", or "BLOCK", plus the
    supporting `evidence`, a plain-English `reasoning`, and a `recommended_action`.

    Act on it:
      - "BLOCK": do NOT install. The package behaves like malware.
      - "FLAG": surface the reasons and ask the human before installing.
      - "ALLOW": safe to proceed.
    """
    cache = Cache(CACHE_DIR)
    llm = get_llm() or NoLLM()
    verdict = await investigate_agentic(ecosystem, package, version, llm=llm, cache=cache)
    return verdict.to_dict()


if __name__ == "__main__":
    mcp.run()
