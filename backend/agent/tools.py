"""Tool catalog for the agent.

Exposes JSON tool schemas the LLM sees, plus run_tool which maps a tool name to
the real signal call and threads the behavioral chain's shared state
(package_root, repository_url) through a context dict. The metadata tools are
self-contained; fetch_tarball must run before install_scripts/scan_contents,
and registry before repo_metadata/scorecard -- run_tool enforces that ordering
via the context rather than trusting the LLM to remember it.
"""

from __future__ import annotations

from signals.base import Signal
from signals.registry import registry
from signals.downloads import downloads
from signals.osv import osv
from signals.typosquat import typosquat
from signals.repo import repo
from signals.scorecard import scorecard
from signals.fetch_tarball import fetch_tarball
from signals.inspect_scripts import inspect_install_scripts
from signals.scan_contents import scan_contents
from signals.deobfuscate import deobfuscate
from demo_samples import demo_tool

# Signals that must run every investigation, so the model can never skip one
# that would have caught malware. deobfuscate comes after fetch_tarball so the
# backfill order has package_root set by the time it runs.
MANDATORY = (
    "registry_metadata", "downloads", "osv_advisories", "typosquat",
    "fetch_tarball", "install_scripts", "scan_contents", "deobfuscate",
)

TOOL_SCHEMAS = [
    {"name": "registry_metadata", "description": "npm registry metadata: age, maintainers, version count, repository URL.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "downloads", "description": "Weekly/monthly npm download counts and trend.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "osv_advisories", "description": "OSV.dev advisories for this exact version, including known-malware flags.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "typosquat", "description": "Edit distance of the name from popular packages.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "repo_metadata", "description": "GitHub repo stats. Run registry_metadata first.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "scorecard", "description": "OpenSSF Scorecard security posture. Run registry_metadata first.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "fetch_tarball", "description": "Download and safely extract the package to inspect its files. Run before install_scripts/scan_contents.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "install_scripts", "description": "Inspect pre/install/postinstall hooks for fetch-and-execute behavior. Run fetch_tarball first.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "scan_contents", "description": "Static heuristics over the package files: network, obfuscation, credential access. Run fetch_tarball first.", "input_schema": {"type": "object", "properties": {}}},
    {"name": "deobfuscate", "description": "Decode hidden payloads (base64/hex/char-code) in the package files and check whether the decoded code fetches and executes remote content. Run fetch_tarball first.", "input_schema": {"type": "object", "properties": {}}},
]


def _no_tarball(name: str) -> Signal:
    return Signal(name=name, source="tarball", value=None,
                  error="package not fetched yet; run fetch_tarball first")


async def run_tool(name: str, pkg: str, version: str, context: dict) -> Signal:
    # Built-in demo samples are served locally (no network) so the companion can
    # show a real catch offline. Returns None for anything that is not a sample.
    demo = await demo_tool(name, pkg, version, context)
    if demo is not None:
        return demo

    if name == "registry_metadata":
        sig = await registry(pkg, version)
        if sig.value:
            context["repository_url"] = sig.value.get("repository_url")
        return sig
    if name == "downloads":
        return await downloads(pkg)
    if name == "osv_advisories":
        return await osv(pkg, version)
    if name == "typosquat":
        return await typosquat(pkg)
    if name == "repo_metadata":
        return await repo(context.get("repository_url"))
    if name == "scorecard":
        return await scorecard(context.get("repository_url"))
    if name == "fetch_tarball":
        sig = await fetch_tarball(pkg, version)
        if sig.value:
            context["package_root"] = sig.value["package_root"]
            context["extract_dir"] = sig.value["extract_dir"]
        return sig
    if name == "install_scripts":
        root = context.get("package_root")
        return await inspect_install_scripts(root) if root else _no_tarball("install_scripts")
    if name == "scan_contents":
        root = context.get("package_root")
        return await scan_contents(root) if root else _no_tarball("scan_contents")
    if name == "deobfuscate":
        root = context.get("package_root")
        return await deobfuscate(root) if root else _no_tarball("deobfuscate")
    return Signal(name=name, source="agent", value=None, error=f"unknown tool: {name}")
