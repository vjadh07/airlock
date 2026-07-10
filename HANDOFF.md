# Airlock — Handoff for Codex

You are picking up an in-progress project cold. Read this whole file first. It gives you the what, the why, the current state, the exact next task, and the gotchas. When you finish a chunk, update the "Current state" section so the next agent (or the human) stays in sync.

## What Airlock is

Airlock is a guardian agent that statically vets an npm package **before** it gets installed and returns a verdict: **ALLOW / FLAG / BLOCK**, with evidence. It never executes package code. It only downloads the tarball and reads the files.

The selling wedge: it is a guardrail an AI coding agent (Cursor, Claude Code) calls right before it runs `npm install`. The point is catching **zero-day malware that is not in any database yet**, by looking at what the package actually does (behavior), not by matching a known-bad list. That is the thing plain scanners (npm audit, Socket, Snyk) do not really do on their own.

npm only for now. The code has an `Ecosystem` protocol seam so PyPI could be added later, but do not build that.

## The architecture (do not break this)

Three layers, in strict order. The most important rule in the whole project lives here:

1. **Signals** — deterministic tools, each returns a uniform `Signal` envelope. Cached, unit-tested, offline-testable. Examples: registry metadata, downloads, OSV advisories, typosquat distance, fetch+extract the tarball, inspect install scripts, scan file contents, and (Phase 2) deobfuscate.
2. **Scoring / Rules** — deterministic. `scoring/rules.py` has hard rules that auto-BLOCK on unambiguous, conjunctive evidence. `scoring/score.py` decides FLAG vs ALLOW for everything else. No model here.
3. **Reasoning (the agent)** — an LLM runs a ReAct loop: it picks which tool to run next based on the last finding, digs deeper, and stops when it can justify a verdict. It writes the human-readable explanation.

**THE IRON RULE: the LLM never decides the verdict.** The deterministic `build_verdict()` in `backend/verdict.py` makes the ALLOW/FLAG/BLOCK call from the evidence. `decided_by` is always `"rule"`. The model only chooses which tools to run and writes the narration. Every test asserts this. If you ever find yourself letting the model set the decision, stop.

To guarantee the model cannot skip a check that would have caught malware, there is a `MANDATORY` tuple of signals in `backend/agent/tools.py`. After the LLM stops, the loop backfills any mandatory signal the model did not call. Detection never depends on the model's choices.

## Repo layout

Everything is under `backend/`. Run tests and commands from there.

```
backend/
  app.py                     FastAPI app: /, /health, /investigate
  dashboard.py               self-contained dark-theme HTML viewport
  verdict.py                 Verdict dataclass + build_verdict (THE decision maker)
  llm.py                     provider seam: ToolCall, LLMResponse, LLMClient, FakeLLM, get_llm()
  llm_anthropic.py           real AnthropicLLM (lazy-imported, only if ANTHROPIC_API_KEY set)
  tracing.py                 TraceEvent + TraceCollector (NOTE: named tracing.py, NOT trace.py,
                             because trace.py would shadow the stdlib)
  cache.py                   simple file cache keyed by (ecosystem, pkg, version, signal_name)
  config.py                  CACHE_DIR etc.
  agent/
    loop.py                  deterministic investigate() (no LLM path)
    tools.py                 TOOL_SCHEMAS, MANDATORY, run_tool(name, pkg, version, context)
    investigator.py          investigate_agentic(...) the ReAct loop
  scoring/
    rules.py                 hard_block(values) -> (reason, signal) or None
    score.py                 assess(), is_established(), confidence_level()
  signals/
    base.py                  Signal dataclass + Ecosystem protocol
    http.py                  fetch() with retry; download_capped() streaming byte-budget
    registry.py downloads.py osv.py typosquat.py repo.py scorecard.py popular_npm.py github.py
    fetch_tarball.py         resolve dist.tarball, download_capped, host allowlist, safe extract
    tarball.py               safe_extract() rejects zip-slip/traversal/symlinks, size caps
    inspect_scripts.py       install-hook fetch-and-execute detection (runs_remote_code)
    scan_contents.py         static heuristics: network/obfuscation/credential/minified
  tests/                     pytest, offline, mocked HTTP via pytest-httpx
docs/superpowers/
  specs/2026-07-09-airlock-agentic-mvp-design.md      approved design spec
  plans/2026-07-09-airlock-agent-brain.md             Phase 1 plan (done)
  plans/2026-07-09-airlock-phase2-deobfuscate.md      Phase 2 plan (DO THIS NEXT)
```

## How to run things

Tests (must stay green, fully offline, no network, no API key):
```
cd backend && uv run pytest -q
```
Current baseline: **110 passed**.

The web viewport (type a package, see a verdict render):
```
cd backend && uv run uvicorn app:app --reload
# open http://127.0.0.1:8000  and try /docs for the JSON API
```
With no `ANTHROPIC_API_KEY`, `/investigate` uses the deterministic loop. With a key set, it uses the agent (`investigate_agentic`).

The Phase 1 agent demo (FakeLLM, no key, hits real npm data):
```
PYTHONPATH=/Users/virajjadhav/airlock/backend python scratchpad/demo_agent.py
```

## Signal envelope (the shape every tool returns)

`Signal(name, source, value, severity="info", weight=0.0, raw=None, latency_ms=0, error=None)`.
- `value` is a dict of the finding, or `None` if the tool failed.
- On failure set `error` and return; never crash the loop.
- Scoring only reads a signal's `value` when `error is None and isinstance(value, dict)`. Otherwise it treats it as missing and degrades gracefully.
- Stable signal names used by scoring: `registry_metadata`, `downloads`, `osv_advisories`, `typosquat`, `repo_metadata`, `scorecard`, `tarball`, `install_scripts`, `scan_contents`, and (Phase 2) `deobfuscate`.

## Current state (2026-07-10, Phases 1-5 substantially done)

- **Phase 1 (agent brain): DONE.** ReAct loop, `FakeLLM` offline / `AnthropicLLM` with a key. The iron rule holds (`build_verdict` decides, `decided_by="rule"`).
- **Phase 2 (deobfuscate + zero-day catch): DONE.** Behavioral chain `fetch_tarball -> install_scripts -> scan_contents -> deobfuscate` runs inside `investigate_agentic`.
- **Phase 3 (SSE streaming): DONE, verified live.** `TraceCollector(on_emit=...)`; `NoLLM` no-op client so the stream runs every mandatory signal without a key; `GET /investigate/stream` emits `event: <kind>` + `data: <json>`, ending with `verdict` then `done`.
- **Phase 4 (Sargeant Air UI): DONE (placeholder art).**
  - `backend/sargeant_air.py` serves the browser page at `/`; `backend/overlay.py` serves the compact, transparent companion page at `/overlay` (drag bar, hide/quit buttons, feature-detects `window.airlockDesktop`). Both consume the SSE stream and drive a character through idle/working/alert/verdict states.
  - **Desktop companion** in `desktop/` (Electron): spawns the backend, floats `/overlay` as a frameless transparent always-on-top window, global hotkey `Cmd+Shift+A`, menu-bar tray. Run: `cd desktop && npm install && npm start`. (Not launch-tested from this headless shell; the backend side it loads is verified.)
  - **Character art pipeline:** the human is drawing Sargeant Air in Procreate. Drop PNGs in `backend/static/air/` (`air-idle/working/alert/allow/flag/block.png`) and they load automatically via the `/assets` static mount, swapping by state; the placeholder SVG is the fallback until then. Spec in `backend/static/air/README.md`.
- **Demo capability: DONE.** `backend/demo_samples.py` ships offline synthetic samples (flagship `chalk-themes@1.0.0`) run through the real pipeline with tarball+metadata served locally, so the companion shows a real BLOCK with no network. UI has demo chips. Fixed a latent bug: `fetch_tarball` is no longer cached (its value points at a per-run temp dir).
- **Phase 5 (MCP): DONE, verified.** `backend/mcp_server.py` exposes `investigate_package(package, version, ecosystem)` as an MCP tool (FastMCP) so an AI coding agent calls Airlock before `npm install` and refuses to install on BLOCK. Optional `mcp` dep group. `GET /investigate` (JSON) now also runs the full behavioral path via `NoLLM` (was metadata-only without a key).
- Test baseline: **131 passed** (`cd backend && uv run pytest -q`; MCP tests run only when `uv sync --group mcp` is installed).

### What is left / next candidates
- Package the Electron app into a signed `.app` (electron-builder); add "read the package under the cursor / clipboard on summon".
- Drop in the real character art when the human hands it over (no code needed).
- A recruiter-facing top-level `README.md` for the repo, and record the demo.
- Optional: a second demo sample for a different vector (plaintext `curl | sh`, typosquat).

### Phase 2 progress detail
- [x] Task 1 — `backend/signals/deobfuscate.py` + `tests/test_deobfuscate.py` (6 tests). Decodes base64 / `\xNN` hex escapes / plain hex / `String.fromCharCode`, bounded, printable-only, reports `reveals_remote_code` on the fetch+execute conjunction.
- [x] Task 2 — wired into `agent/tools.py` (`TOOL_SCHEMAS`, `MANDATORY` after `fetch_tarball`, `run_tool` branch reading `context["package_root"]`) and a hard-block rule in `scoring/rules.py`. Tests added to `test_agent_tools.py` and `test_scoring.py`.
- [x] Task 3 — `report: str = ""` on the `Verdict` dataclass; `investigate_agentic` captures the agent's last narration into `verdict.report` (explanation only, decision still `"rule"`). Test in `test_investigator.py`.
- [x] **Task 4 — end-to-end zero-day catch.** Three pieces, all specified in the plan under "Task 4":
  1. `backend/tests/fixtures/build_malware.py` — `build_obfuscated_malware_tgz(name, version) -> bytes` that builds a package whose postinstall runs `node ./scripts/build.js`, where build.js base64-decodes `curl -s http://.../install.sh | sh` and `child_process.exec`s it. Add an empty `backend/tests/fixtures/__init__.py` so `tests.fixtures.build_malware` imports.
  2. `test_zero_day_obfuscated_package_is_blocked` in `test_investigator.py` — asserts `verdict.decision == "BLOCK"`, `decided_by == "rule"`, and a `deobfuscate` evidence row. Watch it FAIL first, then PASS (Tasks 1-3 already provide the behavior).
  3. `scratchpad/demo_zeroday.py` — the visible demo (FakeLLM, monkeypatch `signals.fetch_tarball.fetch` and `.download_capped` to serve the in-memory tarball). Run it with `PYTHONPATH=/Users/virajjadhav/airlock/backend python scratchpad/demo_zeroday.py` and confirm it prints the trace, the decoded payload, and a BLOCK.
  Then run the full suite green and commit: `git commit -m "Prove the zero-day catch end to end: obfuscated postinstall -> deterministic BLOCK"` (NO co-author trailer).
- [ ] After Task 4: a self-review pass against the plan's "Self-review notes" (the human calls this the council step).

## Commit rule (important)

Plain commit messages ONLY. Do NOT add `Co-Authored-By: Claude` or "Generated with Claude Code" trailers. The repo is public and shown to recruiters. (The Phase 1 commits still have the trailer from before this rule; the human is deciding separately whether to rewrite that history. Do not touch published history unless asked.)

**Why this matters / the gap it fills:** today, if a package hides its payload as base64 (`Buffer.from("Y3VybC4uLg==","base64")` then `child_process.exec(...)`), the plaintext has no "curl" or "http" in it, so `inspect_scripts` reports `runs_remote_code=False` and it does NOT auto-block. OSV knows nothing about a brand-new package. So it slips through as a FLAG at worst. `deobfuscate` decodes the blob, sees the fetch-and-execute, and flips it to a deterministic BLOCK. That is the whole point of Phase 2.

## Working style the human expects (important)

- **TDD, always.** Write the failing test, watch it fail, write the minimal code, watch it pass, commit. The plan already gives you the tests.
- **Small, frequent commits** with plain messages. Commit after each task passes.
- **Do not break the iron rule** (model never decides). Keep `decided_by == "rule"`.
- **Keep everything offline in tests.** Use `FakeLLM` and `pytest-httpx` mocks. Never hit the real network or a real API in tests. `llm_anthropic.py` must never be imported by tests.
- **Writing style: no em dashes anywhere.** Not in prose, comments, commit messages, docs, nothing. Use commas, periods, or parentheses. Keep a natural, plain, student tone. This is a hard rule from the human.
- The human likes to **see progress**. The demo scripts and the web viewport are how they see it. Keep them working.
- After a feature is done, the human likes a **review pass** (they call it the "claude council"). You do not have to replicate that, but do a careful self-review against the plan's self-review notes before you call it done.

## Gotchas that already bit us (save yourself the pain)

- **Bash cwd resets between commands.** Always `cd /Users/virajjadhav/airlock/backend` (or the repo root) at the start of a command. `git add backend/...` from inside `backend/` becomes `backend/backend/...` and fails; run git from the repo root `/Users/virajjadhav/airlock`.
- **`tracing.py`, not `trace.py`.** A local `trace.py` shadows the stdlib `trace` module and breaks things. The trace collector lives in `backend/tracing.py`.
- **Demo scripts need `PYTHONPATH=/Users/virajjadhav/airlock/backend`** or you get `ModuleNotFoundError`. Tests do not need it (pyproject sets `pythonpath=["."]` and runs from `backend/`).
- **`deobfuscate` needs the tarball first.** It reads `context["package_root"]`, which `fetch_tarball` sets. In `MANDATORY`, put `deobfuscate` after `fetch_tarball` so the backfill order sets `package_root` before it runs. If `package_root` is missing, return an error Signal (same pattern as `install_scripts`/`scan_contents`).
- **`build_verdict` treats non-dict or errored signal values as missing.** So an error Signal never crashes scoring; it just does not contribute. Good, rely on it.
- **safe_extract and download_capped are already hardened** (zip-slip, traversal, symlinks, byte caps). Reuse them; do not re-extract by hand.
- Tarball host is pinned to `registry.npmjs.org`. If you build a demo that serves a local tarball, monkeypatch `signals.fetch_tarball.fetch` and `.download_capped` (the Phase 2 plan's `scratchpad/demo_zeroday.py` shows exactly how), do not loosen the allowlist.

## Where the shared memory lives

The human's persistent notes for this project are at
`/Users/virajjadhav/.claude/projects/-Users-virajjadhav-airlock/memory/` (MEMORY.md is the index). You do not need to touch these, but they explain past decisions (the council decisions, the working style, the "Sargeant Air" UI idea planned for a later phase). If you make a decision that changes the plan, leave a note in this HANDOFF.md so it comes back to the other agent.

## When you hand back

Update "Current state" above with what you finished and what is next, and make sure `cd backend && uv run pytest -q` is green. That is the single source of truth for whether the work is in a good spot.
