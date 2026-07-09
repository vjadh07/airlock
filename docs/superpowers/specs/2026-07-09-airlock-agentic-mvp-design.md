# Airlock — Agentic MVP Design (6-day sprint)

Date: 2026-07-09
Status: approved design, ready for implementation planning

## 1. Problem & commercial framing

AI coding agents (Cursor, Copilot, Claude Code) now install npm dependencies autonomously, with no human hesitating at a suspicious package name. Attackers exploit exactly that. Existing defenses (`npm audit`, and even Socket/Snyk) are either CVE/database lookups (blind to novel malware) or generic scanners that emit flags and scores.

**The sellable wedge (B2B, not individual devs):** Airlock is the guardrail an AI coding agent calls *before* it installs a package. It does not just re-read a database — it **investigates the package like a human malware analyst and catches staged payloads that are in no database yet**, then explains the attack in plain English. Individual developers won't pay; a platform/security team rolling out AI coding agents will, because one supply-chain incident is expensive.

**The one thing that makes it buyable, not "another scanner":** it must catch malware OSV/npm-audit do **not** know about, via the agentic investigation. If it only confirms known-bad packages, it has no reason to exist.

## 2. Goals / success criteria

The demo money-moment: **an AI agent tries to install a malicious package → Airlock investigates live → catches a staged, obfuscated payload that is in no database → BLOCKs it with a plain-English incident report, narrated on screen by "Sargeant Air."** Then a clean popular package clears fast.

Concretely, the MVP is done when:
1. The investigation is **agentic**: the LLM chooses its next action based on the last finding, digs into suspicious things (deobfuscates payloads, follows fetched second-stage scripts), and stops when it can justify a verdict.
2. It catches a **zero-day-style** malicious package (not flagged by OSV) via behavioral analysis, and produces an incident report naming the actual behavior (e.g. "reads ~/.aws/credentials and POSTs them out").
3. The block decision stays **deterministic** (a hard rule), never the model — the model investigates and explains only.
4. The whole investigation **streams live** and is **narrated by Sargeant Air** in the UI.
5. (Stretch, the selling wedge) Airlock is callable as an **MCP tool** so an AI coding agent can invoke it before installing.

## 3. Non-goals / scope guardrails

- npm only. No PyPI. Keep the abstraction, don't add a second ecosystem.
- Static inspection only. Package code is NEVER executed (already enforced in Step 3).
- No accounts, auth, billing, or deployment infra. This is a demo-grade MVP.
- No 3D character. Sargeant Air is a stylized 2D character with a few states + a live speech feed. Fidelity is explicitly not the point.
- The full honest eval/benchmark (precision/recall/FPR) is a light "credibility slide," not a research-grade study, given the 6-day budget.
- Do not let the LLM make the block decision. Ever.

## 4. Architecture

The existing three-layer split is preserved and is the credibility story:

1. **Signals (deterministic)** — the tools already built (registry, downloads, osv, repo, scorecard, typosquat, fetch_tarball+safe_extract, inspect_install_scripts, scan_contents). Detection lives here. Plus one new deterministic tool: `deobfuscate`.
2. **Rules + scoring (deterministic)** — `scoring/rules.py` + `scoring/score.py`. The BLOCK decision is made here (conjunctive hard rules), never by the model. Already built.
3. **Reasoning (LLM, low temperature) — NEW** — an agent loop that chooses which signals to gather and in what order, branches on findings, decides when to deobfuscate or follow a second-stage script, and writes the plain-English incident report. It NEVER overrides a hard rule.

### 4.1 The agent loop (the brain) — `agent/investigator.py`

A ReAct-style loop:
- Input: ecosystem, package, version.
- The LLM is given the tool catalog (the signal tools + deobfuscate) and the findings so far.
- Each turn: the model picks the next tool (or decides it has enough), we run that tool deterministically, append the Signal to the evidence, and loop.
- "Following the thread" means following references **inside the package** (e.g. a `postinstall` that runs a local `setup.js` — already resolved by `inspect_install_scripts`) and decoding local payloads. Airlock **never fetches a remote second-stage URL** from attacker infrastructure: a remote fetch/exfil URL found in the code is reported as evidence, not retrieved. Static, local, and safe.
- Hard cap on iterations (bound cost/runaway). If the model degrades or errors, fall back to running all mandatory signals and the deterministic verdict.
- When the model stops (or the cap hits), the deterministic `build_verdict` produces the ALLOW/FLAG/BLOCK from the collected signals, and the model writes the human-readable incident report/explanation — which cannot change the decision.
- Every step emits a structured **trace event** (see 4.4).

Mandatory signals (always run, so the model can never skip something that would have caught malware): registry, downloads, osv, typosquat, fetch_tarball → inspect_install_scripts → scan_contents. The model's agency is in *ordering*, in *how deep to dig* (deobfuscate a blob, follow a local referenced script, correlate signals), and in the *explanation*.

### 4.2 New tool: `deobfuscate` — `signals/deobfuscate.py`

Deterministic. Given a file or blob, extract and decode common obfuscation (base64 blobs, hex-escape strings, simple eval/atob-wrapped payloads) into readable text, bounded in size. Returns the decoded text as a Signal so the LLM can interpret *what it does*. This is the standout capability: rule says "obfuscation present," agent decodes it and explains the payload.

### 4.3 LLM provider seam — `llm.py`

- `llm.py` exposes one small interface (e.g. `complete(messages, tools) -> response`) so the loop is provider-agnostic.
- Default implementation: **Claude (Anthropic API)**, low temperature. Model id per the claude-api reference (latest Claude).
- A **FakeLLM** implementation (deterministic, scripted tool choices) is used for all tests and offline dev, so the suite never makes network/API calls and runs stable. The real key is dropped in `.env` for the live demo; if no key is present, the app can still run the deterministic path.

### 4.4 Streaming trace — SSE

- A structured event per step: `tool_started`, `tool_result` (name, one-line finding, severity), `agent_thought` (why it's doing the next thing), `verdict`.
- Exposed at `GET /investigate/stream` (Server-Sent Events). The existing `GET /investigate` stays as the non-streaming JSON endpoint.
- Events are the single source of truth the UI narrates; keep them clean and human-readable (the council's "emit trace events" guidance).

### 4.5 Sargeant Air UI

- Consumes the SSE stream. A stylized sergeant character with a few states (idle → scanning → digging → alert/BLOCK → clear/ALLOW) and a live speech feed that shows the agent's narration as it investigates.
- Rides directly on the real `agent_thought` / `tool_result` events — not fake animation. The character IS the trace, humanized.
- Ends on the verdict card (reuse the existing card) + the incident report.
- **Rendering tech decided at the UI phase, not now.** MVP default is in-browser (SVG/CSS states) for speed and trivial SSE integration. A Godot (HTML5/WASM) character driven by the same event feed is a possible stretch upgrade if the core ships early — decide when we reach the UI step.

### 4.6 MCP tool (stretch, the selling wedge) — `mcp_server.py`

- Expose `investigate(package, version, ecosystem)` as an MCP tool returning the verdict, so an AI coding agent (Claude Code / Cursor) can call Airlock before installing. This is what makes "guardrail for AI agents" literal. Built only after the core demo works.

## 5. Data flow

Package+version → agent loop (LLM picks tools) → deterministic signals collected (incl. deobfuscate / second-stage follow when the model digs) → each step streamed as a trace event → deterministic `build_verdict` decides ALLOW/FLAG/BLOCK → LLM writes the incident report (cannot change the decision) → final verdict event → UI renders Sargeant Air's narration + verdict card.

## 6. Testing strategy

- Unit-test the new `deobfuscate` tool deterministically (base64/hex/eval fixtures).
- Test the agent loop with the **FakeLLM** driving scripted tool choices — fully offline, deterministic, no API calls. Assert: the loop respects the iteration cap, always runs mandatory signals, degrades gracefully on LLM error, and the deterministic verdict is unchanged by the model.
- A crafted **malicious fixture** (staged obfuscated postinstall payload, NOT in OSV) proves the zero-day catch end to end.
- Keep the existing 100+ tests green; the deterministic core is unchanged.

## 7. Six-day sequencing (aggressive, demo-first)

- **Day 1:** `llm.py` seam + FakeLLM; agent loop skeleton (ReAct over existing tools); wire behavioral tools into the investigation; deterministic verdict preserved. All offline/tested.
- **Day 2:** `deobfuscate` tool + agent digs into payloads; second-stage-script following; incident-report explanation; craft the malicious demo fixture (not in OSV) and prove the catch.
- **Day 3:** SSE streaming of structured trace events; `/investigate/stream`.
- **Day 4:** Sargeant Air UI consuming the stream (stylized character states + live narration), ending on the verdict card.
- **Day 5:** MCP tool (stretch) + polish + stage the 3 demo packages (zero-day BLOCK, typosquat FLAG, clean ALLOW).
- **Day 6:** light credibility numbers, record the demo, buffer for slippage.

## 8. Risks & mitigations

- **LLM makes the loop nondeterministic / flaky in the demo.** Mitigation: deterministic verdict is independent of the model; FakeLLM for tests; low temperature; a scripted fallback path if the API is down at demo time.
- **Deobfuscation is an arms race.** Mitigation: handle the common, high-value cases (base64/hex/eval); the LLM interprets whatever is decoded; don't try to beat every obfuscator.
- **Scope creep in 6 days.** Mitigation: demo-first sequencing; MCP and eval are explicitly stretch; the core catch + narration is the must-ship.
- **API key availability.** Mitigation: build entirely against FakeLLM; the real Anthropic key is only needed for the live demo and can be added last.

## 9. Open item

- Anthropic API key: build proceeds against FakeLLM regardless; user adds the real key to `.env` before the live demo. Provider stays swappable via `llm.py`.
