# Airlock - Project Brief and Build Context (v2, system-design hardened)

## What we are building

Airlock is a guardian agent that vets a software package before it enters a project. You give it a package name, version, and ecosystem. It investigates the package across public sources, statically inspects the actual package contents, reasons about whether it is safe, and returns a verdict of ALLOW, FLAG, or BLOCK with evidence and a plain-English explanation. The whole investigation streams live so you watch the agent think and act.

## Why this exists (the wedge)

AI coding agents are the fastest-growing software supply-chain attack vector of 2026. A human developer hesitates at an unfamiliar package name and checks it first. An AI coding agent just resolves the dependency and moves on, and attackers now craft packages specifically to exploit that. The old defense, matching names against CVE databases, is blind to these attacks because the recent real ones carried no CVE when they hit. Only inspecting what a package actually does catches them.

Enterprise tools like Snyk, Socket, and Endor exist. Our defensible ground is three things at once: the agent reasons and explains instead of just scoring, it is framed as a guardrail for AI coding agents specifically, and it runs for an individual developer on free public data. Do not rebuild Snyk. Build the agent that stands in the airlock and thinks.

## Core design principle (read this before anything else)

The system has three layers, and keeping them separate is what makes the build clean, reproducible, and measurable.

1. Signals (deterministic). Tools collect raw evidence. Same input gives same output. Cached and unit-tested. Detection lives here.
2. Rules and scoring (deterministic). A rubric maps signals to a risk verdict, and a small set of hard rules auto-decide unambiguous cases (for example, an install script that downloads and runs a remote binary is an automatic BLOCK with no model involved). This is the layer you measure and defend.
3. Reasoning (LLM, low temperature). The agent decides which signals to gather and in what order, which is the real agentic branching. It adjudicates the ambiguous middle and writes the plain-English explanation. It never overrides a hard rule.

Consequences of this split: verdicts are reproducible, the model does not decide to block (the evidence does), and the deterministic layers can be run across a labeled dataset to produce honest precision and recall without model randomness in the numbers. It is still fully agentic because the investigation itself is agent-driven.

## What makes it agentic (not a wrapper)

The agent is an LLM loop that chooses tools based on findings and branches. Real examples:
- Registry shows the package was published two days ago by a new maintainer, so the agent prioritizes inspecting install scripts.
- The name is one character off a popular package, so the agent pulls the legit package and compares.
- OSV is clean but a postinstall script makes a network call, so the agent digs into that script before deciding.

Next action depends on the last finding. Protect this in every design choice.

## Tech stack

- Backend: Python, FastAPI. Agent loop, signals, scoring, all here.
- LLM: provider-abstracted in one `llm.py`. Default Claude via the Anthropic API, Groq as a swappable alternate. Low temperature for reasoning.
- Frontend: Next.js dashboard. Input, live investigation trace, verdict card.
- Storage: SQLite for investigation history.
- Cache: on-disk, content-addressed by ecosystem, package, and version (a published version is immutable, so it caches perfectly). Same pattern as a prior project (Cue).
- Streaming: Server-Sent Events for the live trace.

## First target and name

- First ecosystem: npm. Biggest attack surface, richest public data, most real typosquat and postinstall examples. Design the tool layer behind an `Ecosystem` protocol so PyPI can be added later, but implement only npm now.
- Name: Airlock. Cosmetic, easy to change.

## The Signal contract

Every tool returns the same envelope. Uniform shape makes streaming, scoring, testing, and graceful degradation clean.

```python
Signal(
  name:      str,           # e.g. "postinstall_script"
  source:    str,           # e.g. "npm_registry"
  value:     Any,           # normalized finding
  severity:  str,           # info | low | medium | high | critical
  weight:    float,         # contribution to risk score
  raw:       Any,           # raw payload for the trace / debugging
  latency_ms: int,
  error:     Optional[str], # set if the tool failed; agent proceeds with partial evidence
)
```

## The tools (API orchestration layer)

Small, single-purpose functions. All data sources are free and need no paid key. A GitHub token is recommended for higher rate limits.

Metadata signals (who is this package):
- `registry(pkg, version)` - npm registry (`https://registry.npmjs.org/{pkg}`). Publish dates, maintainers, version count, repository URL, deprecation.
- `downloads(pkg)` - npm downloads API. Weekly counts and trend. Flag near-zero downloads or a spike on a brand-new package.
- `repo(pkg)` - resolve the GitHub repo from metadata, then the GitHub API. Stars, age, last commit, whether the repo exists. A missing or mismatched repo is a red flag.
- `osv(pkg, version)` - OSV.dev query API. Known advisories, including known-malicious flags, for this exact version.
- `scorecard(repo)` - OpenSSF Scorecard API. Security posture score.
- `typosquat(pkg)` - edit distance against a seed list of popular npm names. Catches typosquats and dependency-confusion names.

Behavioral signals (what does it actually do, the part that beats CVE scanning):
- `fetch_tarball(pkg, version)` - download the archive (the `dist.tarball` URL) into an isolated temp dir. Safe extraction only: reject path traversal (zip-slip), cap file count and total size, guard against archive bombs. Treat every tarball as hostile.
- `inspect_install_scripts(tarball)` - parse `package.json` for preinstall, install, and postinstall. This is the top malware vector in the wild.
- `scan_contents(tarball)` - static heuristics only. Flag network calls (http, sockets, curl, wget), obfuscation (large base64 blobs, `eval`, high-entropy strings), suspicious access (env vars, ssh keys, system paths), and minified or packed code shipped in a source package.

Hard safety rule: Airlock downloads and statically inspects. It never executes install scripts or package code. This is correct behavior and a strong point to explain in a demo or interview.

## Verdict schema

```json
{
  "package": "example-pkg",
  "version": "1.2.3",
  "ecosystem": "npm",
  "decision": "BLOCK | FLAG | ALLOW",
  "confidence": 0.0,
  "evidence": [
    { "signal": "postinstall_script", "severity": "high",
      "detail": "postinstall downloads and runs a remote binary",
      "source": "tarball" }
  ],
  "reasoning": "plain-English summary",
  "recommended_action": "what the developer should do",
  "decided_by": "rule | agent"
}
```

## Degradation and safety semantics

- Every external call has a timeout and one retry with backoff. On failure the tool returns a Signal with `error` set.
- The agent proceeds with partial evidence. Missing signals lower confidence. "Insufficient evidence" is a valid FLAG, never a crash.
- The loop has a hard max-iteration cap to bound cost and prevent runaway.
- Hard rules run before the LLM, so a clearly malicious package is blocked deterministically even if the model layer is degraded.

## Repo structure

```
airlock/
  backend/
    app.py                # FastAPI, endpoints, SSE
    agent/loop.py         # orchestration loop
    agent/prompts.py
    signals/base.py       # Signal dataclass, Ecosystem protocol
    signals/npm.py        # npm implementations of the protocol
    signals/registry.py downloads.py repo.py osv.py scorecard.py typosquat.py
    signals/tarball.py    # fetch + safe extract
    signals/inspect_scripts.py scan_contents.py
    scoring/rules.py      # deterministic hard rules
    scoring/score.py      # signal -> risk rubric
    verdict.py            # schema + builder
    cache.py              # content-addressed cache
    store.py              # SQLite history
    llm.py                # provider abstraction
    config.py
    tests/                # per-tool unit tests, loop integration tests
  bench/
    datasets.py           # loaders for the DataDog set + benign set
    run_eval.py           # precision / recall / F1 / FPR / latency
    baseline_guarddog.py  # reference comparison
  frontend/               # Next.js
  AIRLOCK_BRIEF.md
```

## How we measure success (bench/ is a first-class component)

Ground truth, both free:
- Malicious: DataDog `malicious-software-packages-dataset` on GitHub. Human-vetted malicious packages, updated daily, npm subset. Samples are encrypted zips (password `infected`); never execute them, inspect statically. Note the dataset's own selection-bias caveat (mostly one ruleset) in the writeup.
- Benign: a curated set of the top few hundred popular npm packages, each verified against OSV as not known-malicious. IMPORTANT: include hard negatives on purpose (native-build and telemetry packages like esbuild, sharp, node-sass, cypress, puppeteer) so the false-positive number is honest.

Metrics to compute and report:
- Precision, recall, F1 on the labeled set.
- False-positive rate on the benign set. This is the metric that matters most, because a tool that blocks good packages gets uninstalled. Treat a low FPR as a hard requirement, not a nice-to-have.
- False-negative rate.
- Latency per investigation, median and p95.
- LLM token cost per investigation.
- A confusion matrix.

Honesty guards:
- Baseline against GuardDog (open source) over the same set. The goal is not to beat it, it is to show your numbers are sane and honestly positioned.
- Guard against data leakage: prefer malicious samples discovered after the model's knowledge cutoff, and make sure detection comes from signals, not from the model recognizing a known-bad name. The deterministic layers must carry detection.
- Keep a held-out test set of recent malicious packages not in DataDog. Do not tune rules on the three demo packages.

## Testing strategy

- Unit test every tool with mocked HTTP. Deterministic, offline.
- Integration test the loop with recorded fixtures (cassette style) so it runs offline and stable.
- The eval harness is separate from tests and runs against the real datasets.
- Use test-first development. The tools are pure functions with predictable input and output, so test-first is a natural fit.

## Build sequence (one step at a time, confirm before each)

Measurement comes early, on purpose, so you tune against real numbers before any UI exists.

1. Backend skeleton. FastAPI `/health`. The `Signal` contract and `Ecosystem` protocol. One tool, `registry`, written test-first. Content-addressed cache. A bare loop given only that tool returns a stub verdict. Prove one real npm package flows end to end in the terminal.
2. Remaining metadata tools: downloads, repo, osv, scorecard, typosquat. Each test-first.
3. Behavioral tools: fetch_tarball with safe extraction, inspect_install_scripts, scan_contents. Test against one clean fixture and one malicious fixture from the DataDog set.
4. Scoring and rules layer. Deterministic risk rubric plus hard-rule verdicts. You now have a reproducible classifier with no LLM in the decision path.
5. Measurement. Build bench/. Load the DataDog npm subset and the benign top-N. Compute precision, recall, F1, FPR, latency. Establish baseline numbers and tune the rules against them. This is the success milestone.
6. Reasoning layer. The agent chooses tool order and branches (the agentic part), adjudicates the gray zone, and writes explanations, at low temperature, without overriding hard rules. Re-run the eval and confirm no regression.
7. Live trace. Stream every step over SSE.
8. Frontend. Next.js dashboard: input, live trace, verdict card.
9. History and polish. SQLite storage, history list, wire the three staged demo packages.

## Working rules

- Build one step at a time and confirm before the next. Never scaffold the whole app at once.
- Keep the three layers separate at all times. Signals and rules stay deterministic. The model never makes the block decision on unambiguous cases.
- Never execute package code or install scripts. Static inspection only.

## Scope guardrails (do not build these)

- No PyPI yet. npm only. Keep the abstraction, skip the second implementation.
- No real npm-install hooking. For the demo, the developer gives Airlock a package name, or a thin CLI wrapper investigates then installs if safe. Real interception is out of scope.
- No MCP server or skill vetting. Future extension, mention in the pitch, do not build.
- No accounts, auth, payments, or deployment infra until the core works and the eval passes.
- Never execute package code or install scripts. Static inspection only.

## Demo plan

Three staged packages covering all paths:
- A typosquat one character off a popular package.
- A crafted package with a malicious postinstall that makes a network call (or a real sample from the DataDog set). Shows BLOCK.
- A clean popular package. Shows ALLOW clearing fast.

Money-shot: try to install the malicious one, watch Airlock investigate across sources, open the install script, catch the payload, and block it with a plain reason. Then install the clean one and watch it clear. Close the pitch with the bench numbers.
