# Airlock

A guardian agent that checks an npm package before it enters your project.

You give it a package name, version, and ecosystem. It looks the package up across
free public sources, downloads and statically inspects the actual package contents,
reasons about whether it is safe, and returns a verdict of ALLOW, FLAG, or BLOCK with
evidence and a plain-English explanation. The whole investigation streams live.

The point: AI coding agents install dependencies without hesitating at a suspicious
name the way a human would. Airlock is the gate a package has to pass through first.
It never runs package code. Static inspection only.

Full plan is in [AIRLOCK_BRIEF.md](AIRLOCK_BRIEF.md).

## Stack

- Backend: Python + FastAPI (agent loop, signals, scoring)
- LLM: Anthropic API, provider-abstracted so Groq can swap in
- Frontend: Next.js dashboard (input, live trace, verdict card)
- Storage: SQLite for history
- Cache: on-disk, keyed by ecosystem + package + version
- Streaming: Server-Sent Events

## The three layers (keep these separate)

1. Signals: deterministic tools that collect raw evidence. Cached and unit-tested.
2. Rules + scoring: deterministic. A rubric maps signals to a risk score, and hard
   rules auto-decide the obvious cases. The evidence decides the block, not the model.
3. Reasoning: the LLM picks which signals to gather next, handles the ambiguous middle,
   and writes the explanation. It never overrides a hard rule.

## Status

Repo set up. Not started yet. First work happens tomorrow.

## Notes before we start (from the planning review)

Four things to get right, in order:

1. False-positive rate is the whole game. Popular packages like esbuild, sharp,
   node-sass, cypress, and puppeteer run postinstall scripts, download binaries, and
   ship minified code. The benign test set must include these on purpose. If Airlock
   clears them with a clean reason, it works. If it blocks them, it is useless.
2. Honest eval. Run GuardDog on the same split for comparison, and keep a held-out set
   of recent malicious packages that are not in the DataDog dataset.
3. Keep the LLM small. It adjudicates gray-area cases and writes explanations that cite
   specific evidence. It does not decide the block.
4. Run all hard-rule signals every time, so the LLM can never skip a signal that would
   have caught something.

## Build sequence

Start at step 1 only. Confirm before moving to the next.

1. Backend skeleton: FastAPI /health, Signal contract, Ecosystem protocol, the registry
   tool written test-first, the cache, and a bare loop that returns a stub verdict for
   one real npm package end to end in the terminal.
2. Remaining metadata tools: downloads, repo, osv, scorecard, typosquat.
3. Behavioral tools: fetch_tarball with safe extract, inspect_install_scripts, scan_contents.
4. Scoring and hard rules. A reproducible classifier with no LLM in the decision path.
5. Measurement. Build the bench, load the datasets, compute precision, recall, F1, FPR,
   latency. Tune the rules against real numbers.
6. Reasoning layer. Re-run the eval and confirm no regression.
7. Live trace over SSE.
8. Next.js dashboard.
9. SQLite history and polish.
