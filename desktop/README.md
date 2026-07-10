# Sargeant Air (desktop companion)

Sargeant Air lives in your menu bar. Press the hotkey and he floats on top of
whatever you are doing, vets an npm package, and tells you whether to install it.
He never runs the package code, he only inspects it. The BLOCK / FLAG / ALLOW
call is made by Airlock's rules, not by a model. He just narrates it.

## What this is

A thin Electron shell. All the real work (the agentic investigation and the
character UI) lives in the Python backend at `../backend`. This app just spawns
the backend, floats the backend's `/overlay` page as a transparent always-on-top
window, and wires the global hotkey and the tray.

## Prerequisites

- Node.js 18+ (for Electron)
- The backend deps installed once: `cd ../backend && uv sync`
- `uv` on your PATH (this app launches the backend with it)

## Run it (dev)

```
cd desktop
npm install       # first time only, downloads Electron
npm start
```

On launch it starts the backend on port 8137 if it is not already running, then
Sargeant Air appears in the top-right.

## Use it

- **Summon / dismiss:** `Cmd+Shift+A` (or click the shield in the menu bar)
- **Move him:** drag the title bar
- **Hide:** `Esc`, the `-` button, or the hotkey again
- **Quit:** the `x` button, or the tray menu

Type a package and version (e.g. `left-pad` / `1.3.0`) and watch him work.

## Notes / next steps

- The global hotkey uses Electron's `globalShortcut` (Carbon hotkeys on macOS),
  so it does not need Accessibility permission.
- Dev mode only for now (`npm start`). Packaging into a signed `.app` with
  `electron-builder`, and reading the package under your cursor / clipboard on
  summon, are the next steps.
