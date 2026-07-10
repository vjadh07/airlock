# Sargeant Air character art

Drop your Procreate exports here and the companion picks them up automatically.
No code changes needed. Until a file exists, the placeholder SVG shows instead.

Expected files (transparent PNG, same square canvas and same character position
in each, bust-to-waist so gestures are visible):

- `air-idle.png`    relaxed, waiting (the greeting pose)
- `air-working.png` focused, investigating
- `air-alert.png`   worried, "wait a second" (a bad finding just came in)
- `air-allow.png`   happy / salute (clean package)
- `air-flag.png`    cautious (worth a human look)
- `air-block.png`   stern / stop hand (malware, do not install)

Minimum to feel alive: `air-idle.png`, `air-working.png`, `air-alert.png`.
Send just `air-idle.png` first and it will show up right away; the rest can
follow. Missing poses fall back to `air-idle.png`, and if no art is present at
all the placeholder SVG is used.

The menu-bar icon (`tray.png`, a small emblem) goes in `desktop/assets/`.
