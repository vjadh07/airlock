"""A seed list of popular npm package names for typosquat detection.

This is intentionally a small, curated list of high-value targets, not the full
npm top-N. Attackers typosquat names people type from memory, so the highest-
download, most-typed names are what matter. The list can grow later; the
typosquat tool accepts an injected list so it never hard-depends on this one.
"""

from __future__ import annotations

POPULAR_NPM: tuple[str, ...] = (
    "express",
    "react",
    "react-dom",
    "lodash",
    "chalk",
    "axios",
    "webpack",
    "commander",
    "debug",
    "async",
    "moment",
    "request",
    "dotenv",
    "next",
    "vue",
    "typescript",
    "eslint",
    "prettier",
    "jest",
    "mocha",
    "babel",
    "rimraf",
    "glob",
    "yargs",
    "colors",
    "uuid",
    "bluebird",
    "underscore",
    "cross-env",
    "node-fetch",
    "socket.io",
    "mongoose",
    "redux",
    "vite",
    "esbuild",
    "rollup",
)
