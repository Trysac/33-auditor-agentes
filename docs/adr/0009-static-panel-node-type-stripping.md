# ADR 0009 — Static TypeScript panel with no npm dependencies

Date: 2026-11-30 · Status: accepted · Stage: S5

## Context
The ficha asks for a static TypeScript panel. The repo is a public security tool (ADR 0001 keeps
its supply chain small), the PC is short on memory, and `make ci` already runs `node --test
panel/test/` when `panel/package.json` exists. Node 26 is installed; it runs `.ts` files with
erasable syntax directly and exposes `stripTypeScriptTypes` in `node:module`.

## Options
1. Vite or esbuild plus the `typescript` package: full type checking and bundling, but a lockfile of
   dev dependencies to audit and keep pinned.
2. Plain TypeScript with erasable syntax only: tests run with `node --test` on `.ts` files, and a
   15-line `build.mjs` strips types with `node:module` and rewrites `.ts` imports to `.js`.

## Decision
Option 2. `panel/package.json` has no dependencies. Code uses only erasable syntax (no enums,
namespaces or parameter properties); `tsconfig.json` (`erasableSyntaxOnly`, `strict`) is for
editors and for an optional `tsc --noEmit` by a contributor who has TypeScript installed.

## Consequences
- Zero install step, zero third-party code in the panel.
- No type checking in `make ci`: types are documentation, tests carry the behaviour.
- Needs Node >= 23.6 (type stripping on by default); README states the version.
- `stripTypeScriptTypes` is marked experimental in Node; if it changes, the build test fails first.
