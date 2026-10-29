# Project State (updated: 2026-10-30 00:24:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-003: Event schema and fixtures)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components | 4056cbe
- Authorization gate & PCR-006 timestamp normalization | 03d49eb

## In progress
- None (U-002 fully verified and committed; ready to start U-003).

## Next (in order)
1. U-003: Event schema and fixtures (src/lib/schema.ts, scripts/gen-fixtures.ts, fixtures/*.jsonl)
2. U-004: Streaming JSONL parser in a Web Worker (src/lib/parse.ts, parse.worker.ts)
3. U-005: Load screen (drop, pick, sample, progress bar, error banner)
4. U-006: Session store and stats derivation (contract tests with expected-summary.json)

## Decisions made (and why)
- Implemented design tokens directly in Tailwind v4 `@theme` in `viewer/src/styles/index.css`.
- Built base components with strict types (e.g. `Button` enforces mandatory `aria-label` when variant is `icon-only`).
- Created dedicated `viewer/vitest.config.ts` with `environment: 'jsdom'` to keep `viewer/vite.config.ts` pure for Vite 8 / Rolldown bundling.
- Restrict `dangerouslySetInnerHTML` and `eval` via ESLint 10 native rules without extra incompatible plugins.
- Authorization gate (`SCOPE.md` + `--i-have-authorization`) enforced on CLI attach/spawn commands.

## Known issues / blockers / UNVERIFIED
- Color contrast ratios marked UNVERIFIED until automated axe-core audit in U-011 (designed to meet WCAG 2.2 AA).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in 0.38s)
- Viewer lint: `cd viewer && npm run lint` (0 errors)
- Viewer typecheck: `cd viewer && npm run typecheck` (0 errors)
- Viewer tests: `cd viewer && npm run test -- --run` (30 unit tests pass in 136ms)
- Viewer build: `cd viewer && npm run build` (built in 200ms)

## Key files
- `viewer/src/styles/index.css`: Tailwind v4 `@theme` design tokens and global styles
- `viewer/src/components/`: Base UI components (Button, Badge, Panel, EmptyState, ErrorBanner, ProgressBar, Icon)
- `viewer/tests/unit/components.test.tsx`: 30 unit tests covering all components and variants
- `docs/EVENT_SCHEMA.md`: Canonical event schema and argument definitions
- `docs/examples/session-example.jsonl`: Shared contract fixture log covering all hooks
- `docs/examples/expected-summary.json`: Shared contract expected statistical metrics

## Git
- Branch: main
- Last commit: f60029f docs: update STATE.md for backend verification and authorization gate
- Working tree: clean
