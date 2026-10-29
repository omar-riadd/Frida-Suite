# Project State (updated: 2026-10-30 00:36:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-004: Streaming JSONL parser in a Web Worker)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- Authorization gate & PCR-006 timestamp normalization | 03d49eb
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components | 4056cbe
- U-003: Event schema and fixtures (src/lib/schema.ts, scripts/gen-fixtures.ts, fixtures/*.jsonl)

## In progress
- None (U-003 fully verified and committed; ready to start U-004).

## Next (in order)
1. U-004: Streaming JSONL parser in a Web Worker (src/lib/parse.ts, parse.worker.ts)
2. U-005: Load screen (drop, pick, sample, progress bar, error banner)
3. U-006: Session store and stats derivation (contract tests with expected-summary.json)
4. U-007: Overview screen (metadata, stat cards, algorithms, tamper checks, notes)

## Decisions made (and why)
- Zod `EventEnvelopeSchema` is configured with `.passthrough()` for forward-compatibility while `hookArgs` registry and `parseArgs` strictly validate known hook payloads.
- Fixture generator runs natively in Node 24 with `node --experimental-strip-types` to avoid unnecessary dev dependencies like tsx.
- Committed `small.jsonl`, `malformed.jsonl`, `unknown-hook.jsonl`, `flutter.jsonl`, and `old-format.jsonl` with explicit `.gitignore` exception rules while `large.jsonl` remains gitignored.
- Implemented design tokens directly in Tailwind v4 `@theme` in `viewer/src/styles/index.css`.
- Dedicated `viewer/vitest.config.ts` with `environment: 'jsdom'` keeps `viewer/vite.config.ts` pure for Vite 8 / Rolldown bundling.

## Known issues / blockers / UNVERIFIED
- Color contrast ratios marked UNVERIFIED until automated axe-core audit in U-011 (designed to meet WCAG 2.2 AA).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in 0.37s)
- Viewer fixtures: `cd viewer && npm run fixtures` (generates 5 fixtures)
- Viewer lint: `cd viewer && npm run lint` (0 errors)
- Viewer typecheck: `cd viewer && npm run typecheck` (0 errors)
- Viewer tests: `cd viewer && npm run test -- --run` (48 unit tests pass in 150ms)
- Viewer build: `cd viewer && npm run build` (built in 170ms)

## Key files
- `viewer/src/lib/schema.ts`: Canonical Zod schemas for envelope and hook argument definitions
- `viewer/scripts/gen-fixtures.ts`: Generator script for committed and on-demand fixtures
- `viewer/fixtures/`: Committed test fixture logs (`small`, `malformed`, `unknown-hook`, `flutter`, `old-format`)
- `viewer/tests/unit/schema.test.ts`: 18 unit tests validating envelope and hook args schemas and fixture integrity
- `viewer/src/styles/index.css`: Tailwind v4 `@theme` design tokens and global styles
- `viewer/src/components/`: Base UI components (Button, Badge, Panel, EmptyState, ErrorBanner, ProgressBar, Icon)
- `docs/EVENT_SCHEMA.md`: Canonical event schema and argument definitions

## Git
- Branch: main
- Last commit: aca758a docs: update project state
- Working tree: clean
