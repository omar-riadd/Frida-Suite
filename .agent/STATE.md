# Project State (updated: 2026-10-30 00:41:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-005: Load screen)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- Authorization gate & PCR-006 timestamp normalization | 03d49eb
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components | 4056cbe
- U-003: Event schema and fixtures (src/lib/schema.ts, scripts/gen-fixtures.ts, fixtures/*.jsonl) | a7f3f05
- U-004: Streaming JSONL parser in a Web Worker (src/lib/parse.ts, parse.worker.ts)

## In progress
- None (U-004 fully verified and committed; ready to start U-005).

## Next (in order)
1. U-005: Load screen (drop, pick, sample, progress bar, error banner)
2. U-006: Session store and stats derivation (contract tests with expected-summary.json)
3. U-007: Overview screen (metadata, stat cards, algorithms, tamper checks, notes)
4. U-008: Virtualized timeline (useVirtualizer, role=listbox, local timestamp format)

## Decisions made (and why)
- Incremental streaming parser in `src/lib/parse.ts` separates stream reading from line validation, allowing direct pure testing of chunk boundaries and fatal conditions without needing a browser worker thread.
- Worker in `src/workers/parse.worker.ts` enforces 200MB soft confirmation, checks binary NUL bytes on first chunk, emits throttled progress (~5%), and performs final stable timestamp sort.
- Unparseable timestamps sort last (`Infinity`) and emit a non-fatal `ParseError` recording the line number rather than discarding the event or crashing.
- Preserved 1-indexed file line numbers as the event `id` to ensure exact correlation with line error banners.

## Known issues / blockers / UNVERIFIED
- Color contrast ratios marked UNVERIFIED until automated axe-core audit in U-011 (designed to meet WCAG 2.2 AA).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in 0.37s)
- Viewer fixtures: `cd viewer && npm run fixtures` (generates 5 fixtures)
- Viewer lint: `cd viewer && npm run lint` (0 errors)
- Viewer typecheck: `cd viewer && npm run typecheck` (0 errors)
- Viewer tests: `cd viewer && npm run test -- --run` (65 unit tests pass in 174ms)
- Viewer build: `cd viewer && npm run build` (built in 159ms)

## Key files
- `viewer/src/lib/parse.ts`: Streaming parser, line validator, fatal checks, and stable timestamp sorter
- `viewer/src/workers/parse.worker.ts`: Web Worker for non-blocking stream parsing and progress reporting
- `viewer/tests/unit/parse.test.ts`: 17 unit tests covering line parsing, error lines, chunk boundaries, and stream fatal checks
- `viewer/src/lib/schema.ts`: Canonical Zod schemas for envelope and hook argument definitions
- `viewer/fixtures/`: Committed test fixture logs (`small`, `malformed`, `unknown-hook`, `flutter`, `old-format`)
- `docs/EVENT_SCHEMA.md`: Canonical event schema and argument definitions

## Git
- Branch: main
- Last commit: a7f3f05 feat(U-003): implement Zod event schema, hookArgs registry, and fixture generator
- Working tree: clean
