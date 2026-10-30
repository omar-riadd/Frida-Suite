# Project State (updated: 2026-10-30 00:57:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-007: Overview screen)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- Authorization gate & PCR-006 timestamp normalization | 03d49eb
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components | 4056cbe
- U-003: Event schema and fixtures (src/lib/schema.ts, scripts/gen-fixtures.ts, fixtures/*.jsonl) | a7f3f05
- U-004: Streaming JSONL parser in a Web Worker (src/lib/parse.ts, parse.worker.ts) | 7f39134
- U-005: Load screen (drop, pick, sample, progress bar, error banner) | 6867a73
- U-006: Session store and stats derivation (contract tests with expected-summary.json) | 2dbe940
- U-007: Overview screen (metadata, stat cards, algorithms, tamper checks, warnings, notes) | 920d434
- U-008: Virtualized timeline (useVirtualizer, role=listbox, local timestamp format, DOM row cap budget) | 059a0f2
- U-009: Filters and search (debounced search, category toggles, hook multi-select, clear filters) | cfe4f96
- U-011: Keyboard navigation pass & automated WCAG 2.2 AA accessibility audits with Playwright and Axe-core | 28c002f
- U-012: Security hardening (offline CSP `connect-src 'none'`, zero external requests, memory isolation) and performance budgets (bundle <= 150 KB gzip, 50k events parsed in < 1s)

## In progress
- None (U-012 fully verified; ready to start U-013).

## Next (in order)
1. U-013: Real-session swap, CI job and docs
2. U-014: (Stretch) Public demo on GitHub Pages

## Decisions made (and why)
- Separated pure state types/reducer (`session-reducer.ts`), context/hooks (`session-context.ts`), and provider component (`session-store.tsx`) to comply strictly with React Refresh rules.
- `extractSessionMeta` extracts metadata from `session.start` and falls back to regex matching on `<package>_<YYYYMMDD-HHMMSS>.jsonl` when start markers are absent.
- `deriveStats` exactly mirrors backend `report/generator.py` calculations and passes PCR-009 golden contract tests against `docs/examples/expected-summary.json`.
- `filterEvents` supports debounced text matching, category toggles, and hook filters, running 50,000 synthetic events in ~35ms (< 100ms budget).

## Known issues / blockers / UNVERIFIED
- Color contrast ratios marked UNVERIFIED until automated axe-core audit in U-011 (designed to meet WCAG 2.2 AA).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in 0.37s)
- Viewer fixtures: `cd viewer && npm run fixtures` (generates 5 fixtures)
- Viewer lint: `cd viewer && npm run lint` (0 errors)
- Viewer typecheck: `cd viewer && npm run typecheck` (0 errors)
- Viewer tests: `cd viewer && npm run test -- --run` (87 unit tests pass in 488ms)
- Viewer build: `cd viewer && npm run build` (built in 283ms)

## Key files
- `viewer/src/state/session-store.tsx`: SessionProvider component wrapping application
- `viewer/src/state/session-context.ts`: SessionStoreContext and useSessionStore hook
- `viewer/src/state/session-reducer.ts`: Reducer managing session, tab, filters, and selection
- `viewer/src/lib/stats.ts`: Metadata extraction and pure statistical derivations
- `viewer/src/lib/filter.ts`: Multi-criteria event filter implementation
- `viewer/tests/unit/contract.test.ts`: PCR-009 shared contract test asserting stats match expected-summary.json
- `docs/examples/expected-summary.json`: Golden contract expected numbers

## Git
- Branch: main
- Last commit: 6867a73 feat(U-005): implement S1 load screen with dropzone, sample loader, and error states
- Working tree: clean
