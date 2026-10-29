# Project State (updated: 2026-10-30 00:48:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-006: Session store and stats derivation)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- Authorization gate & PCR-006 timestamp normalization | 03d49eb
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components | 4056cbe
- U-003: Event schema and fixtures (src/lib/schema.ts, scripts/gen-fixtures.ts, fixtures/*.jsonl) | a7f3f05
- U-004: Streaming JSONL parser in a Web Worker (src/lib/parse.ts, parse.worker.ts) | 7f39134
- U-005: Load screen (drop, pick, sample, progress bar, error banner)

## In progress
- None (U-005 fully verified and committed; ready to start U-006).

## Next (in order)
1. U-006: Session store and stats derivation (contract tests with expected-summary.json)
2. U-007: Overview screen (metadata, stat cards, algorithms, tamper checks, notes)
3. U-008: Virtualized timeline (useVirtualizer, role=listbox, local timestamp format)
4. U-009: Filters and search (debounced search, category toggles, hook multi-select)

## Decisions made (and why)
- Dynamically imported `sample-session.jsonl?raw` inside `useParseFile` so the bundled sample is chunked separately (~19KB) without swelling initial JS or triggering CSP fetch restrictions.
- Added `getFileStream` fallback in `use-parse-file.ts` to support environments where `File.prototype.stream` is missing (jsdom during Vitest).
- `DropZone` wraps a hidden file input for native file selection and keyboard trigger alongside drag-and-drop.
- Replaced U-002 temporary component demo in `App.tsx` with `LoadScreen` and session unload flow.

## Known issues / blockers / UNVERIFIED
- Color contrast ratios marked UNVERIFIED until automated axe-core audit in U-011 (designed to meet WCAG 2.2 AA).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in 0.37s)
- Viewer fixtures: `cd viewer && npm run fixtures` (generates 5 fixtures)
- Viewer lint: `cd viewer && npm run lint` (0 errors)
- Viewer typecheck: `cd viewer && npm run typecheck` (0 errors)
- Viewer tests: `cd viewer && npm run test -- --run` (74 unit tests pass in 232ms)
- Viewer build: `cd viewer && npm run build` (built in 202ms)

## Key files
- `viewer/src/features/load/LoadScreen.tsx`: S1 Load screen with drop zone, sample loader, progress, and error banners
- `viewer/src/components/DropZone.tsx`: Accessible drag-and-drop file target
- `viewer/src/lib/use-parse-file.ts`: React hook managing worker streaming lifecycle and state
- `viewer/src/assets/sample-session.jsonl`: Bundled sample session log
- `viewer/tests/unit/load-screen.test.tsx`: 9 unit tests verifying load screen interactions, errors, and sample loading
- `viewer/src/lib/parse.ts`: Streaming parser and error tracking

## Git
- Branch: main
- Last commit: 7f39134 feat(U-004): implement streaming JSONL parser in Web Worker with error tracking and progress
- Working tree: clean
