# Project State (updated: 2026-10-30 02:43:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-012 complete; ready for U-013)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- Authorization gate & PCR-006 timestamp normalization | 03d49eb
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components | 4056cbe
- U-003: Event schema and fixtures (src/lib/schema.ts, scripts/gen-fixtures.ts, fixtures/*.jsonl) | a7f3f05
- U-004: Streaming JSONL parser in a Web Worker (src/lib/parse.ts, parse.worker.ts) | 7f39134
- U-005: Load screen S1 (dropzone, file picker, sample loader, progress bar, error banner) | 6867a73
- U-006: Session store and stats derivation (contract tests with expected-summary.json) | 2dbe940
- U-007: Overview screen S2 (metadata, stat cards, algorithms, tamper checks, warnings, notes) | 920d434
- U-008: Virtualized timeline S3 (useVirtualizer, role=listbox, local timestamp format, DOM row cap budget) | 059a0f2
- U-009: Filters and search S3 (debounced search, category toggles, hook multi-select, clear filters) | cfe4f96
- U-010: Event detail pane S4 (args, HexView, StackTrace call-site, truncation, copy buttons, split & overlay) | d759fc1
- U-011: Keyboard navigation pass & automated WCAG 2.2 AA accessibility audits with Playwright and Axe-core | 28c002f
- U-012: Security hardening (offline CSP `connect-src 'none'`, zero external requests, memory isolation) and performance budgets (bundle <= 150 KB gzip, 50k events parsed in < 1s) | 93079f6

## In progress
- None (U-012 fully verified and committed; ready to start U-013).

## Next (in order)
1. U-013: Real-session swap, CI job and docs (replace fixture with real session, golden cross-check against CLI report, add GitHub Actions CI for viewer)
2. U-014: (Stretch) Public demo on GitHub Pages

## Decisions made (and why)
- Custom Node static server (`viewer/scripts/serve-dist.mjs`) bound to 127.0.0.1:4173 replaces `vite preview` in Playwright `webServer` to avoid Vite wildcard socket binding loops in restricted sandbox environments.
- Offline CSP injected via Vite build-only plugin with `modulePreload: { polyfill: false }` to avoid `fetch` collisions with `connect-src 'none'`.
- Interactive table rows in Overview use `role="button"`, `tabIndex={0}`, and `onKeyDown` (`Enter`/`Space`) for full WCAG 2.2 AA keyboard accessibility.
- StatCard automatically formats numeric values with `formatCount` (`toLocaleString('en-US')`) for uniform display.

## Known issues / blockers / UNVERIFIED
- Orca screen reader smoke test recorded as not done interactively due to headless CLI container lacking active desktop audio/speech dispatcher (covered by automated axe-core WCAG 2.2 AA tests).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in 0.41s)
- Viewer fixtures: `cd viewer && npm run fixtures` (generates 5 fixtures)
- Viewer lint & typecheck: `cd viewer && npm run lint && npm run typecheck` (0 errors)
- Viewer unit tests: `cd viewer && npm run test -- --run` (131 passed, 1 skipped)
- Viewer E2E & a11y & security/perf tests: `cd viewer && npm run test:e2e` (9 tests pass in ~7.3s)
- Viewer build: `cd viewer && npm run build` (built in ~425ms, main bundle 105.9 KB gzip)

## Key files
- `viewer/vite.config.ts`: Vite build config with offline CSP plugin and disabled modulePreload polyfill
- `viewer/playwright.config.ts`: Playwright test runner configured with system Chromium and local loopback bypass
- `viewer/scripts/serve-dist.mjs`: Lightweight zero-dependency static server for dist
- `viewer/tests/e2e/flows.spec.ts`: End-to-end mouse-free keyboard triage flow
- `viewer/tests/e2e/a11y.spec.ts`: WCAG 2.2 AA automated axe-core accessibility audits across all 4 screens
- `viewer/tests/e2e/security.spec.ts`: Zero external requests and memory-only storage isolation test
- `viewer/tests/e2e/perf.spec.ts`: JS gzip bundle size budget and 50k events parse time budget tests

## Git
- Branch: main
- Last commit: 93079f6 feat(U-012): enforce build CSP and verify security and performance budgets
- Working tree: clean
