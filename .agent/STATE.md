# Project State (updated: 2026-10-30 00:15:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan files
- `plan.md` | Status: All MVP Tasks Complete (Phases 1 - 4).
- `ui-plan.md` | Status: Phase 5 (Web Log Viewer) in progress.

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest | 10e1ef4
- U-002: Design tokens and base components (Button, Badge, Panel, EmptyState, ErrorBanner, ProgressBar, Icon)

## In progress
- U-003: Event schema and fixtures

## Next (in order)
1. U-003: Schema + fixtures
2. U-004: Worker parser
3. U-005: Load screen
4. U-006: Store + stats
5. U-007: Overview screen

## Decisions made (and why)
- Implemented design tokens directly in Tailwind v4 `@theme` in `viewer/src/styles/index.css`.
- Built base components with strict types (e.g. `Button` enforces mandatory `aria-label` when variant is `icon-only`).
- Created dedicated `viewer/vitest.config.ts` with `environment: 'jsdom'` to keep `viewer/vite.config.ts` pure for Vite 8 / Rolldown bundling and avoid type export collision.
- Temporary demo section in `viewer/src/App.tsx` showcases all base components and keyboard focus behavior.

## Known issues / blockers / UNVERIFIED
- Color contrast ratios marked UNVERIFIED until full automated axe-core audit in U-011 (designed to meet WCAG 2.2 AA).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 passed)
- Viewer lint: `cd viewer && npm run lint`
- Viewer typecheck: `cd viewer && npm run typecheck`
- Viewer tests: `cd viewer && npm run test -- --run` (30 tests pass)
- Viewer build: `cd viewer && npm run build`

## Key files
- `viewer/src/styles/index.css`: Tailwind v4 `@theme` design tokens and global styles
- `viewer/src/components/Icon.tsx`: 8 inline SVGs without external icon dependencies
- `viewer/src/components/Button.tsx`: Accessible button with primary, ghost, and icon-only variants
- `viewer/src/components/Badge.tsx`: Badges for crypto, tamper, session, other, warning, danger
- `viewer/src/components/Panel.tsx`: Surface containers (default and warning variants)
- `viewer/src/components/ProgressBar.tsx`: Accessible determinate progress bar
- `viewer/src/components/ErrorBanner.tsx`: Fatal/partial error banners with line listing and dismiss
- `viewer/src/components/EmptyState.tsx`: Accessible empty state views
- `viewer/tests/unit/components.test.tsx`: 30 unit tests covering all components and variants

## Git
- Branch: main
- Last commit: 03d49eb feat(cli, logger): add --i-have-authorization gate and strict PCR-006 timestamp normalization
- Working tree: clean
