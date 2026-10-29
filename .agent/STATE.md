# Project State (updated: 2026-10-30 00:09:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan files
- `plan.md` | Status: All MVP Tasks Complete (Phases 1 - 4).
- `ui-plan.md` | Status: Phase 5 (Web Log Viewer) in progress.

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001: Scaffold viewer project with Vite, React, Tailwind, and Vitest

## In progress
- U-002: Design tokens and base components

## Next (in order)
1. U-002: Tokens + base components
2. U-003: Schema + fixtures
3. U-004: Worker parser
4. U-005: Load screen
5. U-006: Store + stats

## Decisions made (and why)
- Used ESLint 10 with core `no-restricted-syntax` rule (`JSXAttribute[name.name="dangerouslySetInnerHTML"]`) and `no-eval` to ban raw HTML rendering without extra incompatible plugin dependencies.
- Vite 8 paired with Tailwind v4 `@tailwindcss/vite` and Vitest 3.2.7.
- Pinned exact versions in `viewer/package.json` with zero `^` or `~`.
- Cleaned corrupted `@rolldown/binding-linux-x64-gnu` download to restore full 21MB binary, resolving initial bus error on Linux x64.

## Known issues / blockers / UNVERIFIED
- None. Backend tests pass (76/76), and viewer lint, typecheck, vitest, and build all exit 0.

## How to run / test
- Backend tests: `.venv/bin/pytest`
- Viewer lint: `cd viewer && npm run lint`
- Viewer typecheck: `cd viewer && npm run typecheck`
- Viewer tests: `cd viewer && npm run test`
- Viewer build: `cd viewer && npm run build`

## Key files
- `viewer/package.json`: Pinned dependencies and viewer scripts
- `viewer/vite.config.ts`: Vite 8 configuration with React and Tailwind v4 plugins
- `viewer/eslint.config.js`: ESLint flat config with security restrictions
- `viewer/src/App.tsx`: Base application entry rendering heading
- `viewer/src/styles/index.css`: Tailwind v4 import and base dark styles
- `README.md`: Complete toolkit documentation

## Git
- Branch: main
- Last commit: d05b7ee docs: update project state
- Working tree: clean
