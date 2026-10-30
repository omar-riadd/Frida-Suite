# Project State (updated: 2026-10-30 02:53:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md | Current phase: Phase 5 (U-013 complete; ready for U-014)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- Authorization gate & PCR-006 timestamp normalization | 03d49eb
- U-001 through U-012: Full UI viewer MVP (scaffold, design tokens, Zod schema, worker parser, S1-S4 screens, virtualized timeline, filters, a11y WCAG 2.2 AA, offline CSP `connect-src 'none'`, and perf budgets) | 10e1ef4..93079f6
- U-013: Real-session swap, sanitization guard test, GitHub Actions CI workflow, and viewer documentation

## In progress
- None (U-013 verified; ready for U-014 stretch).

## Next (in order)
1. U-014: (Stretch) Public demo on GitHub Pages

## Decisions made (and why)
- Synthetic pattern validation in `real-sessions.test.ts` acts as an automated security sanitization guard against leaking unsanitized session keys.
- Multi-job CI workflow (`.github/workflows/ci.yml`) runs both Python backend (pytest) and Vite/React viewer (lint, typecheck, vitest, build) on push and pull requests to `main`.
- Custom Node static server (`viewer/scripts/serve-dist.mjs`) bound to 127.0.0.1:4173 replaces `vite preview` in Playwright `webServer` to avoid Vite wildcard socket binding loops in restricted sandbox environments.

## Known issues / blockers / UNVERIFIED
- Orca screen reader smoke test recorded as not done interactively due to headless CLI container lacking active desktop audio/speech dispatcher (covered by automated axe-core WCAG 2.2 AA tests).

## How to run / test
- Backend tests: `.venv/bin/pytest` (78 tests pass in ~0.4s)
- Viewer lint, typecheck, unit tests, and build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (136 unit tests pass, 2 skipped)
- Viewer E2E & a11y & security/perf tests: `cd viewer && npm run test:e2e` (9 tests pass in ~7.1s)

## Key files
- `.github/workflows/ci.yml`: GitHub Actions workflow with backend and viewer validation jobs
- `viewer/src/assets/sample-session.jsonl`: Bundled sanitized lab session log (<= 300 events)
- `viewer/tests/unit/real-sessions.test.ts`: Automated sanitization guard test and dynamic fixtures/real runner
- `viewer/README.md`: Comprehensive viewer documentation, local preview guide, and offline security model
- `README.md`: Project documentation with Web Log Viewer quickstart and verification instructions

## Git
- Branch: main
- Last commit: eeadac4 feat(U-013): sanitize sample session, add CI workflow and documentation
- Working tree: clean
