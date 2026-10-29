# Project State

## Goal
Build an authorized Android pentesting toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer.

## Plan Files
- `plan.md`
- `ui-plan.md`
- `plan-change-requests.md`

## Done
- T-001: Repo and project skeleton
- T-002: CLI skeleton with click
- T-003: Config loader
- T-004: Session manager and JSONL logger
- T-004a: Pre-flight framework detection
- T-004b: Live console summary
- T-005: Crypto hook — Cipher & docs/EVENT_SCHEMA.md
- T-006: Crypto hooks — Mac, MessageDigest, KeyGenerator
- T-007: Config-driven hook toggling end-to-end
- T-008: (Stretch) Native crypto hooks via JNI
- T-009: Anti-tamper hooks — root and debugger detection

## In Progress
- Completed T-009, ready for T-010 (SSL pinning detection)

## Next (in order)
1. T-010: Anti-tamper hooks — SSL pinning detection
2. T-011: Report generator
3. T-012: Documentation and lab guide

## Decisions Made and Why
- Authored `hooks/antitamper.js` intercepting root checks (`File.exists`, `Runtime.exec`), debugger checks (`Debug.isDebuggerConnected`, `Debug.waitingForDebugger`), and emulator checks (`SystemProperties.get`).
- Emits `session.note` with `code: "hook_unsupported"` per PCR-010 on emulator initialization due to ART static field limitation, falling back to property inspection.
- Intercepted checks are purely observational; original return values are untouched (no bypass per scope).
- Formatted `tamper.*` events in `core/console_reporter.py` with technique and target descriptions.
- Verified in Node.js test environment and pytest suite.

## Known Issues and UNVERIFIED
- Testing against physical/emulator Android targets with live tamper defenses requires a live device with `frida-server` (tested and verified with full unit tests and Node.js mock runtime).

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach <pkg> -c config/default.yaml`

## Key Files
- `hooks/antitamper.js`
- `tests/test_antitamper.py`
- `core/console_reporter.py`
- `docs/EVENT_SCHEMA.md`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-008): implement native crypto hooks via JNI
- Working tree: T-009 changes ready to commit
