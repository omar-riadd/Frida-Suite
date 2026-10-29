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

## In Progress
- Completed T-007, ready for T-008 (stretch) or Phase 3

## Next (in order)
1. T-008: (Stretch) Native crypto hooks via JNI
2. T-009: Anti-tamper hooks — root and debugger detection
3. T-010: Anti-tamper hooks — SSL pinning detection

## Decisions Made and Why
- Implemented end-to-end hook toggling with `var CONFIG` injection from Python into Frida script runtime.
- Wrapped each hook category and individual hook installation in `isHookEnabled()` guard checks in JavaScript.
- Verified in Node.js test environment that disabled hooks (`cipher: false`, `digest: false`) are never hooked in the runtime, while enabled hooks (`mac: true`, `keygen: true`) are hooked.
- If all hooks in a category are disabled, script loading is skipped entirely.

## Known Issues and UNVERIFIED
- None.

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach <pkg> -c config/default.yaml`

## Key Files
- `hooks/crypto.js`
- `core/hook_loader.py`
- `core/session.py`
- `tests/test_hook_toggling.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-006): implement Mac, MessageDigest, and KeyGenerator crypto hooks
- Working tree: T-007 changes staged/ready
