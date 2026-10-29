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

## In Progress
- Completed T-005, ready for T-006

## Next (in order)
1. T-006: Crypto hooks — Mac, MessageDigest, KeyGenerator
2. T-007: Config-driven hook toggling end-to-end
3. T-008: (Stretch) Native crypto hooks via JNI

## Decisions Made and Why
- Created `docs/EVENT_SCHEMA.md` documenting JSONL event envelope, field formats, and baseline argument schemas (PCR-002).
- Implemented `hooks/crypto.js` intercepting `javax.crypto.Cipher` (`getInstance`, `init`, `update`, `doFinal`) extracting transformation, opmode, SecretKeySpec keys, IV parameter specs, and input/output hex previews.
- Authored `core/hook_loader.py` with dynamic `var CONFIG` injection into Frida JavaScript scripts.
- Wired script injection into `Session.start()` with safe error capture.

## Known Issues and UNVERIFIED
- Testing against running Android apps requires connected device with active `frida-server`.

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach <pkg>`

## Key Files
- `hooks/crypto.js`
- `core/hook_loader.py`
- `docs/EVENT_SCHEMA.md`
- `core/session.py`
- `tests/test_hook_loader.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-004b): implement live console summary and reporter
- Working tree: T-005 changes staged/ready
