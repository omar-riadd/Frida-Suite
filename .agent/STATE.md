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

## In Progress
- Completed T-004a, ready for T-004b

## Next (in order)
1. T-004b: Live console summary
2. T-005: Crypto hook — Cipher & docs/EVENT_SCHEMA.md
3. T-006: Crypto hooks — Mac, MessageDigest, KeyGenerator

## Decisions Made and Why
- Implemented framework detection heuristics in `core/framework_detect.py` (`detect_framework_from_modules`) scanning for indicators of Flutter (`libflutter.so`), React Native (`libreactnativejni.so`, `libhermes.so`), Xamarin (`libmonodroid.so`), and Dalvik/ART (`libart.so`).
- Integrated framework detection into `Session.start()` so `framework` field in `session.start` contains the detected runtime (PCR-003).
- Implemented non-Dalvik warning and tool notice (`session.note` with code `non_dalvik_framework`, PCR-010) informing users that Java-based hooks will not fire.

## Known Issues and UNVERIFIED
- Detection is best-effort based on loaded shared libraries and bundle signatures.

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach <package>`

## Key Files
- `core/framework_detect.py`
- `core/session.py`
- `core/logger.py`
- `tests/test_framework_detect.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-004): implement session manager and JSONL logger
- Working tree: T-004a changes staged/ready
