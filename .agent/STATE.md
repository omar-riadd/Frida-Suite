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

## In Progress
- Completed T-004, ready for T-004a

## Next (in order)
1. T-004a: Pre-flight framework detection
2. T-004b: Live console summary
3. T-005: Crypto hook — Cipher & docs/EVENT_SCHEMA.md

## Decisions Made and Why
- Implemented `JSONLLogger` in `core/logger.py` with immediate flushing, lazy file open, rate-limiting (`session.suppressed`), value truncation (`truncated: [...]`), and lifecycle events (`session.start`/`session.end`).
- Followed PCR-001 (`schema_version: 1`), PCR-003 (`session.start`/`session.end`), PCR-004 (`session.suppressed`), PCR-005 (`truncated`), and PCR-006 (ISO 8601 UTC with ms precision).
- Implemented `Session` in `core/session.py` with device disambiguation, clean SIGINT handling, and safe error messages on missing targets/devices.

## Known Issues and UNVERIFIED
- Live device attachment requires active `frida-server` on Android target (verified with mocked/simulated device tests and error paths).

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach com.example.test`

## Key Files
- `core/logger.py`
- `core/session.py`
- `cli/main.py`
- `tests/test_logger.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-003): implement config loader and list-hooks command
- Working tree: T-004 changes staged/ready
