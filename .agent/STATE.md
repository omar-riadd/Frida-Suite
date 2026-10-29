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

## In Progress
- Completed Phase 1 (Foundation); ready for Phase 2: T-005

## Next (in order)
1. T-005: Crypto hook — Cipher & docs/EVENT_SCHEMA.md
2. T-006: Crypto hooks — Mac, MessageDigest, KeyGenerator
3. T-007: Config-driven hook toggling end-to-end

## Decisions Made and Why
- Implemented `ConsoleReporter` in `core/console_reporter.py` providing human-readable live lines (`[crypto]`, `[tamper]`, `[session]`).
- Added configurable periodic progress tally (default every 20 events) and a structured final summary table printed on session stop or SIGINT.
- Connected `ConsoleReporter` to `Session.on_message` and lifecycle start/stop events.

## Known Issues and UNVERIFIED
- None.

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite list-hooks` or `.venv/bin/frida-suite attach <pkg>`

## Key Files
- `core/console_reporter.py`
- `core/session.py`
- `core/logger.py`
- `core/config.py`
- `tests/test_console_reporter.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: 4fb2f76 feat(T-004b): implement live console summary and reporter
- Working tree: clean
