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

## In Progress
- Completed T-002, ready for T-003

## Next (in order)
1. T-003: Config loader
2. T-004: Session manager and JSONL logger
3. T-004a: Pre-flight framework detection

## Decisions Made and Why
- Implemented Click command group `frida-suite` with stub subcommands: `attach`, `spawn`, `report`, `list-hooks`.
- Added unit tests in `tests/test_cli.py` using `CliRunner` validating help output and subcommands.
- Configured a bash wrapper for `.venv/bin/pytest` to handle directory paths with spaces.

## Known Issues and UNVERIFIED
- None.

## How to Run and Test
- Run CLI: `.venv/bin/frida-suite --help`
- Run tests: `.venv/bin/pytest`

## Key Files
- `cli/main.py`
- `tests/test_cli.py`
- `pyproject.toml`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: chore(T-001): initialize repo and project skeleton
- Working tree: T-002 changes staged/ready
