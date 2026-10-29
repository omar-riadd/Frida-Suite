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

## In Progress
- Completed T-003, ready for T-004

## Next (in order)
1. T-004: Session manager and JSONL logger
2. T-004a: Pre-flight framework detection
3. T-004b: Live console summary

## Decisions Made and Why
- Implemented YAML schema validation in `core/config.py` rejecting unknown sections, categories, hooks, or non-boolean/non-positive values.
- Mapped hook metadata descriptions and exposed `Config.list_hooks()`, `get_enabled_hooks()`, and `is_hook_enabled()`.
- Connected `frida-suite list-hooks` to formatted table output with clean error handling on invalid configs.

## Known Issues and UNVERIFIED
- None.

## How to Run and Test
- Run CLI: `.venv/bin/frida-suite list-hooks`
- Run tests: `.venv/bin/pytest`

## Key Files
- `core/config.py`
- `config/default.yaml`
- `cli/main.py`
- `tests/test_config.py`
- `tests/test_cli.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-002): create CLI skeleton with click
- Working tree: T-003 changes staged/ready
