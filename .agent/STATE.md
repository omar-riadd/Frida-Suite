# Project State

## Goal
Build an authorized Android pentesting toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer.

## Plan Files
- `plan.md`
- `ui-plan.md`
- `plan-change-requests.md`

## Done
- T-001: Repo and project skeleton

## In Progress
- Completed T-001, ready for T-002

## Next (in order)
1. T-002: CLI skeleton with click
2. T-003: Config loader
3. T-004: Session manager and JSONL logger

## Decisions Made and Why
- Pinned `frida==17.21.0` and `frida-tools==14.10.4` matching host runtime.
- Specified required `frida-server` version `17.21.0` in `docs/LAB_SETUP.md`.
- Configured `.venv` with `--system-site-packages` so pre-compiled native Frida bindings work cleanly on Python 3.14 / Kali.
- Configured `pyproject.toml` setuptools package discovery for `frida_suite`, `cli`, `core`, and `report`.

## Known Issues and UNVERIFIED
- None.

## How to Run and Test
- Activate environment: `source .venv/bin/activate`
- Run package: `python -c "import frida_suite"` or `frida-suite`
- Run tests: `pytest`

## Key Files
- `pyproject.toml`
- `SCOPE.md`
- `docs/LAB_SETUP.md`
- `config/default.yaml`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: chore(T-001): initialize repo and project skeleton
- Working tree: clean
