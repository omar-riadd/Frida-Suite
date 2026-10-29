# Project State

## Goal
Build an authorized Android pentesting toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer.

## Plan Files
- `plan.md`
- `ui-plan.md`
- `plan-change-requests.md`

## Done
- None (Initial setup)

## In Progress
- Initializing git repository and tracking files

## Next
1. T-001: Repo and project skeleton
2. T-002: CLI skeleton with click
3. T-003: Config loader

## Decisions Made and Why
- Combined Build Order follows `ui-plan.md` §8 (Backend Phase 1-4 first, then UI Phase 5).
- All PCR-001 through PCR-010 change requests approved and incorporated.
- Python packages will run in a dedicated virtual environment `.venv/`.
- Exact versions will be pinned in `pyproject.toml` (`frida==17.21.0`).

## Known Issues and UNVERIFIED
- None at setup.

## How to Run and Test
- Python virtualenv setup pending in T-001.

## Key Files
- `plan.md`
- `ui-plan.md`
- `plan-change-requests.md`
- `PROGRESS.md`
- `.gitignore`

## Git
- Branch: main
- Last commit: None (initial setup)
- Working tree: Uncommitted initial files
