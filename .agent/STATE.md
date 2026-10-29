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

## In Progress
- Completed T-006, ready for T-007

## Next (in order)
1. T-007: Config-driven hook toggling end-to-end
2. T-008: (Stretch) Native crypto hooks via JNI
3. T-009: Anti-tamper hooks — root and debugger detection

## Decisions Made and Why
- Implemented `javax.crypto.Mac` hooks (`crypto.mac_getinstance`, `crypto.mac_init`, `crypto.mac_dofinal`) capturing algorithm, key, input lengths, and output digest.
- Implemented `java.security.MessageDigest` hooks (`crypto.digest_getinstance`, `crypto.digest_digest`) capturing algorithm, input hex preview, and digest output.
- Implemented `javax.crypto.KeyGenerator` hooks (`crypto.keygen_getinstance`, `crypto.keygen_generatekey`) capturing algorithm and key size, strictly guarding `key_hex` behind `security.log_raw_keys: true`.
- Documented all arguments in `docs/EVENT_SCHEMA.md` adhering to PCR-002.

## Known Issues and UNVERIFIED
- Testing against running Android apps requires connected device with active `frida-server`.

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach <pkg>`

## Key Files
- `hooks/crypto.js`
- `docs/EVENT_SCHEMA.md`
- `core/hook_loader.py`
- `tests/test_hook_loader.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-005): implement Cipher crypto hooks and EVENT_SCHEMA.md
- Working tree: T-006 changes staged/ready
