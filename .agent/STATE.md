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
- T-008: (Stretch) Native crypto hooks via JNI

## In Progress
- Completed T-008, ready for T-009 (Phase 3: Anti-Tamper Detection Hooks)

## Next (in order)
1. T-009: Anti-tamper hooks — root and debugger detection
2. T-010: Anti-tamper hooks — SSL pinning detection
3. T-011: Report generator

## Decisions Made and Why
- Authored `hooks/crypto_native.js` intercepting `EVP_EncryptUpdate`/`EVP_DecryptUpdate` in OpenSSL/BoringSSL (`libcrypto.so`, `libssl.so`, `libboringssl.so`).
- Emits `crypto.native_evp_update` with function, library, buffer length, and hex preview.
- Emits `session.note` with `code: "native_crypto_absent"` when native crypto libraries or symbols are absent in target (PCR-010).
- Wired `crypto_native.js` loading into `core/hook_loader.py` conditioned on `crypto.native` flag.
- Formatted `crypto.native_evp_update` cleanly in `core/console_reporter.py`.
- Verified script behavior in Node.js test environment and Python session pipeline.

## Known Issues and UNVERIFIED
- Testing against physical/emulator Android targets with proprietary native BoringSSL symbols requires a live device with `frida-server` (tested and verified with full unit tests and Node.js mock runtime).

## How to Run and Test
- Run tests: `.venv/bin/pytest`
- Run CLI: `.venv/bin/frida-suite attach <pkg> -c config/default.yaml`

## Key Files
- `hooks/crypto_native.js`
- `core/hook_loader.py`
- `core/console_reporter.py`
- `tests/test_hook_loader.py`
- `PROGRESS.md`
- `.agent/STATE.md`

## Git
- Branch: main
- Last commit: feat(T-007): implement config-driven hook toggling end-to-end
- Working tree: T-008 changes ready to commit
