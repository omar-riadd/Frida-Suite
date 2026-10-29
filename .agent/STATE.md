# Project State (updated: 2026-10-29 23:13:00 +03:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
plan.md | Current phase: Phase 3 (Anti-Tamper Detection Hooks)

## Done
- T-001: Repo and project skeleton | e7bd304
- T-002: Click CLI skeleton | bff174c
- T-003: Config loader & list-hooks | 140d476
- T-004: Session manager & JSONL logger | 00ce9d1
- T-004a: Pre-flight framework detection | ea65b9f
- T-004b: Live console summary | b54715b
- T-005: Crypto hook — Cipher & schema | c878710
- T-006: Crypto hooks — Mac, MessageDigest, KeyGen | 3eef820
- T-007: Config-driven hook toggling | 6ae10c1
- T-008: Native crypto hooks via JNI | 2d917ff
- T-009: Anti-tamper hooks — root & debugger | 5ca98c0
- Device auto-selection fix: prioritize USB devices | 0e8c634

## In progress
- Ready to start T-010 (Anti-tamper hooks — SSL pinning detection)

## Next (in order)
1. T-010: Anti-tamper hooks — SSL pinning detection
2. T-011: Report generator and golden test fixture
3. T-012: Documentation and demo lab guide

## Decisions made (and why)
- Prioritize USB devices over Frida remote socket stubs in `core/session.py` to auto-select connected AVD/USB devices.
- Observational anti-tamper hooks in `hooks/antitamper.js` intercept and log checks without altering return values (no bypass).
- Fallback from ART static field reads to `android.os.SystemProperties.get` inspection for emulator checks, logging `session.note` (PCR-010).
- Config toggling injects `var CONFIG` header into Frida scripts; unneeded scripts are omitted entirely.

## Known issues / blockers / UNVERIFIED
- None. Live AVD testing confirmed on Pixel 4a (`emulator-5554`) with `frida-server` 17.21.0 running as root.

## How to run / test
- Run tests: `.venv/bin/pytest` (61 tests pass in 0.28s)
- Run CLI: `.venv/bin/frida-suite attach <pkg>` or `.venv/bin/frida-suite spawn <pkg>`

## Key files
- `core/session.py`: Session orchestrator and Frida device lifecycle manager
- `core/logger.py`: JSONL logger enforcing schema v1, limits, and truncation
- `hooks/crypto.js`: Java Cipher, Mac, MessageDigest, KeyGenerator hooks
- `hooks/crypto_native.js`: OpenSSL/BoringSSL EVP hooks via JNI
- `hooks/antitamper.js`: Root, debugger, and emulator detection hooks
- `docs/EVENT_SCHEMA.md`: Canonical event schema and payload specifications

## Git
- Branch: main
- Last commit: 0e8c634 fix(core): prioritize connected USB device over Frida remote stubs
- Working tree: clean
