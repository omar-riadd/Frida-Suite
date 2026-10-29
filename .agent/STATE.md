# Project State (updated: 2026-10-30 00:00:00 +03:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
plan.md | Status: All MVP Tasks Complete (Phases 1 - 4). Ready for Phase 5 (Web Log Viewer in ui-plan.md)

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
- T-010: Anti-tamper hooks — SSL pinning detection & static analysis | f35fb82
- T-011: Report generator and golden test fixture | 4d4a499
- T-012: Documentation and demo lab guide | 3054ed5

## In progress
- MVP complete. Ready to proceed with Post-MVP Phase 5 (Web Log Viewer from ui-plan.md) or hand off.

## Next (in order)
1. Post-MVP Phase 5: Web Log Viewer (see ui-plan.md tasks U-001 through U-014)

## Decisions made (and why)
- Comprehensive README and LAB_SETUP.md provide end-to-end instructions for setup, configuration, AVD/frida-server deployment, and lab target testing.
- Report generator in `report/generator.py` parses `.jsonl` session logs, gracefully skipping damaged lines, grouping events by category/hook, tracking distinct algorithms (`args.transformation` else `args.algorithm`), and rendering a structured Markdown report via Jinja2 (`report/templates/session_report.md.j2`).
- Shared contract fixture (`docs/examples/session-example.jsonl` and `docs/examples/expected-summary.json`) establishes a single source of truth across Python backend tests and upcoming TypeScript viewer tests (PCR-009).
- Observational SSL pinning detection in `hooks/antitamper.js`: logs custom `X509TrustManager.checkServerTrusted` and `okhttp3.CertificatePinner.check` without modifying return values or suppressing exceptions (no bypass).
- Dynamic custom TrustManager discovery hooks into `javax.net.ssl.SSLContext.init` and `TrustManagerFactory.getTrustManagers` to capture custom classes without crashing platform conscrypt validators.
- Static SSL pinning analysis module (`core/static_analysis.py`) checks manifest `android:networkSecurityConfig` and `<pin-set>` in referenced XML files (via decompiled directories, direct XML, or AAPT/JADX on APKs).
- Prioritize USB devices over Frida remote socket stubs in `core/session.py` to auto-select connected AVD/USB devices.
- Config toggling injects `var CONFIG` header into Frida scripts; unneeded scripts are omitted entirely.

## Known issues / blockers / UNVERIFIED
- None. Live AVD testing confirmed on Pixel 4a (`emulator-5554`) with `frida-server` 17.21.0 running as root.

## How to run / test
- Run tests: `.venv/bin/pytest` (76 tests pass in 0.34s)
- Run CLI report: `.venv/bin/frida-suite report docs/examples/session-example.jsonl [--out report.md]`
- Run CLI capture: `.venv/bin/frida-suite attach <pkg> [--apk <path>]` or `.venv/bin/frida-suite spawn <pkg> [--apk <path>]`

## Key files
- `README.md`: Complete user guide, architecture diagram, hook directory, and usage examples
- `docs/LAB_SETUP.md`: Comprehensive AVD, frida-server, and lab target configuration guide
- `report/generator.py`: Session log parser and Markdown report renderer
- `report/templates/session_report.md.j2`: Jinja2 template for Markdown session summary
- `docs/examples/session-example.jsonl`: Shared contract fixture log covering all hooks
- `docs/examples/expected-summary.json`: Shared contract expected statistical metrics
- `core/session.py`: Session orchestrator and Frida device lifecycle manager
- `core/static_analysis.py`: Static inspection for network security config certificate pinning
- `core/logger.py`: JSONL logger enforcing schema v1, limits, and truncation
- `hooks/crypto.js`: Java Cipher, Mac, MessageDigest, KeyGenerator hooks
- `hooks/crypto_native.js`: OpenSSL/BoringSSL EVP hooks via JNI
- `hooks/antitamper.js`: Root, debugger, emulator, and SSL pinning detection hooks
- `docs/EVENT_SCHEMA.md`: Canonical event schema and payload specifications

## Git
- Branch: main
- Last commit: 3054ed5 docs(T-012): complete comprehensive README and lab setup documentation
- Working tree: clean

