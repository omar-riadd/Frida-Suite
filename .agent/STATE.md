# Project State (updated: 2026-11-17 08:14:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, React 19, TypeScript, Kali Linux.

## Plan file
improve-plan.md | Current phase: Phase 1 (Critical Fixes, Steps 1-6)

## Done
- MVP T-001..T-012 & U-001..U-014 fully verified | e7bd304..848e1fd
- Step-1: Fix raw key leak in Cipher.init | in current commit

## In progress
- None (Step-1 completed)

## Next (in order)
1. Step-2: Fix pyproject.toml package data
2. Step-3: Fix config validation, hex padding, NaN sort, and bool-as-int
3. Step-4: Fix path traversal in serve-dist.mjs
4. Step-5: Fix thread-safe session teardown
5. Step-6: Fix CSP and GCMParameterSpec handling

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `File.exists` caused fatal ART SIGSEGV in dexloading. Intercept libc entrypoints instead.
- Native `ExecStrings` constructor hook in `libjavacore.so`: Avoids ART JIT OatQuickMethodHeader GetCodeSize null dereference when inspecting process commands.
- Bundled `frida_tools/bridges/java.js`: Frida 17 unbundled Java global from server.
- Redact key material by default: In `hooks/crypto.js` (`Cipher.init`, `Mac.init`, `KeyGenerator.generateKey`), when `security.log_raw_keys: false`, set `key_hex = "[redacted]"` and record `key_length` in bytes. Avoids leaking raw secret keys in session logs while maintaining visibility of key usage and length.

## Known issues / blockers / UNVERIFIED
- KernelSU / APatch / Zygisk device checks UNVERIFIED until tested on live device.
- BoringSSL AEAD symbol availability on x86 AVD UNVERIFIED until tested.

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (79 passed in 0.48s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (136 passed)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`

## Key files
- `improve-plan.md`: Master 25-step improvement plan
- `core/hook_loader.py`: Config & bridge injection
- `core/session.py`: Frida session lifecycle & device orchestration
- `core/config.py`: Configuration schema & metadata
- `hooks/crypto.js`: JCA runtime crypto hooks
- `hooks/antitamper.js`: Native libc & ExecStrings anti-tamper hooks
- `docs/EVENT_SCHEMA.md`: Event contracts and hook signatures

## Git
- Branch: main
- Last commit: d1ef1c8 chore: initialize tracking for improve-plan.md
- Working tree: clean
