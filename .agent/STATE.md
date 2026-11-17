# Project State (updated: 2026-11-17 10:35:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, React 19, TypeScript, Kali Linux.

## Plan file
improve-plan.md | Current phase: Phase 1 (Critical Fixes, Steps 1-6)

## Done
- MVP T-001..T-012 & U-001..U-014 fully verified | e7bd304..848e1fd
- Step-1: Fix raw key leak in Cipher.init | ebaff66
- Step-2: Fix pyproject.toml package data | in current commit

## In progress
- None (Step-2 completed)

## Next (in order)
1. Step-3: Fix config validation, hex padding, NaN sort, and bool-as-int
2. Step-4: Fix path traversal in serve-dist.mjs
3. Step-5: Fix thread-safe session teardown
4. Step-6: Fix CSP and GCMParameterSpec handling
5. Step-7: Add Android Keystore provider observation hooks

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `File.exists` caused fatal ART SIGSEGV in dexloading. Intercept libc entrypoints instead.
- Native `ExecStrings` constructor hook in `libjavacore.so`: Avoids ART JIT OatQuickMethodHeader GetCodeSize null dereference when inspecting process commands.
- Bundled `frida_tools/bridges/java.js`: Frida 17 unbundled Java global from server.
- Redact key material by default: In `hooks/crypto.js` (`Cipher.init`, `Mac.init`, `KeyGenerator.generateKey`), when `security.log_raw_keys: false`, set `key_hex = "[redacted]"` and record `key_length` in bytes.
- Include package data and `__init__.py` in `hooks/` and `config/`: Bundles `*.js`, `*.yaml`, and `templates/*.j2` into wheels (`package-data`), enabling standalone wheel installations (`pip install .`) without missing runtime files.

## Known issues / blockers / UNVERIFIED
- KernelSU / APatch / Zygisk device checks UNVERIFIED until tested on live device.
- BoringSSL AEAD symbol availability on x86 AVD UNVERIFIED until tested.

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (80 passed in 0.88s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (136 passed)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`

## Key files
- `improve-plan.md`: Master 25-step improvement plan
- `core/hook_loader.py`: Config & bridge injection, package hooks resolution
- `core/session.py`: Frida session lifecycle & device orchestration
- `core/config.py`: Configuration schema & metadata, package config resolution
- `hooks/crypto.js`: JCA runtime crypto hooks
- `hooks/antitamper.js`: Native libc & ExecStrings anti-tamper hooks
- `docs/EVENT_SCHEMA.md`: Event contracts and hook signatures

## Git
- Branch: main
- Last commit: ebaff66 fix(Step-1): redact raw key material in Cipher.init and Mac.init unless log_raw_keys is true
- Working tree: clean
