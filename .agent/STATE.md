# Project State (updated: 2026-11-17 22:21:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, React 19, TypeScript, Kali Linux.

## Plan file
improve-plan.md | Current phase: Phase 1 (Critical Fixes, Steps 1-6)

## Done
- MVP T-001..T-012 & U-001..U-014 fully verified | e7bd304..848e1fd
- Step-1: Fix raw key leak in Cipher.init | ebaff66
- Step-2: Fix pyproject.toml package data | 43b319f
- Step-3: Fix config validation, hex padding, NaN sort, and bool-as-int | 9c1a820
- Step-4: Fix path traversal in serve-dist.mjs | ffcc56a

## In progress
- None (Step-4 completed and committed)

## Next (in order)
1. Step-5: Fix thread-safe session teardown
2. Step-6: Fix CSP and GCMParameterSpec handling
3. Step-7: Add Android Keystore provider observation hooks
4. Step-8: Add Key Derivation Function (KDF) hooks
5. Step-9: Add asymmetric Signature hooks

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `File.exists` caused fatal ART SIGSEGV in dexloading. Intercept libc entrypoints instead.
- Native `ExecStrings` constructor hook in `libjavacore.so`: Avoids ART JIT OatQuickMethodHeader GetCodeSize null dereference when inspecting process commands.
- Bundled `frida_tools/bridges/java.js`: Frida 17 unbundled Java global from server.
- Redact key material by default: In `hooks/crypto.js` (`Cipher.init`, `Mac.init`, `KeyGenerator.generateKey`), when `security.log_raw_keys: false`, set `key_hex = "[redacted]"` and record `key_length` in bytes.
- Include package data and `__init__.py` in `hooks/` and `config/`: Bundles `*.js`, `*.yaml`, and `templates/*.j2` into wheels (`package-data`), enabling standalone wheel installations (`pip install .`) without missing runtime files.
- Reject path traversal in `serve-dist.mjs`: Normalize `distDir`, decode URI path components, reject null bytes, and verify resolved path starts with `distDir + path.sep` or equals `distDir`, returning 403 Forbidden.

## Known issues / blockers / UNVERIFIED
- KernelSU / APatch / Zygisk device checks UNVERIFIED until tested on live device.
- BoringSSL AEAD symbol availability on x86 AVD UNVERIFIED until tested.

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (81 passed in 0.44s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (138 passed | 2 skipped)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`

## Key files
- `improve-plan.md`: Master 25-step improvement plan
- `core/hook_loader.py`: Config & bridge injection, package hooks resolution
- `core/session.py`: Frida session lifecycle & device orchestration
- `core/config.py`: Configuration schema & metadata, package config resolution
- `hooks/crypto.js`: JCA runtime crypto hooks
- `hooks/antitamper.js`: Native libc & ExecStrings anti-tamper hooks
- `viewer/scripts/serve-dist.mjs`: Static preview server with directory traversal protection
- `docs/EVENT_SCHEMA.md`: Event contracts and hook signatures

## Git
- Branch: main
- Last commit: dc8db06 chore: include sessions, fixtures, and distribution assets in repository
- Working tree: clean
