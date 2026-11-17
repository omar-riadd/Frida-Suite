# Project State (updated: 2026-11-17 08:08:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, React 19, TypeScript, Kali Linux.

## Plan file
improve-plan.md | Current phase: Phase 1 (Critical Fixes, Steps 1-6)

## Done
- MVP T-001..T-012 & U-001..U-014 fully verified | e7bd304..848e1fd
- Frida 17 runtime fixes & ART SIGSEGV native interception | 9e8a822..dec9e2d, a6f02c7
- Live AVD attach & spawn verification on com.android.insecurebankv2 | 1dea804
- Comprehensive audit and improvement plan (improve-plan.md, 25 steps) | e467946

## In progress
- Step-1: Fix raw key leak in Cipher.init

## Next (in order)
1. Step-1: Fix raw key leak in Cipher.init
2. Step-2: Fix pyproject.toml package data
3. Step-3: Fix config validation, hex padding, NaN sort, and bool-as-int
4. Step-4: Fix path traversal in serve-dist.mjs
5. Step-5: Fix thread-safe session teardown
6. Step-6: Fix CSP and GCMParameterSpec handling

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `File.exists` caused fatal ART SIGSEGV in dexloading. Intercept libc entrypoints instead.
- Native `ExecStrings` constructor hook in `libjavacore.so`: Avoids ART JIT OatQuickMethodHeader GetCodeSize null dereference when inspecting process commands.
- Bundled `frida_tools/bridges/java.js`: Frida 17 unbundled Java global from server.
- Redact key material by default: When `security.log_raw_keys: false`, log `[redacted]` with `key_length` rather than omitting or leaking.

## Known issues / blockers / UNVERIFIED
- KernelSU / APatch / Zygisk device checks UNVERIFIED until tested on live device.
- BoringSSL AEAD symbol availability on x86 AVD UNVERIFIED until tested.

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (78 passed)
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
- Last commit: e467946 docs: add improvement plan
- Working tree: clean
