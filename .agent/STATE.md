# Project State (updated: 2026-11-17 02:27:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md & plan.md | MVP tasks T-001..T-012 & U-001..U-014 complete; currently debugging live Android emulator (AVD) runtime behavior with Frida 17.21.0.

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001 through U-014: Full UI viewer, CI (`ci.yml`), and GitHub Pages (`pages.yml`) | 10e1ef4..848e1fd
- Frida 17 live attach capture verified on AVD (`emulator-5554`) against `com.android.insecurebankv2`: captured `crypto.cipher_getinstance`, `crypto.cipher_init` (key + zero IV), `crypto.cipher_dofinal`, and `tamper.root_check` in `sessions/com.android.insecurebankv2_20261116-040806.jsonl`.
- Frida 17 runtime fixes: Java bridge injection, attach PID fallback, RPC module enumeration fallback, and Java ready polling | 9e8a822
- Root hook crash fix: Replaced `File.exists` ART patch with native libc hooks (`access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `open`, `openat`, `fopen`, `readlink`, `readlinkat`), isolated `Runtime.exec` behind `root_exec` toggle, and added dual-mode `Backtracer` (ACCURATE + FUZZY fallback) | 725af5f..dec9e2d
- Process execution hook fix: Replaced Java `ProcessBuilder.start` / `Runtime.exec` hooks with native `libjavacore.so` `ExecStrings` constructor hook (`_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray` / `C2`). Patching Java execution methods in ART caused JIT/quick-compiler crashes (`SIGSEGV` in `art::OatQuickMethodHeader::GetCodeSize` null pointer dereference) on Android 11 x86. Native `ExecStrings` interception inspects the `char** argv` directly before execution with zero ART method trampolines | a6f02c7
- Live emulator attach stability verified: Full user workflow on `com.android.insecurebankv2` (login, transfer, password change, broadcast receiver) recorded with 0 crashes in `sessions/com.android.insecurebankv2_20261117-024023.jsonl` (26 records: crypto cipher encrypt/decrypt, secret key extraction, and libc root checks).
- Spawn stability verified: Pre-loading hooks before `device.resume()` successfully launches UI and captures early lifecycle events without startup crashes.

## In progress
- None (All MVP tasks and live emulator verifications completed).

## Next (in order)
1. Project MVP is complete and fully verified.
2. Suggest running `/handoff` or using `project-improver` to plan future enhancements (e.g. additional native crypto algorithm support, Frida dynamic hook hot-reloading, or automated reporting export).

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `java.io.File.exists` via the Frida Java bridge crashed ART on the Android 11 x86 emulator (`SIGSEGV` in `art::ArtMethod::GetObsoleteDexCache` and JNI `DeleteGlobalRef` abort on unattached thread) due to frequent cross-thread invocations. Native `Interceptor` hooks on libc avoid ART method modification entirely.
- Native `ExecStrings` hook for command execution: Hooking Java `ProcessBuilder.start` or `Runtime.exec` causes ART quick-compiler crashes on x86 emulators when ART inspects method headers (`art::OatQuickMethodHeader::GetCodeSize() const` SEGV at 0x0). Intercepting `libjavacore.so`'s exported `ExecStrings` constructor captures `argv` from the native struct offset without touching ART bytecode or ArtMethod structs.
- Add `root_exec` toggle under `antitamper`: Allows isolating process execution hook from file-existence checks during troubleshooting.
- Bundle `frida_tools/bridges/java.js` directly in `load_hook_script()`: Frida 17 removed the built-in `Java` global from `frida-server`, so scripts without the bridge returned early.
- Companion `AndroLabServer` Python 3 replacement (`~/Downloads/Android-InsecureBankv2/AndroLabServer/server.py`) used on port `8888` with AVD Preferences set to `10.0.2.2:8888`.

## Known issues / blockers / UNVERIFIED
- Orca screen reader smoke test UNVERIFIED (headless CLI environment). All automated axe-core WCAG 2.2 AA accessibility tests pass in Playwright.

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (78 passed in 0.53s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (last verified at U-014)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`

## Key files
- `core/hook_loader.py`: Config injection + Frida 17 Java bridge injection
- `core/session.py`: Frida device attach/spawn lifecycle and RPC framework probe
- `core/config.py`: Configuration schema, metadata, and toggles (including `root_exec`)
- `hooks/crypto.js`: JCA `Cipher`, `Mac`, `MessageDigest`, `KeyGenerator` hooks
- `hooks/antitamper.js`: Native libc root hooks, `ProcessBuilder.start`, debugger, emulator, and SSL pinning hooks
- `docs/EVENT_SCHEMA.md`: Event contracts and hook signatures

## Git
- Branch: main
- Last commit: dec9e2d feat(antitamper): expand native file hooks, dual-mode backtrace, and root_exec toggle
