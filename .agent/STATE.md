# Project State (updated: 2026-11-17 02:56:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md & plan.md | Current phase: Complete (MVP T-001..T-012 & U-001..U-014 fully implemented and verified on live AVD)

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001 through U-014: Full UI viewer, CI (`ci.yml`), and GitHub Pages (`pages.yml`) | 10e1ef4..848e1fd
- Frida 17 live attach capture verified on AVD (`emulator-5554`) against `com.android.insecurebankv2`: captured `crypto.cipher_getinstance`, `crypto.cipher_init` (key + zero IV), `crypto.cipher_dofinal`, and `tamper.root_check` in `sessions/com.android.insecurebankv2_20261116-040806.jsonl`.
- Frida 17 runtime fixes: Java bridge injection, attach PID fallback, RPC module enumeration fallback, and Java ready polling | 9e8a822
- Root hook crash fix: Replaced `File.exists` ART patch with native libc hooks (`access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `open`, `openat`, `fopen`, `readlink`, `readlinkat`), isolated `Runtime.exec` behind `root_exec` toggle, and added dual-mode `Backtracer` (ACCURATE + FUZZY fallback) | 725af5f..dec9e2d
- Process execution hook fix: Replaced Java `ProcessBuilder.start` / `Runtime.exec` hooks with native `libjavacore.so` `ExecStrings` constructor hook (`_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray` / `C2`). Avoids ART quick-compiler JIT `art::OatQuickMethodHeader::GetCodeSize` null pointer crashes | a6f02c7
- Live emulator attach stability verified: Full user workflow on `com.android.insecurebankv2` (login, transfer, password change, broadcast receiver) recorded with 0 crashes in `sessions/com.android.insecurebankv2_20261117-024023.jsonl` (26 records: crypto cipher encrypt/decrypt, secret key extraction, and libc root checks).
- Spawn stability verified: Pre-loading hooks before `device.resume()` successfully launches UI and captures early lifecycle events without startup crashes.

## In progress
- None (All planned tasks and live runtime verifications complete).

## Next (in order)
1. Run `project-improver` in a new session to plan post-MVP enhancements (e.g. additional native crypto algorithm support, Frida dynamic hook hot-reloading, or automated reporting export).

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `java.io.File.exists` via the Frida Java bridge caused fatal `SIGSEGV` in `art::ArtMethod::GetObsoleteDexCache()+120` and JNI `DeleteGlobalRef` aborts on unattached threads because `File.exists` is a hot method called concurrently across threads during dexloading. Replaced with native `Interceptor` hooks on 11 libc functions (`access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `open`, `openat`, `fopen`, `readlink`, `readlinkat`) and dual-mode `Backtracer` (`ACCURATE` with `FUZZY` fallback). Completely eliminates ART method patching.
- Native `ExecStrings` hook for process execution: Hooking Java `Runtime.exec` overloads caused recursive trampoline re-entrancy, while hooking `ProcessBuilder.start` caused a fatal `SIGSEGV` (null pointer dereference at `0x0`) in `art::OatQuickMethodHeader::GetCodeSize() const+37` when ART's quick/JIT compiler inspected code headers of Frida's trampolines. Resolved by intercepting the native C++ `ExecStrings` constructor in `libjavacore.so` (`_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray` / `C2`) and reading the native `char** argv` at struct offset `pointerSize * 2`. Captures `which su` directly from native memory with zero Java method interference. See `docs/CRASH_INVESTIGATION.md`.
- Add `root_exec` toggle under `antitamper`: Allows isolating process execution hook from file-existence checks during troubleshooting.
- Bundle `frida_tools/bridges/java.js` directly in `load_hook_script()`: Frida 17 removed the built-in `Java` global from `frida-server`, so scripts without the bridge returned early.
- Companion `AndroLabServer` Python 3 replacement (`~/Downloads/Android-InsecureBankv2/AndroLabServer/server.py`) used on port `8888` with AVD Preferences set to `10.0.2.2:8888`.

## Known issues / blockers / UNVERIFIED
- Orca screen reader smoke test UNVERIFIED (headless CLI environment). All automated axe-core WCAG 2.2 AA accessibility tests pass in Playwright.

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (78 passed in 0.42s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (136 passed, 2 skipped in 2.41s)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`
- Viewer local dev: `cd viewer && npm run dev`

## Key files
- `core/hook_loader.py`: Config injection + Frida 17 Java bridge injection
- `core/session.py`: Frida device attach/spawn lifecycle and RPC framework probe
- `core/config.py`: Configuration schema, metadata, and toggles (including `root_exec`)
- `hooks/crypto.js`: JCA `Cipher`, `Mac`, `MessageDigest`, `KeyGenerator` hooks
- `hooks/antitamper.js`: Native libc root hooks, `ExecStrings`, debugger, emulator, and SSL pinning hooks
- `docs/CRASH_INVESTIGATION.md`: In-depth root cause analysis and resolution for ART SIGSEGV crashes
- `docs/EVENT_SCHEMA.md`: Event contracts and hook signatures

## Git
- Branch: main
- Last commit: ab65e82 docs: update project state
- Working tree: clean
