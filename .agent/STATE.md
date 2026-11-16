# Project State (updated: 2026-11-16 13:58:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md & plan.md | MVP tasks T-001..T-012 & U-001..U-014 complete; currently debugging live Android emulator (AVD) runtime behavior with Frida 17.21.0.

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001 through U-014: Full UI viewer, CI (`ci.yml`), and GitHub Pages (`pages.yml`) | 10e1ef4..848e1fd
- Frida 17 live attach capture verified on AVD (`emulator-5554`) against `com.android.insecurebankv2`: captured `crypto.cipher_getinstance`, `crypto.cipher_init` (key + zero IV), `crypto.cipher_dofinal`, and `tamper.root_check` in `sessions/com.android.insecurebankv2_20261116-040806.jsonl`.
- Frida 17 runtime fixes: Java bridge injection, attach PID fallback, RPC module enumeration fallback, and Java ready polling | 9e8a822
- Root hook crash fix: Replaced `File.exists` ART patch with native libc hooks (`access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `open`, `openat`, `fopen`, `readlink`, `readlinkat`), isolated `Runtime.exec` behind `root_exec` toggle, and added dual-mode `Backtracer` (ACCURATE + FUZZY fallback).

## In progress
- Verifying expanded native root hooks on live AVD against `com.android.insecurebankv2`.

## Next (in order)
1. Run live attach against `com.android.insecurebankv2` on AVD during login to verify stability and check generated `tamper.root_check` events.
2. Run discovery command on target AVD to identify native symbol for process execution (`forkAndExec`) in `libandroid_runtime.so` / `libcore.so`.
3. Debug why `frida-suite spawn com.android.insecurebankv2` did not launch the UI when `device.resume(spawned_pid)` was moved after `script.load()`.

## Decisions made (and why)
- Native libc hooks for root file checks: Hooking `java.io.File.exists` via the Frida Java bridge crashed ART on the Android 11 x86 emulator (`SIGSEGV` in `art::ArtMethod::GetObsoleteDexCache` and JNI `DeleteGlobalRef` abort on unattached thread) due to frequent cross-thread invocations. Native `Interceptor` hooks on libc avoid ART method modification entirely.
- Add `root_exec` toggle under `antitamper`: Allows isolating `Runtime.exec` Java hook from file-existence checks during troubleshooting.
- Bundle `frida_tools/bridges/java.js` directly in `load_hook_script()`: Frida 17 removed the built-in `Java` global from `frida-server`, so scripts without the bridge returned early.
- Companion `AndroLabServer` Python 3 replacement (`~/Downloads/Android-InsecureBankv2/AndroLabServer/server.py`) used on port `8888` with AVD Preferences set to `10.0.2.2:8888`.

## Known issues / blockers / UNVERIFIED
- Live emulator stability with expanded native libc root checks UNVERIFIED until user tests login on AVD.
- Native `forkAndExec` symbol and arg layout UNVERIFIED (needs adb shell discovery run).
- `frida-suite spawn com.android.insecurebankv2` did not launch the app window after moving `device.resume()` after `script.load()` (needs investigation).
- Orca screen reader smoke test UNVERIFIED (headless CLI environment).

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (78 passed in 0.47s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (last verified at U-014)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`

## Key files
- `core/hook_loader.py`: Config injection + Frida 17 Java bridge injection
- `core/session.py`: Frida device attach/spawn lifecycle and RPC framework probe
- `core/config.py`: Configuration schema, metadata, and toggles (including `root_exec`)
- `hooks/crypto.js`: JCA `Cipher`, `Mac`, `MessageDigest`, `KeyGenerator` hooks
- `hooks/antitamper.js`: Native libc root hooks, `Runtime.exec`, debugger, emulator, and SSL pinning hooks
- `docs/EVENT_SCHEMA.md`: Event contracts and hook signatures

## Git
- Branch: main
- Last commit: 725af5f fix(antitamper): hook libc access/faccessat/stat instead of patching File.exists
