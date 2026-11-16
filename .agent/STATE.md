# Project State (updated: 2026-11-16 04:15:00 +02:00)

## Goal
Authorized Android penetration testing toolkit (`frida-suite`) to automate runtime crypto API inspection and anti-tamper detection, paired with a local static web log viewer. Python 3.14/3.11+, Frida 17.21.0, Kali Linux.

## Plan file
ui-plan.md & plan.md | MVP tasks T-001..T-012 & U-001..U-014 complete; currently debugging live Android emulator (AVD) runtime behavior with Frida 17.21.0.

## Done
- T-001 through T-012: Full backend MVP suite | e7bd304..3054ed5
- U-001 through U-014: Full UI viewer, CI (`ci.yml`), and GitHub Pages (`pages.yml`) | 10e1ef4..848e1fd
- Frida 17 live attach capture verified on AVD (`emulator-5554`) against `com.android.insecurebankv2`: captured `crypto.cipher_getinstance`, `crypto.cipher_init` (key + zero IV), `crypto.cipher_dofinal`, and `tamper.root_check` in `sessions/com.android.insecurebankv2_20261116-040806.jsonl`.
- Frida 17 runtime fixes: Java bridge injection, attach PID fallback, RPC module enumeration fallback, and Java ready polling | 9e8a822

## In progress
- None (clean handoff state)

## Next (in order)
1. Debug why `com.android.insecurebankv2` closes immediately after login while `attach` is active (inspect `adb logcat -d | grep -E "insecurebank|AndroidRuntime|FATAL"` to determine if it crashed on root detection or an unhandled activity transition).
2. Debug why `frida-suite spawn com.android.insecurebankv2` did not launch the UI when `device.resume(spawned_pid)` was moved after `script.load()`.

## Decisions made (and why)
- Bundle `frida_tools/bridges/java.js` directly in `load_hook_script()`: Frida 17 removed the built-in `Java` global from `frida-server`, so scripts without the bridge returned early.
- Companion `AndroLabServer` Python 3 replacement (`~/Downloads/Android-InsecureBankv2/AndroLabServer/server.py`) used on port `8888` with AVD Preferences set to `10.0.2.2:8888`.

## Known issues / blockers / UNVERIFIED
- `frida-suite spawn com.android.insecurebankv2` did not launch the app window after moving `device.resume()` after `script.load()` (needs investigation).
- `com.android.insecurebankv2` closes immediately after `DoLogin` succeeds under `attach` (needs `adb logcat` check).
- Plain Kali terminal lacked `.venv/bin` in `PATH` (`frida-suite: command not found`); must run `source .venv/bin/activate` or `.venv/bin/frida-suite`.
- Orca screen reader smoke test UNVERIFIED (headless CLI environment).

## How to run / test
- Backend tests: `.venv/bin/pytest -q` (78 passed in 0.40s)
- Viewer tests/build: `cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build` (last verified at U-014)
- Live AVD attach: `source .venv/bin/activate && frida-suite attach com.android.insecurebankv2`

## Key files
- `core/hook_loader.py`: Config injection + Frida 17 Java bridge injection
- `core/session.py`: Frida device attach/spawn lifecycle and RPC framework probe
- `hooks/crypto.js`: JCA `Cipher`, `Mac`, `MessageDigest`, `KeyGenerator` hooks
- `hooks/antitamper.js`: Root, debugger, emulator, and SSL pinning hooks
- `sessions/com.android.insecurebankv2_20261116-040806.jsonl`: First live AVD capture with crypto + root events

## Git
- Branch: main
- Last commit: 9e8a822 fix(hooks,session): add Frida 17 Java bridge, attach PID fallback, and Java ready polling
- Working tree: clean (after committing .agent/STATE.md)

