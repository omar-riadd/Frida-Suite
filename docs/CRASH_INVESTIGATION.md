# Android Runtime (ART) Crash Investigation & Resolution

This document records the technical post-mortem analysis of the runtime crashes encountered while instrumenting `com.android.insecurebankv2` with Frida 17 on an Android 11 x86 AVD (`generic_x86_arm:11`), and the engineering solutions implemented in `frida-suite`.

---

## 1. Environment & Target Setup
- **Platform:** Android 11 (API 30), ABI `x86` (`generic_x86_arm:11`), Linux kernel 5.4.
- **Runtime:** Android Runtime (ART) with libart quick/JIT compilation.
- **Frida Version:** 17.21.0 with injected `frida_tools/bridges/java.js`.
- **Target Application:** `com.android.insecurebankv2` (Dalvik/ART bytecode invoking standard Android crypto and root-check routines).

---

## 2. Crash Incident 1: `File.exists` Hooking in ART

### Symptom & Logcat
During application startup and login, the target crashed with a fatal signal:
```
11-16 13:22:26.781  8977  8977 F DEBUG   : backtrace:
11-16 13:22:26.781  8977  8977 F DEBUG   :   #00 pc 001cdf18  /apex/com.android.art/lib/libart.so (art::ArtMethod::GetObsoleteDexCache()+120)
11-16 13:22:26.781  8977  8977 F DEBUG   :   #01 pc 001d1b43  /apex/com.android.art/lib/libart.so (art::FindOatMethodFor(art::ArtMethod*, art::PointerSize, bool*)+1795)
11-16 13:22:26.781  8977  8977 F DEBUG   :   #02 pc 001d12b7  /apex/com.android.art/lib/libart.so (art::ArtMethod::GetOatQuickMethodHeader(unsigned int)+359)
11-16 13:22:26.781  8977  8977 F DEBUG   :   #03 pc 000004bb  <anonymous:e5456000>
11-16 13:56:27.660  9012  9051 F libc    : Fatal signal 6 (SIGABRT), code -1 (SI_QUEUE) in tid 9051 (Thread-3), pid 9012 (.insecurebankv2)
```

### Root Cause
`java.io.File.exists()` is a high-frequency framework method invoked concurrently across multiple threads (e.g. `AsyncTask`, class loaders, native asset managers). Modifying its Java `implementation` through Frida replaces the `ArtMethod` entrypoint with a JNI trampoline. When ART's background compilation and deoptimization routines inspect obsolete methods across threads, `ArtMethod::GetObsoleteDexCache()` dereferenced a null/stale pointer, causing `SIGSEGV` or a subsequent JNI `DeleteGlobalRef` abort on unattached threads.

### Resolution
Removed the Java-level patch on `java.io.File.exists` completely. Instead, instrumented the underlying system call wrappers in `libc.so` using native `Interceptor.attach`:
- Hooked 11 native entrypoints: `access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `open`, `openat`, `fopen`, `readlink`, `readlinkat`.
- Filtered inspected paths against root file indicators (`/su`, `superuser`, `magisk`, `daemonsu`, `busybox`, `/system/xbin/which`).
- Implemented dual-mode native stack backtracing: `Thread.backtrace(this.context, Backtracer.ACCURATE)` with fallback to `Backtracer.FUZZY` when DWARF unwinding is unavailable.
- **Outcome:** Captures all file existence checks executed via Java (`File.exists()`), JNI, or native code without touching ART internal structures.

---

## 3. Crash Incident 2: Process Execution Hooking (`Runtime.exec` / `ProcessBuilder.start`)

### Symptom & Logcat
When anti-tamper root execution checks fired, the application crashed with a null pointer dereference:
```
11-17 02:30:25.499 10542 10542 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0 in tid 10542 (.insecurebankv2)
11-17 02:30:25.541 10600 10600 F DEBUG   : signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0
11-17 02:30:25.541 10600 10600 F DEBUG   : Cause: null pointer dereference
11-17 02:30:25.565 10600 10600 F DEBUG   : backtrace:
11-17 02:30:25.565 10600 10600 F DEBUG   :   #00 pc 001d2a75  /apex/com.android.art/lib/libart.so (art::OatQuickMethodHeader::GetCodeSize() const+37)
11-17 02:30:25.565 10600 10600 F DEBUG   :   #01 pc 001d120b  /apex/com.android.art/lib/libart.so (art::ArtMethod::GetOatQuickMethodHeader(unsigned int)+187)
11-17 02:30:25.565 10600 10600 F DEBUG   :   #02 pc 000004bb  <anonymous:e67f1000>
```

### Root Cause
1. **Initial Approach (`Runtime.exec` overloads):** In Android, `java.lang.Runtime` has 6 `exec` overloads that recursively call one another before calling `ProcessBuilder.start()`. Hooking all 6 created re-entrant JNI trampoline loops and corrupted ART's `DexCache`.
2. **Intermediate Approach (`ProcessBuilder.start`):** Hooking single `ProcessBuilder.start()` eliminated recursion, but on the Android 11 x86 runtime with JIT enabled, ART's quick-compiler invokes `art::ArtMethod::GetOatQuickMethodHeader()` to determine method code boundaries. Because Frida's trampoline replaces the quick-compiled native entrypoint with a dynamic stubs pointer, `GetOatQuickMethodHeader()` returns `nullptr`. ART immediately invoked `GetCodeSize()` on the `nullptr`, crashing with `fault addr 0x0`.

### Resolution: Native `ExecStrings` Interception
Rather than modifying any Java method in ART, we inspected `/apex/com.android.art/lib/libjavacore.so` with `readelf -s` to find how Android transforms Java command arrays into native executions:
```
355: 00011a20   228 FUNC    GLOBAL DEFAULT   14 _ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray
429: 00011a20   228 FUNC    GLOBAL DEFAULT   14 _ZN11ExecStringsC2EP7_JNIEnvP13_jobjectArray
```
`ExecStrings` is a C++ constructor in `libjavacore.so` that converts a Java `String[]` command array into a native null-terminated `char** argv` array.
- In memory, the `ExecStrings` object layout is:
  - Offset `0`: `JNIEnv*`
  - Offset `pointerSize`: `jobjectArray`
  - Offset `pointerSize * 2`: `char** argv` (pointer to array of string pointers)
- In `hooks/antitamper.js`, attached natively via `Interceptor.attach` to `_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray` and `C2`:
  - `onEnter`: Store `this.self = args[0];`
  - `onLeave`: Dereference `this.self.add(pointerSize * 2).readPointer()` to read `char** argv` directly.
  - Traverse `argv` pointers, decode with `readCString()`, and match against root execution keywords (`su`, `which`, `busybox`, `mount`).
- **Outcome:** Extracts complete command-line strings (e.g. `/system/xbin/which su`) directly from native memory before process execution, completely avoiding ART Java bytecode modification and quick-compiler crashes.

---

## 4. Verification Results
- **Session log:** `sessions/com.android.insecurebankv2_20261117-024023.jsonl`
- **Results:**
  - 26 events recorded across crypto and anti-tamper.
  - AES key and zero IV captured accurately.
  - File checks and command execution checks intercepted cleanly.
  - App stability: 100% stable during login, money transfer, password change, and background broadcast events with zero crashes.
