# Event Schema Specification

This document defines the schema, hook identifiers, and payload field shapes for all JSONL events produced by `frida-suite`.

## 1. Top-Level Event Envelope

Every line written to the session `.jsonl` file is a valid JSON object matching the following structure:

```json
{
  "schema_version": 1,
  "timestamp": "2026-11-02T10:15:03.123+00:00",
  "session_id": "3a1f318a-43dd-44cb-892a-bbaf4515fd68",
  "hook": "crypto.cipher_init",
  "class": "javax.crypto.Cipher",
  "method": "init",
  "args": {
    "transformation": "AES/CBC/PKCS5Padding",
    "opmode": "ENCRYPT",
    "key_algorithm": "AES",
    "key_hex": "00112233445566778899aabbccddeeff",
    "iv_hex": "0102030405060708090a0b0c0d0e0f10"
  },
  "result_summary": "optional string summary",
  "stack_trace": ["com.example.bank.CryptoUtil.encrypt(CryptoUtil.java:42)"],
  "truncated": ["args.input_hex"]
}
```

### Envelope Fields
| Field | Type | Required | Description |
|---|---|---|---|
| `schema_version` | integer | Yes | Schema version. Current version is `1` (PCR-001). |
| `timestamp` | string | Yes | ISO 8601 UTC timestamp with millisecond precision and offset (e.g. `2026-11-02T10:15:03.123+00:00`) (PCR-006). |
| `session_id` | string (UUID) | Yes | Unique UUID identifier for the instrumentation session. |
| `hook` | string | Yes | Hook identifier in `category.name` format. |
| `class` | string | Optional | Fully-qualified Java class name or native library name. |
| `method` | string | Optional | Method name or native exported function. |
| `args` | object | Optional | Key-value dictionary containing hook-specific parameters (defaults to `{}`). |
| `result_summary` | string | Optional | High-level summary of the return value or operation outcome. |
| `stack_trace` | string[] | Optional | Calling frames at the time the hook intercepted execution. |
| `truncated` | string[] | Optional | List of field paths truncated by `limits.max_logged_bytes` (PCR-005). |

### Conventions
- **Category**: Derived from `hook.split('.')[0]` (`session`, `crypto`, `tamper`, etc.).
- **Hex encoding**: All `*_hex` fields are lowercase hex strings with no separators (e.g. `3f9a...`).
- **Lengths**: All lengths (`input_len`, `output_len`, `key_size`) are represented in bytes unless specifically suffixed with `_bits`.
- **Truncation**: Buffers and hex previews exceeding `limits.max_logged_bytes` are truncated, and their paths (e.g. `args.input_hex`) are appended to `truncated`.

---

## 2. Session Lifecycle Events

| Hook | Emitted By | Arguments (`args`) | Description |
|---|---|---|---|
| `session.start` | Session start | `package` (string)<br>`device_id` (string)<br>`mode` (`attach` \| `spawn`)<br>`framework` (`dalvik` \| `flutter` \| `react_native` \| `xamarin` \| `unknown`)<br>`tool_version` (string)<br>`frida_version` (string)<br>`limits` (`{max_events_per_hook: int, max_logged_bytes: int}`)<br>`log_raw_keys` (bool)<br>`enabled_hooks` (string[]) | First event written in any session file (PCR-003). |
| `session.end` | Session exit | `reason` (`normal` \| `interrupted` \| `target_exited`)<br>`events_written` (int, non-session event tally) | Final event written when session completes or Ctrl+C is caught (PCR-003). |
| `session.suppressed` | Logger | `target_hook` (string)<br>`limit` (int) | Emitted once when a hook fires past `limits.max_events_per_hook` (PCR-004). |
| `session.note` | Framework / Hook | `level` (`info` \| `warning` \| `error`)<br>`code` (string)<br>`message` (string) | Tool notices and runtime warnings, e.g. non-Dalvik detection (PCR-010). |

---

## 3. Cryptographic Hooks (`crypto.*`)

### `javax.crypto.Cipher` (T-005)

| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.cipher_getinstance` | `Cipher.getInstance` | `transformation` (string, e.g. `"AES/CBC/PKCS5Padding"`) |
| `crypto.cipher_init` | `Cipher.init` | `transformation` (string, optional)<br>`opmode` (`"ENCRYPT"` \| `"DECRYPT"` \| `"WRAP"` \| `"UNWRAP"`)<br>`key_algorithm` (string, optional)<br>`key_hex` (string, optional, hex-encoded key if SecretKeySpec, or `"[redacted]"` when `security.log_raw_keys: false`)<br>`key_length` (int, optional, byte length of key)<br>`iv_hex` (string, optional, hex-encoded IV if IvParameterSpec) |
| `crypto.cipher_update` | `Cipher.update` | `transformation` (string, optional)<br>`input_len` (int)<br>`output_len` (int, optional)<br>`input_hex` (string, optional, preview)<br>`output_hex` (string, optional, preview) |
| `crypto.cipher_dofinal` | `Cipher.doFinal` | `transformation` (string, optional)<br>`input_len` (int)<br>`output_len` (int)<br>`input_hex` (string, optional, preview)<br>`output_hex` (string, optional, preview) |

### `javax.crypto.Mac` (T-006)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.mac_getinstance` | `Mac.getInstance` | `algorithm` (string) |
| `crypto.mac_init` | `Mac.init` | `algorithm` (string, optional)<br>`key_hex` (string, optional, hex-encoded key or `"[redacted]"` when `security.log_raw_keys: false`)<br>`key_length` (int, optional, byte length of key) |
| `crypto.mac_dofinal` | `Mac.doFinal` | `algorithm` (string, optional)<br>`input_len` (int, optional)<br>`output_hex` (string) |

### `java.security.MessageDigest` (T-006)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.digest_getinstance` | `MessageDigest.getInstance` | `algorithm` (string) |
| `crypto.digest_digest` | `MessageDigest.digest` | `algorithm` (string, optional)<br>`input_len` (int, optional)<br>`input_hex` (string, optional)<br>`output_hex` (string) |

### `javax.crypto.KeyGenerator` (T-006)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.keygen_getinstance` | `KeyGenerator.getInstance` | `algorithm` (string) |
| `crypto.keygen_generatekey` | `KeyGenerator.generateKey` | `algorithm` (string)<br>`key_size` (int, key size in bits)<br>`key_hex` (string, optional, hex-encoded key or `"[redacted]"` when `security.log_raw_keys: false`) |

### Native Crypto (T-008 Stretch)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.native_evp_update` | `EVP_EncryptUpdate` / `EVP_DecryptUpdate` | `function` (string)<br>`library` (string)<br>`len` (int)<br>`data_hex` (string, optional) |

---

## 4. Anti-Tamper & RASP Hooks (`tamper.*`)

### Root & Debugger Detection (T-009)
| Hook | Technique | Arguments (`args`) |
|---|---|---|
| `tamper.root_check` | File check / Exec / Build tags | `technique` (`"file_exists"` \| `"exec"` \| `"build_tags"`)<br>`path` (string, optional)<br>`command` (string, optional)<br>`returned` (any, optional)<br><br>*Note on `file_exists`:* Observed natively via `libc.so` (`access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `open`, `openat`, `fopen`, `readlink`, `readlinkat`) rather than patching ART `File.exists` (which crashes ART on x86 emulators). Events set `class: "libc"`, `method: "<function>"`, and `stack_trace` as native frames (`ACCURATE` or `FUZZY`).<br>*Note on `exec`:* Observed natively via `libjavacore.so` `ExecStrings` constructor (`_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray` / `C2`) rather than patching ART Java methods (which triggers ART DexCache/quick-compiler SIGSEGV on x86 emulators). Events set `class: "libjavacore"`, `method: "ExecStrings"`. |
| `tamper.debugger_check` | Debugger check | `technique` (`"is_debugger_connected"` \| `"waiting_for_debugger"` \| `"ptrace"`)<br>`returned` (any, optional) |
| `tamper.emulator_check` | Hardware / Build field check | `field` (string, e.g. `"FINGERPRINT"`, `"MODEL"`, `"ro.kernel.qemu"`)<br>`returned` (any, optional) |

### SSL Pinning (T-010)
| Hook | Mechanism | Arguments (`args`) |
|---|---|---|
| `tamper.ssl_pinning` | TrustManager / OkHttp / NetworkSecurityConfig | `mechanism` (`"custom_trustmanager"` \| `"okhttp_certificatepinner"` \| `"network_security_config"`)<br>`hostname` (string, optional)<br>`source` (`"runtime"` \| `"static"`) |

**Runtime OkHttp CertificatePinner example:**
```json
{
  "schema_version": 1,
  "timestamp": "2026-11-02T10:15:03.140+00:00",
  "session_id": "3a1f318a-43dd-44cb-892a-bbaf4515fd68",
  "hook": "tamper.ssl_pinning",
  "class": "okhttp3.CertificatePinner",
  "method": "check",
  "args": {
    "mechanism": "okhttp_certificatepinner",
    "hostname": "api.example.com",
    "source": "runtime"
  },
  "result_summary": "CertificatePinner.check called for api.example.com"
}
```

**Runtime Custom TrustManager example:**
```json
{
  "schema_version": 1,
  "timestamp": "2026-11-02T10:15:03.145+00:00",
  "session_id": "3a1f318a-43dd-44cb-892a-bbaf4515fd68",
  "hook": "tamper.ssl_pinning",
  "class": "com.example.bank.PinnedTrustManager",
  "method": "checkServerTrusted",
  "args": {
    "mechanism": "custom_trustmanager",
    "source": "runtime"
  },
  "result_summary": "Custom TrustManager checkServerTrusted called on com.example.bank.PinnedTrustManager"
}
```

**Static Network Security Config example (PCR-006: no class/method):**
```json
{
  "schema_version": 1,
  "timestamp": "2026-11-02T10:15:03.150+00:00",
  "session_id": "3a1f318a-43dd-44cb-892a-bbaf4515fd68",
  "hook": "tamper.ssl_pinning",
  "args": {
    "mechanism": "network_security_config",
    "source": "static"
  },
  "result_summary": "Network security config certificate pinning detected"
}
```
