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
- **Absent values**: Hooks omit a field rather than sending `null`; every optional field below may be missing.
- **Key handling**: With `security.log_raw_keys: false`, key material is `"[redacted]"`. Redacted keys still carry `key_fingerprint` (8 hex chars, 32-bit FNV-1a of the key bytes) and `key_printable` (bool, every byte printable ASCII), so reports can detect reuse and hard-coded string keys without storing the key.
- **Stack traces**: At most `limits.max_stack_frames` frames (default 32; `0` omits `stack_trace`).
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
| `crypto.cipher_init` | `Cipher.init` | `transformation` (string, optional)<br>`opmode` (`"ENCRYPT"` \| `"DECRYPT"` \| `"WRAP"` \| `"UNWRAP"` \| `"UNKNOWN"` \| `"OPMODE_<n>"`)<br>`key_algorithm` (string, optional)<br>`key_hex` (string, optional, hex-encoded key if SecretKeySpec, or `"[redacted]"` when `security.log_raw_keys: false`)<br>`key_length` (int, optional, byte length of key)<br>`key_fingerprint` (string, optional)<br>`key_printable` (bool, optional)<br>`key_source` (`"android_keystore"`, optional: key material is not extractable)<br>`iv_hex` (string, optional, from `IvParameterSpec`/`GCMParameterSpec`, or the cipher-generated IV)<br>`iv_source` (`"caller"` \| `"generated"`, optional)<br>`tag_len_bits` (int, optional, GCM)<br>`param_spec` (string, optional) |
| `crypto.cipher_update_aad` | `Cipher.updateAAD` | `input_len` (int)<br>`input_hex` (string, optional) |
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

For `update`/`doFinal`, `input_*` describes the bytes actually consumed (`input[offset, offset+len)` for the offset overloads) and `output_*` the bytes produced, including overloads that write into a caller-supplied buffer and return a count.

### `javax.crypto.SecretKeyFactory` (config `crypto.kdf`)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.kdf_generatesecret` | `SecretKeyFactory.generateSecret` | `algorithm` (string)<br>`iteration_count` (int, optional, PBEKeySpec)<br>`key_length_bits` (int, optional)<br>`salt_len` (int, optional)<br>`salt_hex` (string, optional)<br>`password_len` (int, optional)<br>`password` (string, only when `log_raw_keys: true`)<br>`derived_key_hex` (string or `"[redacted]"`, optional)<br>`key_fingerprint` (string, optional) |

### `java.security.Signature` / `KeyPairGenerator` (config `crypto.signature`)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.signature_init` | `Signature.initSign` / `initVerify` | `algorithm` (string)<br>`mode` (`"SIGN"` \| `"VERIFY"`)<br>`key_algorithm` (string, optional)<br>`key_source` (string, optional) |
| `crypto.signature_sign` | `Signature.sign` | `algorithm` (string)<br>`signature_len` (int) |
| `crypto.signature_verify` | `Signature.verify` | `algorithm` (string)<br>`verified` (bool) |
| `crypto.keypair_generate` | `KeyPairGenerator.generateKeyPair` / `genKeyPair` | `algorithm` (string)<br>`key_bits` (int, optional: RSA modulus or EC field size)<br>`provider` (string, optional) |

### `java.security.KeyStore` / `KeyGenParameterSpec` (config `crypto.keystore`)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.keystore_getinstance` | `KeyStore.getInstance` | `type` (string, e.g. `"AndroidKeyStore"`) |
| `crypto.keystore_access` | `getKey` / `getEntry` / `setEntry` / `setKeyEntry` / `deleteEntry` / `containsAlias` | `operation` (string)<br>`alias` (string, optional)<br>`type` (string, optional)<br>`key_algorithm` (string, optional)<br>`found` (bool, optional, lookups only) |
| `crypto.keystore_keyspec` | `KeyGenParameterSpec.Builder.build` | `alias` (string, optional)<br>`purposes` (string[])<br>`key_size` (int, optional)<br>`block_modes` / `paddings` / `digests` (string[])<br>`user_auth_required` (bool, optional)<br>`randomized_encryption_required` (bool, optional)<br>`strongbox_backed` (bool, optional) |

### `java.security.SecureRandom` (config `crypto.random`)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.securerandom_seed` | `SecureRandom(byte[])` / `setSeed(byte[])` / `setSeed(long)` | `method` (string)<br>`seed_len` (int, bytes)<br>`seed_hex` (string or `"[redacted]"`) |

### Native Crypto (config `crypto.native`)
| Hook | Method Intercepted | Arguments (`args`) |
|---|---|---|
| `crypto.native_evp_update` | `EVP_EncryptUpdate` / `EVP_DecryptUpdate` | `function` (string)<br>`library` (string)<br>`len` (int)<br>`data_hex` (string, optional) |
| `crypto.native_aead` | `EVP_AEAD_CTX_seal` / `EVP_AEAD_CTX_open` (BoringSSL) | `function` (string)<br>`library` (string)<br>`direction` (`"seal"` \| `"open"`)<br>`len` (int, input length)<br>`nonce_hex` (string, optional)<br>`ad_len` (int, optional)<br>`data_hex` (string, optional)<br>`ok` (bool)<br>`output_len` (int, optional)<br>`output_hex` (string, optional) |

Native hooks resolve exports through the Frida 17 `Module` instance API and also hook crypto libraries loaded after injection (`Process.attachModuleObserver`). They emit `session.note` with code `native_crypto_hooked` (libraries hooked) or `native_crypto_absent`.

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
