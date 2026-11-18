# Frida Suite: Android Crypto & Anti-Tamper Inspection Toolkit

[![CI](https://github.com/omar-riadd/Frida-Suite/actions/workflows/ci.yml/badge.svg)](https://github.com/omar-riadd/Frida-Suite/actions/workflows/ci.yml)

Frida Suite instruments an Android app at runtime, records every cryptographic call and
anti-tamper check it makes, and turns that record into **rated findings mapped to OWASP MASVS v2
and CWE**, with the exact source line in the app that caused each one.

```text
$ frida-suite analyze sessions/com.android.insecurebankv2_*.jsonl
Findings: 3 high, 1 low, 1 info

[HIGH    ] FS-CRYPTO-004  All-zero initialization vector
           MASVS-CRYPTO-1, CWE-329; 32 occurrence(s)
           - com.android.insecurebankv2_20261116-040806.jsonl:5  AES/CBC/PKCS5Padding opmode=ENCRYPT iv=00000000000000000000000000000000
             at com.android.insecurebankv2.CryptoClass.aes256encrypt(CryptoClass.java:56)
[HIGH    ] FS-CRYPTO-006  Hard-coded key: key bytes are printable text
           MASVS-CRYPTO-2, CWE-321; 32 occurrence(s)
[HIGH    ] FS-CRYPTO-007  Same key used across separate app launches
           MASVS-CRYPTO-2, CWE-321; 8 occurrence(s)
[LOW     ] FS-NET-003     No certificate pinning observed
[INFO    ] FS-RES-001     Root detection observed
```

*(Real output from the lab sessions committed in [`sessions/`](sessions/), recorded against
InsecureBankv2 on an Android emulator with Frida 17.21. Abbreviated.)*

> [!CAUTION]
> **Authorized testing only.** Use this tool only on apps and devices you own or are explicitly
> authorized in writing to assess. Non-lab packages require `--i-have-authorization`. See [SCOPE.md](SCOPE.md).

---

## What it does

| Layer | What is captured |
|---|---|
| **Java crypto** | `Cipher` (transformation, mode, key, IV/GCM nonce and tag length, real input/output bytes for every overload, `updateAAD`), `Mac`, `MessageDigest`, `KeyGenerator`, `SecretKeyFactory` (PBKDF2 iterations, salt, key length), `Signature` sign/verify, `KeyPairGenerator` key sizes, `KeyStore` access and `KeyGenParameterSpec` (purposes, user auth, StrongBox), explicit `SecureRandom` seeding |
| **Native crypto** | BoringSSL/OpenSSL `EVP_EncryptUpdate` / `EVP_DecryptUpdate` and `EVP_AEAD_CTX_seal` / `open` (AES-GCM, ChaCha20-Poly1305 as used by TLS and Conscrypt), including libraries loaded after injection |
| **Anti-tamper / RASP** | Root checks at the libc layer (`access`, `stat`, `open`, `readlink`, …) with Magisk, KernelSU, APatch, Zygisk and LSPosed indicators; command execution; debugger and emulator checks; OkHttp `CertificatePinner`, custom `X509TrustManager`, and static `network_security_config.xml` pinning |
| **Analysis** | 20 rules: ECB, broken ciphers, weak digests, all-zero and reused IVs/nonces, hard-coded keys, keys that survive app restarts, short keys, weak PBKDF2, RSA padding, seeded RNG, TrustManagers, and which resilience controls ran |

Hooks **observe only**: they never change return values or bypass defenses.

### Keys stay out of the logs

With the default `security.log_raw_keys: false`, key material is written as `"[redacted]"`. Each
redacted key still carries an 8-hex-digit fingerprint and a `key_printable` flag, which is enough for
the analyzer to prove a key is a hard-coded string or is reused across launches without ever storing it.

---

## Architecture

```mermaid
graph LR
    CLI[CLI - Click] --> Session[Session orchestrator]
    Session --> Loader[Hook loader]
    Loader -->|CONFIG + Java bridge + _common.js + hook| Frida[Frida 17]
    Frida --> App[Target app process]
    App -. events .-> Session
    Session --> Logger[Thread-safe JSONL logger]
    Logger --> Analyzer[Findings engine<br/>MASVS / CWE]
    Analyzer --> Out[Text / JSON / SARIF / Markdown]
    Logger --> Viewer[Offline web viewer]
```

- **`hooks/_common.js`** is prepended to every hook script and gives them one event envelope, an
  in-script rate limit, key redaction and fingerprints, and an overload-correct `hookAll()`.
- **The session** ends itself when the target exits (`detached` handler), tears down exactly once,
  and kills a spawned process that could not be attached.
- **The logger** serializes writes from Frida's message thread and batches flushes.

---

## Install

Prerequisites: Python 3.11+, Node.js (for the test suite), `adb`, and a rooted device or emulator
running `frida-server` **17.21.0**. See [docs/LAB_SETUP.md](docs/LAB_SETUP.md).

```bash
git clone https://github.com/omar-riadd/Frida-Suite.git
cd Frida-Suite
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
frida-suite doctor
```

`doctor` checks Python, the Frida bindings, the Frida 17 Java bridge and `adb`, then selects the
device and confirms `frida-server` answers (OS version, architecture, process list). It exits
non-zero with a specific message when something is missing, e.g. with no phone attached:

```text
[OK  ] Python >= 3.11: 3.12.10
[OK  ] frida Python bindings: 17.21.0
[OK  ] Frida 17 Java bridge (frida-tools): found
[WARN] adb on PATH: not found (needed to push/start frida-server)
[FAIL] device selected: No Android device found. Connect a device or start an emulator, ...
```

---

## Usage

```bash
frida-suite devices                                   # list device IDs
frida-suite list-hooks                                # every hook and whether it is enabled

frida-suite spawn com.android.insecurebankv2          # start the app under instrumentation
frida-suite attach com.android.insecurebankv2 -s emulator-5554 --duration 120
frida-suite spawn com.android.insecurebankv2 --apk InsecureBankv2.apk   # + static pinning check
```

`package:com.foo` (the format `adb shell pm list packages` prints) is accepted as is. Press Ctrl+C to
stop; the log is finalized either way.

### Turn a session into findings

```bash
frida-suite analyze sessions/app_20261116-040806.jsonl            # console
frida-suite analyze sessions/app_*.jsonl -f json -o findings.json  # several launches together
frida-suite analyze sessions/app_*.jsonl -f sarif -o findings.sarif
frida-suite analyze sessions/app_*.jsonl --fail-on high            # exit 2 if any high/critical
frida-suite report sessions/app_20261116-040806.jsonl -o report.md # Markdown report, findings first
```

Every finding lists the JSONL line, timestamp and the first stack frame that belongs to the app.
SARIF output can be uploaded to GitHub code scanning; `--fail-on` lets a pipeline gate on severity.

| Rule | Detects | Severity | Mapping |
|---|---|---|---|
| FS-CRYPTO-001 | Block cipher in ECB mode, including bare `"AES"` (defaults to ECB) | High | MASVS-CRYPTO-1, CWE-327 |
| FS-CRYPTO-002 | DES, 3DES, RC4, Blowfish, RC2, PBEWithMD5 | High | MASVS-CRYPTO-1, CWE-327 |
| FS-CRYPTO-003 | MD5/SHA-1 digests and signatures | Medium | MASVS-CRYPTO-1, CWE-328 |
| FS-CRYPTO-004 | All-zero IV (critical for GCM) | High/Critical | MASVS-CRYPTO-1, CWE-329 |
| FS-CRYPTO-005 | Same IV reused with the same key | High/Critical | MASVS-CRYPTO-1, CWE-323 |
| FS-CRYPTO-006 | Key bytes are printable text (string literal key) | High | MASVS-CRYPTO-2, CWE-321 |
| FS-CRYPTO-007 | Same key in separate app launches | High | MASVS-CRYPTO-2, CWE-321 |
| FS-CRYPTO-008 | AES < 128, RSA < 2048, EC < 224 bits | High/Medium | MASVS-CRYPTO-1, CWE-326 |
| FS-CRYPTO-009/010 | PBKDF2 below OWASP iteration counts; salt < 16 bytes | High-Low | MASVS-CRYPTO-1, CWE-916/759 |
| FS-CRYPTO-011 | Unpadded RSA or PKCS#1 v1.5 encryption | High/Medium | MASVS-CRYPTO-1, CWE-780 |
| FS-CRYPTO-012 | Explicit `SecureRandom` seeding | Medium | MASVS-CRYPTO-1, CWE-337 |
| FS-NET-001 | Custom `X509TrustManager` | Medium | MASVS-NETWORK-1, CWE-295 |
| FS-NET-002/003 | Pinning observed / not observed | Info/Low | MASVS-NETWORK-2 |
| FS-RES-001…004 | Root, emulator and debugger detection observed / not observed | Info/Low | MASVS-RESILIENCE-1/4 |
| FS-CRYPTO-100 | Android Keystore in use | Info | MASVS-CRYPTO-2 |

"Not observed" findings only cover code paths exercised during the session; drive login and sync
flows before concluding a control is missing.

### Offline web viewer

```bash
cd viewer && npm ci && npm run build && npm run preview -- --host 127.0.0.1
```

Drop a session `.jsonl` onto `http://127.0.0.1:4173` to filter the timeline (including stack
frames), inspect hex dumps, copy values as hex or Base64, or save them as `.bin`. The viewer runs
entirely in the browser under a CSP with `connect-src 'none'`, so session data cannot leave the
tab. [`.github/workflows/pages.yml`](.github/workflows/pages.yml) publishes it with a bundled sample
session once GitHub Pages is enabled for the repository. Details in [viewer/README.md](viewer/README.md).

---

## Configuration (`config/default.yaml`)

```yaml
hooks:
  crypto:
    cipher: true      # javax.crypto.Cipher
    mac: true         # javax.crypto.Mac
    digest: true      # java.security.MessageDigest
    keygen: true      # javax.crypto.KeyGenerator
    kdf: true         # SecretKeyFactory / PBKDF2 parameters
    signature: true   # Signature sign/verify, KeyPairGenerator
    keystore: true    # KeyStore access, KeyGenParameterSpec
    random: true      # SecureRandom explicit seeding
    native: true      # BoringSSL/OpenSSL EVP_* and EVP_AEAD_*
  antitamper:
    root: true
    root_exec: true
    debugger: true
    emulator: true
    ssl_pinning: true

limits:
  max_events_per_hook: 500  # then one session.suppressed marker; hooks stop sending in-script
  max_logged_bytes: 512     # buffers beyond this are truncated and listed in `truncated`
  max_stack_frames: 32      # Java frames per event; 0 disables stack capture (fastest)

security:
  log_raw_keys: false       # true writes key material, passwords and seeds in clear
```

The event format is specified in [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md).

---

## Testing

```bash
pytest -q                                        # 139 tests
python scripts/e2e_native_local.py               # native hook on the real Frida runtime
cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build   # 192 tests
```

- **Hook behaviour without a device.** [`tests/js/fake_frida.js`](tests/js/fake_frida.js) models
  `Java.use()` classes whose overloads expose `argumentTypes`, assignable `implementation`s and
  callable originals. [`tests/hookrt.py`](tests/hookrt.py) runs the *exact* source the loader injects
  (config header, Java bridge, `_common.js`, hook) under Node, so tests cover what ships.
- **Real-runtime check.** [`scripts/e2e_native_local.py`](scripts/e2e_native_local.py) injects the
  native hook into a local process with real Frida, then makes that process load OpenSSL and encrypt
  a known plaintext. It passes only if the late-loaded library is hooked and the plaintext captured.
  The 0.1.0 hook fails it, which is how the Frida 17 API breakage in [CHANGELOG.md](CHANGELOG.md) was confirmed.
- **Regression on real data.** The analyzer is tested against a recorded InsecureBankv2 session.
- CI runs on Ubuntu, Windows and macOS.

---

## Repository layout

```
cli/            Click commands: attach, spawn, analyze, report, doctor, devices, list-hooks
core/           session lifecycle, thread-safe JSONL logger, config, hook loader, framework detection
hooks/          _common.js (shared helpers), crypto.js, crypto_native.js, antitamper.js
report/         findings.py (rules), formats.py (text/JSON/SARIF), generator.py + Markdown template
viewer/         offline React/TypeScript log viewer
scripts/        e2e_native_local.py
tests/          pytest suite, tests/js/fake_frida.js harness
sessions/       recorded lab sessions used as fixtures
docs/           EVENT_SCHEMA.md, LAB_SETUP.md, CRASH_INVESTIGATION.md
```

## Limitations

- Java hooks need a Dalvik/ART app; Flutter, React Native and Xamarin apps are detected and reported,
  but their crypto runs in other runtimes (native hooks still apply).
- Apps that load classes from packed or dynamically loaded dex files may need hooks on their own
  class loaders; this is not automated yet.
- Findings reflect only the code paths exercised during the session.
