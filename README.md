<p align="center">
  <img src="docs/images/banner.svg" alt="Frida Suite: runtime crypto and anti-tamper inspection for Android" width="100%">
</p>

<p align="center">
  <a href="https://github.com/omar-riadd/Frida-Suite/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/omar-riadd/Frida-Suite/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776ab?logo=python&logoColor=white">
  <img alt="Frida 17.21" src="https://img.shields.io/badge/frida-17.21-ef6456">
  <img alt="OWASP MASVS v2" src="https://img.shields.io/badge/OWASP-MASVS%20v2-000000">
  <img alt="Tests" src="https://img.shields.io/badge/tests-147%20py%20%C2%B7%20194%20web-2ea44f">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-finds">What it finds</a> ·
  <a href="#reports-and-viewer">Reports</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#engineering-notes">Engineering notes</a> ·
  <a href="docs/EVENT_SCHEMA.md">Event schema</a>
</p>

---

**Frida Suite** instruments an Android app while it runs, records every cryptographic call and
anti-tamper check it makes, and turns that record into **rated findings mapped to OWASP MASVS v2
and CWE**. Each finding points to the exact source line in the app that caused it.

<p align="center">
  <img src="docs/images/analyze-terminal.svg" alt="frida-suite analyze output on the InsecureBankv2 sessions: all-zero IV, hard-coded AES key, and the same key reused across 8 launches, each traced to CryptoClass.java:56" width="100%">
</p>

<sub>Real output on the lab sessions in <a href="sessions/"><code>sessions/</code></a>, recorded against
InsecureBankv2 on an Android emulator with Frida 17.21. The picture is regenerated from the tool's
own formatter by <a href="scripts/render_terminal_svg.py"><code>scripts/render_terminal_svg.py</code></a>.</sub>

> [!CAUTION]
> **Authorized testing only.** Use this tool only on apps and devices you own or are explicitly
> authorized in writing to assess. Packages outside the lab allow-list require
> `--i-have-authorization`. See [SCOPE.md](SCOPE.md).

## Quick start

```bash
git clone https://github.com/omar-riadd/Frida-Suite.git && cd Frida-Suite
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

frida-suite doctor                                        # checks bindings, adb, frida-server
frida-suite spawn com.android.insecurebankv2 --duration 120
frida-suite analyze sessions/                             # every session, cross-launch rules included
frida-suite report sessions/<session>.jsonl -o report.html
```

You need Python 3.11+, `adb`, and a rooted device or emulator running `frida-server` 17.21.0
([lab setup](docs/LAB_SETUP.md)). Node.js is only needed to run the test suite.

<details>
<summary><b>All commands</b></summary>

| Command | Purpose |
|---|---|
| `frida-suite doctor [-s ID]` | Python, Frida bindings, Java bridge, `adb`, device selection and `frida-server` reachability, with a specific message for each failure |
| `frida-suite devices` | Device IDs visible to Frida |
| `frida-suite list-hooks` | Every hook and whether it is enabled |
| `frida-suite spawn PKG` / `attach PKG` | Instrument from launch / attach to a running app. Options: `-s DEVICE`, `-c CONFIG`, `-o OUT.jsonl`, `--apk PATH` (static pinning check), `--duration SECONDS` |
| `frida-suite analyze PATH...` | Findings from session files or directories. `-f text\|json\|sarif`, `-o FILE`, `--fail-on high` (exit 2 for CI gating) |
| `frida-suite report SESSION` | Markdown report, or a self-contained HTML report with `-o report.html` / `-f html` |

`package:com.foo`, the format `adb shell pm list packages` prints, is accepted as is.
</details>

## What it finds

| Rule | Detects | Severity | Standard |
|---|---|---|---|
| `FS-CRYPTO-001` | Block cipher in ECB mode, including a bare `"AES"` (defaults to ECB) | High | MASVS-CRYPTO-1 · CWE-327 |
| `FS-CRYPTO-002` | DES, 3DES, RC4, Blowfish, RC2, PBEWithMD5 | High | MASVS-CRYPTO-1 · CWE-327 |
| `FS-CRYPTO-003` | MD5 / SHA-1 digests and signatures | Medium | MASVS-CRYPTO-1 · CWE-328 |
| `FS-CRYPTO-004` | All-zero IV (critical for GCM) | High / Critical | MASVS-CRYPTO-1 · CWE-329 |
| `FS-CRYPTO-005` | Same IV or nonce reused under the same key | High / Critical | MASVS-CRYPTO-1 · CWE-323 |
| `FS-CRYPTO-006` | Key bytes are printable text (a string literal used as the key) | High | MASVS-CRYPTO-2 · CWE-321 |
| `FS-CRYPTO-007` | The same key in separate app launches | High | MASVS-CRYPTO-2 · CWE-321 |
| `FS-CRYPTO-008` | AES < 128, RSA < 2048, EC < 224 bits | High / Medium | MASVS-CRYPTO-1 · CWE-326 |
| `FS-CRYPTO-009/010` | PBKDF2 below OWASP iteration counts; salt < 16 bytes | High – Low | MASVS-CRYPTO-1 · CWE-916/759 |
| `FS-CRYPTO-011` | Unpadded RSA or PKCS#1 v1.5 encryption | High / Medium | MASVS-CRYPTO-1 · CWE-780 |
| `FS-CRYPTO-012` | Explicit `SecureRandom` seeding | Medium | MASVS-CRYPTO-1 · CWE-337 |
| `FS-NET-001` | Custom `X509TrustManager` (often accept-all) | Medium | MASVS-NETWORK-1 · CWE-295 |
| `FS-NET-002/003` | Certificate pinning observed / not observed | Info / Low | MASVS-NETWORK-2 |
| `FS-RES-001…004` | Root, emulator and debugger detection observed / not observed | Info / Low | MASVS-RESILIENCE-1/4 |
| `FS-CRYPTO-100` | Android Keystore in use | Info | MASVS-CRYPTO-2 |

Every finding carries its evidence: the JSONL line, the timestamp, and the first stack frame that
belongs to the app rather than the platform. "Not observed" findings only cover the code paths the
session exercised, so drive login and sync flows before concluding that a control is missing.

### What is captured

| Layer | Coverage |
|---|---|
| **Java crypto** | `Cipher` (transformation, key, IV / GCM nonce and tag length, the bytes each overload actually consumes and produces, `updateAAD`), `Mac`, `MessageDigest`, `KeyGenerator`, `SecretKeyFactory` (PBKDF2 iterations, salt, key length), `Signature`, `KeyPairGenerator` key sizes, `KeyStore` access, `KeyGenParameterSpec` (purposes, user auth, StrongBox), `SecureRandom` seeding |
| **Native crypto** | BoringSSL / OpenSSL `EVP_EncryptUpdate`, `EVP_DecryptUpdate`, `EVP_AEAD_CTX_seal` / `open` (AES-GCM and ChaCha20-Poly1305, as used by TLS and Conscrypt), including libraries loaded after injection |
| **Anti-tamper** | Root checks at the libc layer (`access`, `stat`, `open`, `readlink`, …) covering Magisk, KernelSU, APatch, Zygisk and LSPosed; command execution; debugger and emulator checks; OkHttp `CertificatePinner`, custom TrustManagers, and `network_security_config.xml` pinning |

Hooks **only observe**. They never change return values or bypass a defense.

**Keys stay out of the logs.** With the default `log_raw_keys: false`, key material, passwords and
seeds are written as `"[redacted]"`. A redacted key still carries an 8-hex-digit fingerprint and a
`key_printable` flag. That is enough to prove a key is a hard-coded string, or that it survives an
app restart, without storing the key itself.

## Reports and viewer

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/images/html-report.png" alt="HTML report with severity tiles, finding cards and fixes">
      <p><b>HTML report</b>: <code>frida-suite report SESSION -o report.html</code>. One offline file
      with severity tiles, finding cards with fixes and collapsible evidence, an activity timeline,
      the busiest hooks and the algorithms observed. Inline SVG and CSS only: no JavaScript, and
      CSP <code>default-src 'none'</code>. Example: <a href="docs/images/sample-report.html"><code>sample-report.html</code></a>.</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/images/viewer-detail.png" alt="Offline viewer timeline with an event's hex key and IV, copy and download buttons, and call stack">
      <p><b>Offline viewer</b>: drop a session onto the React viewer to filter the timeline
      (stack frames included), read hex dumps, copy values as hex or Base64, or save them as
      <code>.bin</code>. It runs entirely in the tab under <code>connect-src 'none'</code>, so session
      data cannot leave the browser.</p>
    </td>
  </tr>
</table>

<p align="center"><img src="docs/images/viewer-overview.png" alt="Viewer overview: crypto calls, tamper checks, algorithms and defenses observed" width="90%"></p>
<p align="center"><sub>Viewer screenshots use the bundled sample session (<code>com.example.bank</code>). Open
<code>/#demo</code> to load it directly.</sub></p>

```bash
cd viewer && npm ci && npm run build && npm run preview -- --host 127.0.0.1
# open http://127.0.0.1:4173/#demo
```

**SARIF and CI.** `frida-suite analyze sessions/ -f sarif -o findings.sarif` produces SARIF 2.1.0
with rule metadata, `security-severity` scores, and locations pointing at session-log lines, ready for
`github/codeql-action/upload-sarif`. Add `--fail-on high` to fail a pipeline on a regression.

## How it works

<p align="center"><img src="docs/images/pipeline.svg" alt="Pipeline: hooks in the target app, JSONL capture, findings engine, then terminal, HTML, SARIF, JSON and viewer outputs" width="100%"></p>

- **Loader.** Each injected script is assembled as the config header, then the Frida 17 Java bridge,
  then [`hooks/_common.js`](hooks/_common.js), then the hook body. `_common.js` gives every hook the
  same event envelope, an in-script rate limit, key redaction and fingerprints, and an
  overload-aware `hookAll()` that calls the captured original rather than re-dispatching.
- **Session.** It ends on its own when the target exits (Frida `detached`). It tears down exactly
  once, even if Ctrl+C lands mid-teardown, and it kills a spawned process that could not be attached.
- **Logger.** It serializes writes from Frida's message thread, batches flushes, and stamps every
  event with the schema version.
- **Findings engine.** [`report/findings.py`](report/findings.py) holds 20 rules over plain event
  dictionaries, so it works on any session file, including logs from older versions.

<details>
<summary><b>Configuration</b> (<code>config/default.yaml</code>)</summary>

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
  max_logged_bytes: 512     # longer buffers are truncated and listed in `truncated`
  max_stack_frames: 32      # Java frames per event; 0 disables stack capture (fastest)

security:
  log_raw_keys: false       # true writes key material, passwords and seeds in clear
```

The event format is specified in [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md).
</details>

## Engineering notes

**A Frida 17 breakage, caught and proven on the real runtime.** Frida 17 removed the static
`Module.findExportByName()`. The original native hook used it, so every lookup threw and nothing was
hooked: all 30 recorded Frida 17.21 sessions contain zero native events. Its unit test mocked the
removed API, which is why it still passed. [`scripts/e2e_native_local.py`](scripts/e2e_native_local.py)
now injects the shipped script into a local process with the real Frida runtime, then makes that
process load OpenSSL *after* injection and encrypt a known plaintext. It passes only if the
late-loaded library was hooked and the plaintext captured. The old hook fails it and the current
one passes; CI runs the check on Windows.

**Testing hooks without a phone.** [`tests/js/fake_frida.js`](tests/js/fake_frida.js) models the
parts of the Java bridge the hooks depend on: classes from `Java.use()`, overloads with
`argumentTypes`, assignable `implementation`s, and callable originals.
[`tests/hookrt.py`](tests/hookrt.py) runs the exact source the loader injects under Node. Those
tests caught real bugs:

- `Cipher.doFinal(byte[] out, int off)` logged the output buffer as plaintext.
- Offset/length overloads logged the whole array instead of the slice.
- A global re-entrancy flag dropped root checks that ran on other threads.
- `"/su"` substring matching flagged paths such as `/sdcard/subtitles`.

**Concurrency.** Frida delivers messages on its own thread. A test with four threads sending
messages during `stop()` reproduced `ValueError: write to closed file`. The logger now shares one
lock between writes and close.

**Untrusted input.** Hostnames, file paths and class names in a session come from the app under
test. The HTML report is autoescaped and tested with an injection payload; the viewer renders no
HTML from session data and blocks all network access.

## Testing

```bash
pytest -q                                   # 147 tests: CLI, session lifecycle, logger, hooks, findings, reports
python scripts/e2e_native_local.py          # native hook against the real Frida runtime
cd viewer && npm run lint && npm run typecheck && npm run test -- --run && npm run build   # 194 tests
```

CI runs the Python suite on Ubuntu (3.11, 3.13), Windows and macOS. It builds the viewer on Ubuntu
and Windows, and runs the real-Frida native check on Windows. Run
[`scripts/capture_screenshots.mjs`](scripts/capture_screenshots.mjs) and
[`scripts/render_terminal_svg.py`](scripts/render_terminal_svg.py) to regenerate the README images.

## Repository layout

```
cli/            attach, spawn, analyze, report, doctor, devices, list-hooks
core/           session lifecycle, thread-safe JSONL logger, config, hook loader, framework detection
hooks/          _common.js, crypto.js, crypto_native.js, antitamper.js
report/         findings.py (rules), formats.py (text/JSON/SARIF), html_report.py, Markdown/HTML templates
viewer/         offline React + TypeScript log viewer
scripts/        e2e_native_local.py, capture_screenshots.mjs, render_terminal_svg.py
tests/          pytest suite and the fake-Frida harness
sessions/       recorded lab sessions, also used as regression fixtures
docs/           EVENT_SCHEMA.md, LAB_SETUP.md, CRASH_INVESTIGATION.md, images/
```

## Limitations

- **Coverage is per session.** Findings only reflect the code paths that ran during the session.
- **Non-Java frameworks.** Java hooks need a Dalvik/ART app. Flutter, React Native and Xamarin apps
  are detected and reported; their crypto runs in other runtimes, but the native hooks still apply.
- **Packed apps.** Apps that load code from packed or dynamically loaded dex files may need hooks on
  their own class loaders, which is not automated yet.
- **Device testing.** The 0.2.0 Java hooks are covered by the harness and by the real-runtime native
  check, but have not yet been re-run on a physical device.

See [CHANGELOG.md](CHANGELOG.md) for what changed in 0.2.0.
