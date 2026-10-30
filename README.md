# Frida Suite: Android Crypto & Anti-Tamper Inspection Toolkit

An authorized Android security assessment toolkit built on Frida and Python to automate runtime cryptographic API inspection, native crypto tracking, and anti-tamper / RASP detection on Android applications.

```
+---------------------------------------------------------------------------------------+
|  Frida Suite CLI (Click) -> Session Orchestrator -> Frida Core (Python Bindings)       |
|                                                          |                            |
|                                                          v (Interception)             |
|   Target App Process <=== [crypto.js, crypto_native.js, antitamper.js] <=== Device    |
|           |                                                                           |
|           v (Dispatched Events)                                                       |
|   JSONL Logger (Schema v1) ===> Console Reporter & Jinja2 Report Generator            |
+---------------------------------------------------------------------------------------+
```

> [!CAUTION]
> **Strictly Authorized Testing Only**: This tool is designed solely for authorized security evaluations, vulnerability research, and penetration testing on hardware and software that you own or have explicit, documented authorization to assess. See [SCOPE.md](SCOPE.md).

---

## Features

- **Runtime Crypto Inspection (`crypto.*`)**:
  - Intercepts Java Cryptography Architecture (JCA) APIs: `javax.crypto.Cipher` (transformation, operation mode, secret key hex, IV hex, plaintext/ciphertext lengths and previews).
  - Intercepts HMAC operations via `javax.crypto.Mac` and message digests via `java.security.MessageDigest`.
  - Intercepts cryptographic key generation via `javax.crypto.KeyGenerator` (algorithm, key size, and optional raw key material).
- **Native OpenSSL / BoringSSL Hooks (`crypto.native_*`)**:
  - Intercepts native BoringSSL / OpenSSL JNI crypto entry points (`EVP_EncryptUpdate`, `EVP_DecryptUpdate`) in loaded native libraries (`libcrypto.so`, `libssl.so`).
- **Anti-Tamper & RASP Defense Observation (`tamper.*`)**:
  - **Root Detection**: Intercepts `java.io.File.exists` queries against su/superuser/magisk binaries and `java.lang.Runtime.exec` commands.
  - **Debugger Detection**: Intercepts `android.os.Debug.isDebuggerConnected` and `waitingForDebugger` calls.
  - **Emulator Detection**: Observes `android.os.SystemProperties.get` queries for hypervisor and QEMU artifacts (`ro.kernel.qemu`, etc.).
  - **SSL Pinning Detection**: Intercepts `okhttp3.CertificatePinner.check` (and legacy OkHttp) for target hostnames, dynamically detects custom `javax.net.ssl.X509TrustManager.checkServerTrusted` calls, and statically inspects `network_security_config.xml` for `<pin-set>` declarations.
  - **Non-Intrusive Observation**: Intercepts and logs defense checks without bypassing or modifying return values.
- **Pre-Flight Framework Detection**:
  - Automatically identifies whether target is a Dalvik/ART app, or if it utilizes Flutter, React Native, or Xamarin, logging tool warnings instead of silently failing.
- **Config-Driven Hook Toggling**:
  - Per-hook enablement via `config.yaml`, injecting configuration directly into Frida scripts.
- **Structured JSON Lines Logging**:
  - Full adherence to canonical [docs/EVENT_SCHEMA.md](docs/EVENT_SCHEMA.md) (Schema v1), timestamped in ISO 8601 UTC with microsecond/millisecond precision, truncation tracking, and suppression markers for chatty APIs.
- **Markdown Report Generation**:
  - Compiles session JSONL files into structured Markdown executive summaries (`frida-suite report`).

---

## Architecture

```mermaid
graph LR
    CLI[CLI - Click] --> Orchestrator[Session Orchestrator - Python]
    Orchestrator --> FridaCore[Frida Python Bindings]
    FridaCore --> Device[Rooted Device / Emulator]
    Device --> TargetApp[Target App Process]
    HookScripts[JS Hooks: crypto.js, antitamper.js, crypto_native.js] --> FridaCore
    TargetApp -. hooked calls .-> HookScripts
    HookScripts -. events .-> Orchestrator
    Orchestrator --> Logger[JSONL Logger]
    Logger --> ReportGen[Report Generator - Jinja2]
    ReportGen --> MDReport[session-report.md]
    Config[config.yaml] --> Orchestrator
```

---

## Installation

### Prerequisites
- **Operating System**: Kali Linux, Debian/Ubuntu, or compatible Linux distribution.
- **Python**: Python 3.11+ (tested on Python 3.11 - 3.14).
- **Android Platform Tools**: `adb` installed and available in `PATH`.
- **Frida Target**: Rooted Android device or emulator with matching `frida-server` (version **17.21.0**). See [docs/LAB_SETUP.md](docs/LAB_SETUP.md).

### Setup
```bash
# Clone the repository
git clone https://github.com/omar/frida-suite.git
cd "frida-suite"

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies in editable mode
pip install -e .
```

Verify the installation:
```bash
frida-suite --help
```

---

## Quickstart & Usage

### 1. Inspect Available Hooks
List all supported hooks, categories, and their default activation status:
```bash
frida-suite list-hooks
```

### 2. Spawn an Application (Captures Early Initialization)
Spawning starts the application process under Frida instrumentation immediately, ensuring early crypto setup and initial anti-tamper checks are captured:
```bash
frida-suite spawn com.android.insecurebankv2
```

Optionally pass a static APK or decompiled directory to audit Network Security Config pinning:
```bash
frida-suite spawn com.android.insecurebankv2 --apk /path/to/InsecureBankv2.apk
```

### 3. Attach to an Already Running Application
Attach to an existing process by package name:
```bash
frida-suite attach com.android.insecurebankv2
```

### 4. Custom Configuration & Output Options
Control hook toggles, file locations, and device targets:
```bash
frida-suite attach com.android.insecurebankv2 \
    --config config/default.yaml \
    --out sessions/custom_session.jsonl \
    --device emulator-5554
```

To stop capturing at any time, press `Ctrl+C`. The session finalizes cleanly and outputs a console summary.

### 5. Generate a Markdown Report
Parse any session JSONL file and render a complete Markdown summary:
```bash
# Print to standard output
frida-suite report sessions/com.android.insecurebankv2_20261102-101500.jsonl

# Export to a markdown file
frida-suite report sessions/com.android.insecurebankv2_20261102-101500.jsonl --out report.md
```

### 6. Inspect Sessions in the Offline Web Log Viewer
Launch the local web viewer to visually triage session logs, inspect hex data, and navigate stack traces:
```bash
cd viewer
npm ci
npm run build
npm run preview -- --host 127.0.0.1
```
Open `http://127.0.0.1:4173` in your browser. The viewer runs completely client-side under strict offline CSP (`connect-src 'none'`), keeping sensitive session and key data strictly in local memory. See [viewer/README.md](viewer/README.md) for full details.

#### Public Live Demo
An interactive static demo of the viewer with a bundled sanitized lab session is deployed on GitHub Pages:
[**Launch Live Demo**](https://omar-riadd.github.io/Universal-Frida-Crypto/) *(Runs entirely client-side with `connect-src 'none'`. No log data is ever uploaded or transmitted).*

---

## Configuration (`config/default.yaml`)

Hooks, limits, and sensitivity thresholds can be adjusted in YAML:

```yaml
hooks:
  crypto:
    cipher: true        # javax.crypto.Cipher
    mac: true           # javax.crypto.Mac (HMAC)
    digest: true        # java.security.MessageDigest
    keygen: true        # javax.crypto.KeyGenerator
    native: true        # BoringSSL/OpenSSL EVP_* functions
  antitamper:
    root: true          # File checks, exec commands, su binaries
    debugger: true      # android.os.Debug checks
    emulator: true      # QEMU / hypervisor system properties
    ssl_pinning: true   # OkHttp, Custom TrustManager, Network Security Config

limits:
  max_events_per_hook: 500  # Emits session.suppressed when exceeded
  max_logged_bytes: 512     # Truncates buffers exceeding threshold

security:
  log_raw_keys: false       # Keep raw symmetric key material masked by default
```

---

## Repository Structure

```
.
├── cli/                   # Click CLI command definitions (attach, spawn, report, list-hooks)
├── core/                  # Core engine
│   ├── config.py          # YAML config validation and loader
│   ├── console_reporter.py# Live terminal tally and event reporter
│   ├── framework_detect.py# Pre-flight Dalvik/Flutter/React Native detection
│   ├── hook_loader.py     # Script loader and config injection
│   ├── logger.py          # JSONL event writer with schema v1 enforcement
│   ├── session.py         # Frida device lifecycle manager and orchestrator
│   └── static_analysis.py # Static network_security_config.xml inspector
├── hooks/                 # Frida JavaScript instrumentation scripts
│   ├── antitamper.js      # Root, debugger, emulator, and SSL pinning hooks
│   ├── crypto.js          # Java Cipher, Mac, MessageDigest, KeyGen hooks
│   └── crypto_native.js   # Native BoringSSL/OpenSSL EVP_* hooks
├── report/                # Report generation
│   ├── generator.py       # Session JSONL parser and statistics compiler
│   └── templates/         # Jinja2 templates (session_report.md.j2)
├── config/                # Default configuration files
│   └── default.yaml
├── docs/                  # Documentation
│   ├── EVENT_SCHEMA.md    # Canonical JSONL schema and argument specifications
│   ├── LAB_SETUP.md       # Rooted emulator & frida-server setup guide
│   └── examples/          # Shared golden contract fixture & expected stats
├── viewer/                # Offline static web log viewer (React, TypeScript, Tailwind v4)
│   ├── src/               # UI components, Web Worker parser, and session store
│   ├── tests/             # Unit and Playwright WCAG 2.2 AA accessibility test suites
│   └── README.md          # Viewer documentation & security model
├── tests/                 # Automated pytest suite (78 tests)
├── SCOPE.md               # Authorized testing boundaries and rules
├── pyproject.toml         # Package definition and pinned dependencies
└── README.md
```

---

## Verification & Testing

### 1. Backend Test Suite
Run the full automated pytest suite:
```bash
.venv/bin/pytest -v
```
All 78 unit and integration tests validate CLI syntax, config loading, logger serialization, Node.js hook execution, static XML inspection, and the shared contract golden summary.

### 2. Viewer Test & Build Suite
Verify the web viewer lint, typecheck, unit tests, and static production build:
```bash
cd viewer
npm run lint && npm run typecheck
npm run test -- --run
npm run build
npm run test:e2e
```
