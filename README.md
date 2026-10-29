# Frida Suite

Universal Frida-based Android Crypto & Anti-Tamper Detection Toolkit.

> [!CAUTION]
> **Authorized Testing Only**: This tool is strictly intended for security testing against applications and devices you own or are explicitly authorized to test. See [SCOPE.md](SCOPE.md).

## Features
- **Crypto API Inspection**: Logs transformations, keys, IVs, plaintexts, and ciphertexts for Java crypto APIs (`Cipher`, `Mac`, `MessageDigest`, `KeyGenerator`).
- **Anti-Tamper & RASP Detection**: Logs root detection, debugger detection, emulator checks, and SSL pinning attempts.
- **Structured JSONL Output**: Streamed events with timestamps, stack traces, and argument tracking.
- **Terminal Summary & Markdown Reports**: Instant console visibility and exportable session reports.
- **Offline Web Log Viewer**: Static local viewer to triage sessions safely without network transmission.

## Quickstart

### Prerequisites
- Python 3.11+
- Virtualenv
- Matching `frida-server` on your Android device (see [docs/LAB_SETUP.md](docs/LAB_SETUP.md))

### Installation
```bash
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
pip install -e .
```

### Usage (CLI)
```bash
# Attach to a running package
frida-suite attach com.android.insecurebankv2

# Spawn package from startup
frida-suite spawn com.android.insecurebankv2

# List available hooks
frida-suite list-hooks

# Generate a markdown report
frida-suite report sessions/com.android.insecurebankv2_*.jsonl
```
