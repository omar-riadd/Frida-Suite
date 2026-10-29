# Lab Setup & Device Configuration Guide

This guide details how to configure a rooted Android test environment (Android Studio AVD, Genymotion, or physical hardware) with `frida-server` and verify `frida-suite` against authorized lab applications.

---

## 1. Version Pinning Requirements

To avoid protocol incompatibilities between the Python client on your host and the agent on the Android target, the versions must match exactly:

| Component | Pinned Version | Notes |
|---|---|---|
| **Host Frida Python** | `frida==17.21.0` | Installed in `.venv` |
| **Host Frida Tools** | `frida-tools==14.10.4` | Installed in `.venv` |
| **Target `frida-server`** | `17.21.0` | Downloaded from GitHub releases |

---

## 2. Setting Up an Android Virtual Device (AVD)

### Recommended AVD Configuration:
- **Device Profile**: Pixel 4a or Pixel 6
- **System Image**: Android 11.0 (API 30) or Android 12.0 (API 31) with **Google APIs** (or AOSP).
  > [!TIP]
  > Choose **Google APIs**, NOT **Google Play Store**. Google Play system images are production builds where `adb root` is locked out. Google APIs system images allow `adb root` natively.

### Launching the Emulator:
You can start the emulator via Android Studio GUI or via command line:
```bash
emulator -avd Pixel_4a_API_30 -writable-system -no-snapshot-load &
```

Confirm device connectivity:
```bash
adb devices
```
Expected output:
```text
List of devices attached
emulator-5554    device
```

---

## 3. Installing `frida-server` on Device

### Step 1: Identify Device Architecture
Determine your Android target's CPU ABI:
```bash
adb shell getprop ro.product.cpu.abi
```
Common values:
- `x86_64`: Standard desktop Android Studio emulators (x86_64 host).
- `arm64-v8a`: Apple Silicon / ARM emulators or modern physical Android phones.
- `x86`: 32-bit emulators.
- `armeabi-v7a`: Older 32-bit ARM physical devices.

### Step 2: Download Matching `frida-server`
Download the exact `17.21.0` release package corresponding to your ABI from [Frida GitHub Releases](https://github.com/frida/frida/releases/tag/17.21.0):

```bash
# For x86_64 Emulator:
wget https://github.com/frida/frida/releases/download/17.21.0/frida-server-17.21.0-android-x86_64.xz
unxz frida-server-17.21.0-android-x86_64.xz
mv frida-server-17.21.0-android-x86_64 frida-server

# For ARM64 Physical / Apple Silicon Target:
# wget https://github.com/frida/frida/releases/download/17.21.0/frida-server-17.21.0-android-arm64.xz
# unxz frida-server-17.21.0-android-arm64.xz
# mv frida-server-17.21.0-android-arm64 frida-server
```

### Step 3: Deploy and Execute `frida-server`
Push `frida-server` to `/data/local/tmp/`, grant execute permissions, and launch it in the background as root:
```bash
# Restart adb daemon as root
adb root

# Push binary
adb push frida-server /data/local/tmp/

# Set executable permissions
adb shell chmod 755 /data/local/tmp/frida-server

# Launch frida-server in the background
adb shell "/data/local/tmp/frida-server &"
```

### Step 4: Verify Host-to-Device Frida Communication
From your Kali / host terminal with the virtual environment activated:
```bash
# Verify device enumeration
frida-ls-devices

# Query running processes over USB/AVD
frida-ps -U
```
If you see the list of Android system processes (`system_server`, `zygote`, etc.), `frida-server` is operating correctly.

---

## 4. Lab Target Verification

### Target 1: InsecureBankv2
`InsecureBankv2` is an authorized vulnerable banking application widely used for mobile security testing.

1. **Install APK**:
   ```bash
   adb install InsecureBankv2.apk
   ```
2. **Start Backend Server**:
   ```bash
   cd InsecureBankv2/AndroLabServer
   python app.py
   ```
3. **Configure Endpoint**:
   Launch InsecureBankv2 on the device, enter your host IP address and port (e.g., `10.0.2.2:8888` for standard emulator loopback), and submit.
4. **Hook Verification**:
   - **Root Detection**: Opening the app triggers file checks for `/system/xbin/su` and command execution of `which su`. `frida-suite` captures these under `tamper.root_check`.
   - **Crypto Operations**: Submitting login credentials or initiating transfers invokes `javax.crypto.Cipher` (AES encryption) and hashing. `frida-suite` captures `crypto.cipher_init` (displaying key and IV) and `crypto.cipher_dofinal`.
   - **Report Generation**:
     ```bash
     frida-suite spawn com.android.insecurebankv2 --out sessions/insecurebank.jsonl
     # Perform actions in app, then press Ctrl+C
     frida-suite report sessions/insecurebank.jsonl --out docs/insecurebank_report.md
     ```

### Target 2: Synthetic Shared Contract Fixture
To verify all hooks without spinning up an emulator:
```bash
# Generate report from synthetic contract log
frida-suite report docs/examples/session-example.jsonl
```

---

## 5. Troubleshooting & FAQ

### 1. `frida.ServerNotRunningError`
- **Cause**: `frida-server` is not running or was killed by the Android OOM killer.
- **Fix**: Run `adb root && adb shell "/data/local/tmp/frida-server &"`.

### 2. `Address already in use` or ADB socket conflict
- **Cause**: Host ADB server is bound or network sandboxing isolated port 5037.
- **Fix**: Run `adb kill-server && adb start-server` on the host machine.

### 3. Multiple Devices Connected
- **Cause**: Multiple emulators or physical devices are plugged in simultaneously.
- **Fix**: Specify the target device ID explicitly using `-s` or `--device`:
  ```bash
  frida-suite attach com.example.app --device emulator-5554
  ```

### 4. Non-Dalvik Framework Warning
- **Cause**: Target app uses Flutter, React Native, or Xamarin.
- **Note**: `frida-suite` detects this at startup and logs `session.note` (warning `non_dalvik_framework`). Java-based hooks will not intercept Dart or native engine crypto unless native hooks (`crypto_native.js`) attach to corresponding runtime symbols.
