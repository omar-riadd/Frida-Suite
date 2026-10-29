# Lab Setup Guide

## Architecture Overview
The toolkit coordinates host instrumentation scripts with `frida-server` running inside an Android VM, emulator, or rooted physical device.

> [!IMPORTANT]
> The host Frida version and the target `frida-server` version must match exactly.
> Required version: **17.21.0**

## Prerequisites
- **Host**: Kali Linux (or compatible Linux) with Python 3.11+
- **Host Frida**: `frida==17.21.0`, `frida-tools==14.10.4`
- **Android Target**: Rooted device or emulator (Android 7.0 - 14.0+)
- **ADB**: Android Debug Bridge installed and available in `PATH`

## 1. Setting up `frida-server` on Device

1. Determine device CPU architecture:
   ```bash
   adb shell getprop ro.product.cpu.abi
   # e.g., x86_64, arm64-v8a, armeabi-v7a
   ```

2. Download the matching `frida-server` binary (version **17.21.0**) from [Frida Releases](https://github.com/frida/frida/releases/tag/17.21.0):
   ```bash
   # Example for x86_64 emulator:
   wget https://github.com/frida/frida/releases/download/17.21.0/frida-server-17.21.0-android-x86_64.xz
   unxz frida-server-17.21.0-android-x86_64.xz
   mv frida-server-17.21.0-android-x86_64 frida-server
   ```

3. Push and execute `frida-server` with root permissions:
   ```bash
   adb root
   adb push frida-server /data/local/tmp/
   adb shell "chmod 755 /data/local/tmp/frida-server"
   adb shell "/data/local/tmp/frida-server &"
   ```

4. Verify connection from host:
   ```bash
   frida-ls-devices
   frida-ps -U
   ```

## 2. Lab Target Setup: InsecureBankv2
1. Download InsecureBankv2 APK and backend server.
2. Install APK on device:
   ```bash
   adb install InsecureBankv2.apk
   ```
3. Start backend server and configure the app's IP setting to point to the host machine.
