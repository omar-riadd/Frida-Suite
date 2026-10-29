# Authorized Scope & Testing Boundaries

## Authorization Policy
`frida-suite` is designed and intended strictly for authorized security assessments, vulnerability research, and development testing on devices and software that you own or have explicit, documented permission to test.

Any execution against unauthorized targets is strictly prohibited.

## Authorized Targets
The following targets are pre-authorized for testing with this toolkit:

1. **Local Test Devices & Emulators**:
   - Android Virtual Devices (AVD / Android Studio emulator)
   - VirtualBox Android x86 / VM instances
   - Personal physical Android testing devices owned by the operator

2. **Authorized Lab Applications**:
   - `com.android.insecurebankv2` (InsecureBankv2)
   - AndroGoat
   - DVBF (Damn Vulnerable Bank Framework)
   - Custom synthetic test APKs developed in-house

3. **Explicitly Scoped Pentest Targets**:
   - Applications and packages documented in an active, written pentest agreement / rules of engagement.

## Safeguards
- Non-lab packages require explicit `--i-have-authorization` confirmation before attaching.
- Session logs are stored locally only and excluded from version control to prevent accidental data leaks.
