# Changelog

## 0.2.0 (2026-11-18)

### Fixed
- **Native crypto hooks never installed on Frida 17.** `crypto_native.js` used the static
  `Module.findExportByName()`, which Frida 17 removed; all 30 recorded Frida 17.21 sessions had zero
  native events. Exports now resolve through the `Module` instance; verified against the real Frida
  runtime by `scripts/e2e_native_local.py`.
- **Wrong bytes logged for several `Cipher` overloads.** `doFinal(byte[] out, int off)` logged the
  destination buffer as plaintext input; offset/length overloads logged the whole array; int-returning
  overloads produced an undefined `output_len`.
- **Logger crash during teardown** (`ValueError: write to closed file`) when Frida delivered a message
  while the session was closing. Writes and close now share a lock.
- **Session never ended when the app died**: no `detached` handler, so the tool waited for Ctrl+C.
  It now ends with `target_exited`.
- Ctrl+C handler re-entered `stop()`; suspended processes were left behind when attach failed after spawn.
- Root checks on other threads were dropped by a global re-entrancy flag; `"/su"` substring matching
  flagged unrelated paths such as `/sdcard/subtitles`.
- Repository could not be cloned on Windows (a session log name contained `:`); session file names are
  now sanitized.
- `npm ci` failed on Windows/macOS because a Linux-only Rolldown binary was a direct dependency.
- "Multiple devices connected" was reported when no phone was attached (Frida pseudo-devices).
- Committed build outputs (`*.egg-info`, a stale wheel) removed.

### Added
- `frida-suite analyze`: findings engine mapping sessions to OWASP MASVS v2 and CWE (ECB, broken
  ciphers, zero/reused IVs, hard-coded and cross-launch keys, short keys, weak PBKDF2, RSA padding,
  seeded SecureRandom, TrustManagers, resilience controls) with text/JSON/SARIF output and `--fail-on`.
- Findings section at the top of `frida-suite report`.
- Hooks: `SecretKeyFactory` (PBKDF2 parameters), `Signature`, `KeyPairGenerator`, `KeyStore`,
  `KeyGenParameterSpec`, `SecureRandom` seeding, `Cipher.updateAAD`, BoringSSL `EVP_AEAD_CTX_seal/open`.
- GCM IV and tag length, Android Keystore key detection, redacted-key fingerprints.
- Late-loaded native libraries are hooked via `Process.attachModuleObserver`.
- `frida-suite doctor`, `frida-suite devices`, `--duration`, `package:` prefix accepted.
- `limits.max_stack_frames` (0 disables stack capture); in-script rate limiting and batched log flushes.
- Fake-Frida Node harness (`tests/js/fake_frida.js`) that runs the exact loader-built hook source.
- Viewer: stack-trace search, Base64 copy and `.bin` download, O(1) selection, modal focus trap,
  table semantics, explicit CSP, schemas for the new hooks.
- CI on Ubuntu, Windows and macOS.
