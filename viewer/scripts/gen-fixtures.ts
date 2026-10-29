import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { EventEnvelope } from '../src/lib/schema.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const fixturesDir = path.resolve(__dirname, '../fixtures');

if (!fs.existsSync(fixturesDir)) {
  fs.mkdirSync(fixturesDir, { recursive: true });
}

const SESSION_ID = '3a1f318a-43dd-44cb-892a-bbaf4515fd68';

function writeLines(filename: string, lines: (string | EventEnvelope)[]): void {
  const filePath = path.join(fixturesDir, filename);
  const content = lines
    .map((line) => (typeof line === 'string' ? line : JSON.stringify(line)))
    .join('\n') + '\n';
  fs.writeFileSync(filePath, content, 'utf8');
  console.log(`Generated ${filename} (${lines.length} lines)`);
}

function makeTimestamp(baseSecond: number, millis: number = 0): string {
  const sec = String(baseSecond).padStart(2, '0');
  const ms = String(millis).padStart(3, '0');
  return `2026-11-02T10:15:${sec}.${ms}+00:00`;
}

// 1. Small fixture: ~40 events covering all hooks, lifecycle, suppression, notes, truncation
function generateSmall(): EventEnvelope[] {
  const events: EventEnvelope[] = [];
  let sec = 0;

  // Session start
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 100),
    session_id: SESSION_ID,
    hook: 'session.start',
    args: {
      package: 'com.example.bank',
      device_id: 'emulator-5554',
      mode: 'attach',
      framework: 'dalvik',
      tool_version: '0.1.0',
      frida_version: '17.21.0',
      limits: { max_events_per_hook: 500, max_logged_bytes: 512 },
      log_raw_keys: true,
      enabled_hooks: [
        'cipher',
        'mac',
        'digest',
        'keygen',
        'native_crypto',
        'root_check',
        'debugger_check',
        'emulator_check',
        'ssl_pinning',
      ],
    },
    result_summary: 'Attached to com.example.bank (dalvik)',
  });

  // Tool note
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 200),
    session_id: SESSION_ID,
    hook: 'session.note',
    args: {
      level: 'warning',
      code: 'native_crypto_absent',
      message: 'Native crypto library/symbols not detected in process.',
    },
    result_summary: 'Native crypto library/symbols not detected in process.',
  });

  // Crypto: Cipher lifecycle (AES/CBC/PKCS5Padding)
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 10),
    session_id: SESSION_ID,
    hook: 'crypto.cipher_getinstance',
    class: 'javax.crypto.Cipher',
    method: 'getInstance',
    args: { transformation: 'AES/CBC/PKCS5Padding' },
    result_summary: 'Cipher.getInstance(AES/CBC/PKCS5Padding)',
    stack_trace: ['com.example.bank.crypto.AesUtil.encrypt(AesUtil.java:24)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 20),
    session_id: SESSION_ID,
    hook: 'crypto.cipher_init',
    class: 'javax.crypto.Cipher',
    method: 'init',
    args: {
      transformation: 'AES/CBC/PKCS5Padding',
      opmode: 'ENCRYPT',
      key_algorithm: 'AES',
      key_hex: '00112233445566778899aabbccddeeff',
      iv_hex: '0102030405060708090a0b0c0d0e0f10',
    },
    result_summary: 'Cipher.init(ENCRYPT, AES, 16 bytes key, 16 bytes IV)',
    stack_trace: ['com.example.bank.crypto.AesUtil.encrypt(AesUtil.java:28)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 30),
    session_id: SESSION_ID,
    hook: 'crypto.cipher_update',
    class: 'javax.crypto.Cipher',
    method: 'update',
    args: {
      transformation: 'AES/CBC/PKCS5Padding',
      input_len: 32,
      output_len: 32,
      input_hex: '48656c6c6f20576f726c64210000000048656c6c6f20576f726c642100000000',
      output_hex: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
    },
    result_summary: 'Cipher.update: 32 in -> 32 out',
    stack_trace: ['com.example.bank.crypto.AesUtil.encrypt(AesUtil.java:32)'],
  });

  // Truncated cipher_dofinal
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 40),
    session_id: SESSION_ID,
    hook: 'crypto.cipher_dofinal',
    class: 'javax.crypto.Cipher',
    method: 'doFinal',
    args: {
      transformation: 'AES/CBC/PKCS5Padding',
      input_len: 1024,
      output_len: 1040,
      input_hex: '61'.repeat(512),
      output_hex: '62'.repeat(512),
    },
    result_summary: 'Cipher.doFinal: 1024 in -> 1040 out',
    stack_trace: ['com.example.bank.crypto.AesUtil.encrypt(AesUtil.java:35)'],
    truncated: ['args.input_hex', 'args.output_hex'],
  });

  // Decryption cipher
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 50),
    session_id: SESSION_ID,
    hook: 'crypto.cipher_init',
    class: 'javax.crypto.Cipher',
    method: 'init',
    args: {
      transformation: 'AES/GCM/NoPadding',
      opmode: 'DECRYPT',
      key_algorithm: 'AES',
      key_hex: '00112233445566778899aabbccddeeff',
      iv_hex: '0102030405060708090a0b0c',
    },
    result_summary: 'Cipher.init(DECRYPT, AES, 16 bytes key, 12 bytes IV)',
    stack_trace: ['com.example.bank.crypto.AesUtil.decrypt(AesUtil.java:55)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 60),
    session_id: SESSION_ID,
    hook: 'crypto.cipher_dofinal',
    class: 'javax.crypto.Cipher',
    method: 'doFinal',
    args: {
      transformation: 'AES/GCM/NoPadding',
      input_len: 48,
      output_len: 32,
      input_hex: 'abcdef'.repeat(16),
      output_hex: 'feedface'.repeat(8),
    },
    result_summary: 'Cipher.doFinal: 48 in -> 32 out',
    stack_trace: ['com.example.bank.crypto.AesUtil.decrypt(AesUtil.java:60)'],
  });

  // Crypto: Mac (HmacSHA256)
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 70),
    session_id: SESSION_ID,
    hook: 'crypto.mac_getinstance',
    class: 'javax.crypto.Mac',
    method: 'getInstance',
    args: { algorithm: 'HmacSHA256' },
    result_summary: 'Mac.getInstance(HmacSHA256)',
    stack_trace: ['com.example.bank.crypto.HmacUtil.compute(HmacUtil.java:18)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 80),
    session_id: SESSION_ID,
    hook: 'crypto.mac_init',
    class: 'javax.crypto.Mac',
    method: 'init',
    args: {
      algorithm: 'HmacSHA256',
      key_hex: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    },
    result_summary: 'Mac.init(HmacSHA256, 16 bytes key)',
    stack_trace: ['com.example.bank.crypto.HmacUtil.compute(HmacUtil.java:22)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 90),
    session_id: SESSION_ID,
    hook: 'crypto.mac_dofinal',
    class: 'javax.crypto.Mac',
    method: 'doFinal',
    args: {
      algorithm: 'HmacSHA256',
      input_len: 64,
      output_hex: '5b927a7c2e3d4f8a1b0c9e8d7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a',
    },
    result_summary: 'Mac.doFinal(HmacSHA256): 32 bytes tag',
    stack_trace: ['com.example.bank.crypto.HmacUtil.compute(HmacUtil.java:26)'],
  });

  // Crypto: MessageDigest (SHA-256 and MD5)
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 100),
    session_id: SESSION_ID,
    hook: 'crypto.digest_getinstance',
    class: 'java.security.MessageDigest',
    method: 'getInstance',
    args: { algorithm: 'SHA-256' },
    result_summary: 'MessageDigest.getInstance(SHA-256)',
    stack_trace: ['com.example.bank.crypto.HashUtil.sha256(HashUtil.java:12)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 110),
    session_id: SESSION_ID,
    hook: 'crypto.digest_digest',
    class: 'java.security.MessageDigest',
    method: 'digest',
    args: {
      algorithm: 'SHA-256',
      input_len: 14,
      input_hex: '757365723a70617373776f7264',
      output_hex: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
    },
    result_summary: 'MessageDigest.digest(SHA-256): 32 bytes digest',
    stack_trace: ['com.example.bank.crypto.HashUtil.sha256(HashUtil.java:16)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 120),
    session_id: SESSION_ID,
    hook: 'crypto.digest_getinstance',
    class: 'java.security.MessageDigest',
    method: 'getInstance',
    args: { algorithm: 'MD5' },
    result_summary: 'MessageDigest.getInstance(MD5)',
    stack_trace: ['com.example.bank.crypto.HashUtil.md5(HashUtil.java:30)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 130),
    session_id: SESSION_ID,
    hook: 'crypto.digest_digest',
    class: 'java.security.MessageDigest',
    method: 'digest',
    args: {
      algorithm: 'MD5',
      input_len: 8,
      input_hex: '7465737464617461',
      output_hex: '1bc29b36f623ba82aaf6724fd3b16718',
    },
    result_summary: 'MessageDigest.digest(MD5): 16 bytes digest',
    stack_trace: ['com.example.bank.crypto.HashUtil.md5(HashUtil.java:34)'],
  });

  // Crypto: KeyGenerator (AES and HmacSHA256)
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 140),
    session_id: SESSION_ID,
    hook: 'crypto.keygen_getinstance',
    class: 'javax.crypto.KeyGenerator',
    method: 'getInstance',
    args: { algorithm: 'AES' },
    result_summary: 'KeyGenerator.getInstance(AES)',
    stack_trace: ['com.example.bank.crypto.KeyManager.newKey(KeyManager.java:15)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 150),
    session_id: SESSION_ID,
    hook: 'crypto.keygen_generatekey',
    class: 'javax.crypto.KeyGenerator',
    method: 'generateKey',
    args: {
      algorithm: 'AES',
      key_size: 256,
      key_hex: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
    },
    result_summary: 'KeyGenerator.generateKey(AES, 256 bits)',
    stack_trace: ['com.example.bank.crypto.KeyManager.newKey(KeyManager.java:19)'],
  });

  // Native crypto EVP update
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 160),
    session_id: SESSION_ID,
    hook: 'crypto.native_evp_update',
    class: 'libcrypto.so',
    method: 'EVP_EncryptUpdate',
    args: {
      function: 'EVP_EncryptUpdate',
      library: 'libcrypto.so',
      len: 64,
      data_hex: 'deadbeef'.repeat(16),
    },
    result_summary: 'EVP_EncryptUpdate(libcrypto.so, 64 bytes)',
  });

  // Tamper: Root checks
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 170),
    session_id: SESSION_ID,
    hook: 'tamper.root_check',
    class: 'java.io.File',
    method: 'exists',
    args: {
      technique: 'file_exists',
      path: '/system/xbin/su',
      returned: false,
    },
    result_summary: 'Root check: File.exists(/system/xbin/su) -> false',
    stack_trace: ['com.example.bank.security.RootDetect.checkFiles(RootDetect.java:45)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 180),
    session_id: SESSION_ID,
    hook: 'tamper.root_check',
    class: 'java.io.File',
    method: 'exists',
    args: {
      technique: 'file_exists',
      path: '/system/app/Superuser.apk',
      returned: false,
    },
    result_summary: 'Root check: File.exists(/system/app/Superuser.apk) -> false',
    stack_trace: ['com.example.bank.security.RootDetect.checkFiles(RootDetect.java:46)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 190),
    session_id: SESSION_ID,
    hook: 'tamper.root_check',
    class: 'java.lang.Runtime',
    method: 'exec',
    args: {
      technique: 'exec',
      command: 'which su',
      returned: 'exit code 1',
    },
    result_summary: 'Root check: Runtime.exec(which su) -> exit code 1',
    stack_trace: ['com.example.bank.security.RootDetect.checkSu(RootDetect.java:62)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 200),
    session_id: SESSION_ID,
    hook: 'tamper.root_check',
    class: 'android.os.Build',
    method: 'TAGS',
    args: {
      technique: 'build_tags',
      returned: 'release-keys',
    },
    result_summary: 'Root check: Build.TAGS -> release-keys',
    stack_trace: ['com.example.bank.security.RootDetect.checkTags(RootDetect.java:70)'],
  });

  // Tamper: Debugger checks
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 210),
    session_id: SESSION_ID,
    hook: 'tamper.debugger_check',
    class: 'android.os.Debug',
    method: 'isDebuggerConnected',
    args: {
      technique: 'is_debugger_connected',
      returned: false,
    },
    result_summary: 'Debugger check: Debug.isDebuggerConnected() -> false',
    stack_trace: ['com.example.bank.security.AntiDebug.detect(AntiDebug.java:21)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 220),
    session_id: SESSION_ID,
    hook: 'tamper.debugger_check',
    class: 'android.os.Debug',
    method: 'waitingForDebugger',
    args: {
      technique: 'waiting_for_debugger',
      returned: false,
    },
    result_summary: 'Debugger check: Debug.waitingForDebugger() -> false',
    stack_trace: ['com.example.bank.security.AntiDebug.detect(AntiDebug.java:22)'],
  });

  // Tamper: Emulator check
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 230),
    session_id: SESSION_ID,
    hook: 'tamper.emulator_check',
    class: 'android.os.Build',
    method: 'FINGERPRINT',
    args: {
      field: 'FINGERPRINT',
      returned: 'google/sdk_gphone64_x86_64/emu64x:13/TE1A.220922.010/9245100:user/release-keys',
    },
    result_summary: 'Emulator check: Build.FINGERPRINT inspection',
    stack_trace: ['com.example.bank.security.EmuDetect.check(EmuDetect.java:34)'],
  });

  // Tamper: SSL Pinning
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 240),
    session_id: SESSION_ID,
    hook: 'tamper.ssl_pinning',
    class: 'okhttp3.CertificatePinner',
    method: 'check',
    args: {
      mechanism: 'okhttp_certificatepinner',
      hostname: 'api.example.com',
      source: 'runtime',
    },
    result_summary: 'CertificatePinner.check called for api.example.com',
    stack_trace: ['okhttp3.internal.connection.RealConnection.connectTls(RealConnection.kt:379)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 250),
    session_id: SESSION_ID,
    hook: 'tamper.ssl_pinning',
    class: 'com.example.bank.security.PinnedTrustManager',
    method: 'checkServerTrusted',
    args: {
      mechanism: 'custom_trustmanager',
      source: 'runtime',
    },
    result_summary: 'Custom TrustManager checkServerTrusted called',
    stack_trace: ['com.android.org.conscrypt.Platform.checkServerTrusted(Platform.java:252)'],
  });

  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 260),
    session_id: SESSION_ID,
    hook: 'tamper.ssl_pinning',
    args: {
      mechanism: 'network_security_config',
      source: 'static',
    },
    result_summary: 'Network security config certificate pinning detected',
  });

  // Additional crypto calls to reach ~40 total events
  for (let i = 0; i < 10; i++) {
    events.push({
      schema_version: 1,
      timestamp: makeTimestamp(sec++, 270 + i),
      session_id: SESSION_ID,
      hook: 'crypto.cipher_update',
      class: 'javax.crypto.Cipher',
      method: 'update',
      args: {
        transformation: 'AES/CBC/PKCS5Padding',
        input_len: 16,
        output_len: 16,
        input_hex: '0123456789abcdef0123456789abcdef',
        output_hex: 'fedcba9876543210fedcba9876543210',
      },
      result_summary: `Cipher.update loop block #${i + 1}`,
      stack_trace: ['com.example.bank.crypto.AesUtil.stream(AesUtil.java:88)'],
    });
  }

  // Hook suppression marker
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec++, 290),
    session_id: SESSION_ID,
    hook: 'session.suppressed',
    args: {
      target_hook: 'crypto.cipher_update',
      limit: 500,
    },
    result_summary: 'Suppressed further crypto.cipher_update events (limit 500 reached)',
  });

  // Session end
  const nonSessionCount = events.filter((e) => !e.hook.startsWith('session.')).length;
  events.push({
    schema_version: 1,
    timestamp: makeTimestamp(sec, 300),
    session_id: SESSION_ID,
    hook: 'session.end',
    args: {
      reason: 'normal',
      events_written: nonSessionCount,
    },
    result_summary: `Session complete. ${nonSessionCount} events recorded.`,
  });

  return events;
}

// 2. Malformed fixture: mix of valid events and exactly 5 distinct bad lines
function generateMalformed(): (string | EventEnvelope)[] {
  const base = generateSmall().slice(0, 10);
  const result: (string | EventEnvelope)[] = [];

  // Add 3 valid events
  result.push(base[0], base[1], base[2]);

  // Bad line 1: JSON syntax error
  result.push('{"schema_version": 1, "timestamp": "2026-11-02T10:15:00.000+00:00", "broken json');

  // Add 2 valid events
  result.push(base[3], base[4]);

  // Bad line 2: Missing hook
  result.push(
    JSON.stringify({
      schema_version: 1,
      timestamp: '2026-11-02T10:15:05.000+00:00',
      session_id: SESSION_ID,
      args: {},
    }),
  );

  // Add 1 valid event
  result.push(base[5]);

  // Bad line 3: Missing timestamp
  result.push(
    JSON.stringify({
      schema_version: 1,
      session_id: SESSION_ID,
      hook: 'crypto.cipher_getinstance',
      args: { transformation: 'AES/CBC/PKCS5Padding' },
    }),
  );

  // Add 1 valid event
  result.push(base[6]);

  // Bad line 4: Missing session_id
  result.push(
    JSON.stringify({
      schema_version: 1,
      timestamp: '2026-11-02T10:15:07.000+00:00',
      hook: 'crypto.cipher_init',
      args: { opmode: 'ENCRYPT' },
    }),
  );

  // Add 1 valid event
  result.push(base[7]);

  // Bad line 5: Non-object JSON primitive
  result.push('"just a raw json string instead of an envelope object"');

  // Add remaining valid events
  result.push(base[8], base[9]);

  return result;
}

// 3. Unknown-hook fixture: valid envelope, unrecognized hook names
function generateUnknownHook(): EventEnvelope[] {
  return [
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:00.000+00:00',
      session_id: SESSION_ID,
      hook: 'session.start',
      args: {
        package: 'com.example.unknown',
        device_id: 'emulator-5554',
        mode: 'attach',
        framework: 'unknown',
        tool_version: '0.1.0',
        frida_version: '17.21.0',
        limits: { max_events_per_hook: 500, max_logged_bytes: 512 },
        log_raw_keys: false,
        enabled_hooks: ['custom_crypto'],
      },
      result_summary: 'Attached to com.example.unknown',
    },
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:01.000+00:00',
      session_id: SESSION_ID,
      hook: 'custom.proprietary_cipher',
      class: 'com.example.unknown.SecurityEngine',
      method: 'scramble',
      args: {
        cipher_mode: 'quantum_safe_lattice',
        rounds: 12,
        seed_hex: 'beefcafe01020304',
      },
      result_summary: 'Custom scramble executed',
      stack_trace: ['com.example.unknown.SecurityEngine.scramble(SecurityEngine.java:99)'],
    },
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:02.000+00:00',
      session_id: SESSION_ID,
      hook: 'device.jailbreak_survey',
      class: 'com.example.unknown.Guardian',
      method: 'inspect',
      args: {
        heuristics_passed: false,
        flag: 42,
      },
      result_summary: 'Jailbreak heuristics inspect',
    },
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:03.000+00:00',
      session_id: SESSION_ID,
      hook: 'session.end',
      args: {
        reason: 'normal',
        events_written: 2,
      },
      result_summary: 'Session complete. 2 events recorded.',
    },
  ];
}

// 4. Flutter fixture: framework flutter, non_dalvik note, no Java hooks
function generateFlutter(): EventEnvelope[] {
  return [
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:00.000+00:00',
      session_id: SESSION_ID,
      hook: 'session.start',
      args: {
        package: 'com.example.flutterapp',
        device_id: 'emulator-5554',
        mode: 'spawn',
        framework: 'flutter',
        tool_version: '0.1.0',
        frida_version: '17.21.0',
        limits: { max_events_per_hook: 500, max_logged_bytes: 512 },
        log_raw_keys: false,
        enabled_hooks: ['cipher', 'mac', 'digest', 'keygen'],
      },
      result_summary: 'Spawned com.example.flutterapp (flutter)',
    },
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:00.050+00:00',
      session_id: SESSION_ID,
      hook: 'session.note',
      args: {
        level: 'warning',
        code: 'non_dalvik_framework',
        message: 'Non-Dalvik framework detected (flutter); Java-based hooks will not fire.',
      },
      result_summary: 'Non-Dalvik framework detected (flutter); Java-based hooks will not fire.',
    },
    {
      schema_version: 1,
      timestamp: '2026-11-02T10:15:10.000+00:00',
      session_id: SESSION_ID,
      hook: 'session.end',
      args: {
        reason: 'normal',
        events_written: 0,
      },
      result_summary: 'Session complete. 0 events recorded.',
    },
  ];
}

// 5. Old-format fixture: no schema_version, no session.* markers
function generateOldFormat(): Record<string, unknown>[] {
  return [
    {
      timestamp: '2026-10-15T09:00:01.100+00:00',
      session_id: 'legacy-session-999',
      hook: 'crypto.cipher_init',
      class: 'javax.crypto.Cipher',
      method: 'init',
      args: {
        transformation: 'AES/ECB/PKCS5Padding',
        opmode: 'ENCRYPT',
        key_hex: '000102030405060708090a0b0c0d0e0f',
      },
      result_summary: 'Cipher.init(ENCRYPT, AES/ECB/PKCS5Padding)',
      stack_trace: ['com.example.legacy.Crypto.init(Crypto.java:10)'],
    },
    {
      timestamp: '2026-10-15T09:00:01.120+00:00',
      session_id: 'legacy-session-999',
      hook: 'crypto.cipher_dofinal',
      class: 'javax.crypto.Cipher',
      method: 'doFinal',
      args: {
        transformation: 'AES/ECB/PKCS5Padding',
        input_len: 16,
        output_len: 16,
        input_hex: '30313233343536373839616263646566',
        output_hex: '9f8e7d6c5b4a39281706f5e4d3c2b1a0',
      },
      result_summary: 'Cipher.doFinal: 16 in -> 16 out',
      stack_trace: ['com.example.legacy.Crypto.encrypt(Crypto.java:15)'],
    },
    {
      timestamp: '2026-10-15T09:00:02.000+00:00',
      session_id: 'legacy-session-999',
      hook: 'tamper.root_check',
      class: 'java.io.File',
      method: 'exists',
      args: {
        technique: 'file_exists',
        path: '/system/bin/su',
        returned: false,
      },
      result_summary: 'Root check: File.exists(/system/bin/su) -> false',
    },
  ];
}

// 6. Large fixture: 50,000 events on demand
function generateLarge(filePath: string): void {
  console.log('Generating large fixture (50,000 events)...');
  const stream = fs.createWriteStream(filePath, { flags: 'w', encoding: 'utf8' });

  // Session start
  const start: EventEnvelope = {
    schema_version: 1,
    timestamp: '2026-11-02T10:00:00.000+00:00',
    session_id: SESSION_ID,
    hook: 'session.start',
    args: {
      package: 'com.example.stress',
      device_id: 'emulator-5554',
      mode: 'attach',
      framework: 'dalvik',
      tool_version: '0.1.0',
      frida_version: '17.21.0',
      limits: { max_events_per_hook: 100000, max_logged_bytes: 512 },
      log_raw_keys: false,
      enabled_hooks: ['cipher', 'mac', 'digest'],
    },
    result_summary: 'Stress test session start',
  };
  stream.write(JSON.stringify(start) + '\n');

  const baseSec = 1700000000;
  for (let i = 1; i <= 49998; i++) {
    const timestamp = new Date((baseSec + Math.floor(i / 10)) * 1000 + (i % 1000)).toISOString();
    const event: EventEnvelope = {
      schema_version: 1,
      timestamp,
      session_id: SESSION_ID,
      hook: i % 2 === 0 ? 'crypto.cipher_update' : 'crypto.digest_digest',
      class: i % 2 === 0 ? 'javax.crypto.Cipher' : 'java.security.MessageDigest',
      method: i % 2 === 0 ? 'update' : 'digest',
      args:
        i % 2 === 0
          ? {
              transformation: 'AES/CBC/PKCS5Padding',
              input_len: 32,
              output_len: 32,
              input_hex: '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
            }
          : {
              algorithm: 'SHA-256',
              input_len: 16,
              output_hex: '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8',
            },
      result_summary: `Event #${i}`,
    };
    stream.write(JSON.stringify(event) + '\n');
  }

  // Session end
  const end: EventEnvelope = {
    schema_version: 1,
    timestamp: '2026-11-02T10:30:00.000+00:00',
    session_id: SESSION_ID,
    hook: 'session.end',
    args: {
      reason: 'normal',
      events_written: 49998,
    },
    result_summary: 'Stress test session end',
  };
  stream.write(JSON.stringify(end) + '\n');
  stream.end();
  console.log(`Generated large.jsonl (50,000 lines)`);
}

// Main execution
function main(): void {
  writeLines('small.jsonl', generateSmall());
  writeLines('malformed.jsonl', generateMalformed());
  writeLines('unknown-hook.jsonl', generateUnknownHook());
  writeLines('flutter.jsonl', generateFlutter());
  writeLines('old-format.jsonl', generateOldFormat() as EventEnvelope[]);

  if (process.argv.includes('--large')) {
    generateLarge(path.join(fixturesDir, 'large.jsonl'));
  }
}

main();
