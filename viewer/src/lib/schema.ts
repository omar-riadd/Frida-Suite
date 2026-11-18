import { z } from 'zod';

/**
 * Top-level lenient envelope schema for log events.
 * Accepts extra fields via passthrough for forwards-compatibility.
 */
export const EventEnvelopeSchema = z
  .object({
    schema_version: z.number().int().optional(),
    timestamp: z.string().min(1),
    session_id: z.string().min(1),
    hook: z.string().min(1),
    class: z.string().optional(),
    method: z.string().optional(),
    args: z.record(z.unknown()).default({}),
    result_summary: z.string().optional(),
    stack_trace: z.array(z.string()).optional(),
    truncated: z.array(z.string()).optional(),
  })
  .passthrough();

export type EventEnvelope = z.infer<typeof EventEnvelopeSchema>;

// Session Lifecycle Args Schemas
export const SessionStartArgsSchema = z.object({
  package: z.string(),
  device_id: z.string(),
  mode: z.enum(['attach', 'spawn']),
  framework: z.enum(['dalvik', 'flutter', 'react_native', 'xamarin', 'unknown']),
  tool_version: z.string(),
  frida_version: z.string(),
  limits: z.object({
    max_events_per_hook: z.number().int(),
    max_logged_bytes: z.number().int(),
  }),
  log_raw_keys: z.boolean(),
  enabled_hooks: z.array(z.string()),
});

export const SessionEndArgsSchema = z.object({
  reason: z.enum(['normal', 'interrupted', 'target_exited']),
  events_written: z.number().int(),
});

export const SessionSuppressedArgsSchema = z.object({
  target_hook: z.string(),
  limit: z.number().int(),
});

export const SessionNoteArgsSchema = z.object({
  level: z.enum(['info', 'warning', 'error']),
  code: z.string(),
  message: z.string(),
});

// Cryptographic Hooks Args Schemas
export const CipherGetInstanceArgsSchema = z.object({
  transformation: z.string(),
});

export const CipherInitArgsSchema = z.object({
  transformation: z.string().optional(),
  // ENCRYPT | DECRYPT | WRAP | UNWRAP, or UNKNOWN / OPMODE_<n> for non-standard modes.
  opmode: z.string().regex(/^(ENCRYPT|DECRYPT|WRAP|UNWRAP|UNKNOWN|OPMODE_-?\d+)$/),
  key_algorithm: z.string().optional(),
  key_hex: z.string().optional(),
  key_length: z.number().int().optional(),
  iv_hex: z.string().optional(),
});

export const CipherUpdateArgsSchema = z.object({
  transformation: z.string().optional(),
  input_len: z.number().int(),
  output_len: z.number().int().optional(),
  input_hex: z.string().optional(),
  output_hex: z.string().optional(),
});

export const CipherDoFinalArgsSchema = z.object({
  transformation: z.string().optional(),
  input_len: z.number().int(),
  output_len: z.number().int(),
  input_hex: z.string().optional(),
  output_hex: z.string().optional(),
});

export const MacGetInstanceArgsSchema = z.object({
  algorithm: z.string(),
});

export const MacInitArgsSchema = z.object({
  algorithm: z.string().optional(),
  key_hex: z.string().optional(),
  key_length: z.number().int().optional(),
});

export const MacDoFinalArgsSchema = z.object({
  algorithm: z.string().optional(),
  input_len: z.number().int().optional(),
  output_hex: z.string(),
});

export const DigestGetInstanceArgsSchema = z.object({
  algorithm: z.string(),
});

export const DigestDigestArgsSchema = z.object({
  algorithm: z.string().optional(),
  input_len: z.number().int().optional(),
  input_hex: z.string().optional(),
  output_hex: z.string(),
});

export const KeyGenGetInstanceArgsSchema = z.object({
  algorithm: z.string(),
});

export const KeyGenGenerateKeyArgsSchema = z.object({
  algorithm: z.string(),
  key_size: z.number().int(),
  key_hex: z.string().optional(),
});

export const NativeEvpUpdateArgsSchema = z.object({
  function: z.string(),
  library: z.string(),
  len: z.number().int(),
  data_hex: z.string().optional(),
});

export const NativeAeadArgsSchema = z.object({
  function: z.string(),
  library: z.string(),
  direction: z.enum(['seal', 'open']),
  len: z.number().int(),
  nonce_hex: z.string().optional(),
  ad_len: z.number().int().optional(),
  data_hex: z.string().optional(),
  ok: z.boolean().optional(),
  output_len: z.number().int().optional(),
  output_hex: z.string().optional(),
});

export const CipherUpdateAadArgsSchema = z.object({
  input_len: z.number().int(),
  input_hex: z.string().optional(),
});

export const KdfGenerateSecretArgsSchema = z.object({
  algorithm: z.string(),
  iteration_count: z.number().int().optional(),
  key_length_bits: z.number().int().optional(),
  salt_len: z.number().int().optional(),
  salt_hex: z.string().optional(),
  password_len: z.number().int().optional(),
  password: z.string().optional(),
  derived_key_hex: z.string().optional(),
  key_fingerprint: z.string().optional(),
});

export const SignatureInitArgsSchema = z.object({
  algorithm: z.string(),
  mode: z.enum(['SIGN', 'VERIFY']),
  key_algorithm: z.string().optional(),
  key_source: z.string().optional(),
});

export const SignatureSignArgsSchema = z.object({
  algorithm: z.string(),
  signature_len: z.number().int(),
});

export const SignatureVerifyArgsSchema = z.object({
  algorithm: z.string(),
  verified: z.boolean(),
});

export const KeyPairGenerateArgsSchema = z.object({
  algorithm: z.string(),
  key_bits: z.number().int().optional(),
  provider: z.string().optional(),
});

export const KeystoreGetInstanceArgsSchema = z.object({
  type: z.string(),
});

export const KeystoreAccessArgsSchema = z.object({
  operation: z.string(),
  alias: z.string().optional(),
  type: z.string().optional(),
  key_algorithm: z.string().optional(),
  found: z.boolean().optional(),
});

export const KeystoreKeySpecArgsSchema = z.object({
  alias: z.string().optional(),
  purposes: z.array(z.string()),
  key_size: z.number().int().optional(),
  block_modes: z.array(z.string()),
  paddings: z.array(z.string()),
  digests: z.array(z.string()),
  user_auth_required: z.boolean().optional(),
  randomized_encryption_required: z.boolean().optional(),
  strongbox_backed: z.boolean().optional(),
});

export const SecureRandomSeedArgsSchema = z.object({
  method: z.string(),
  seed_len: z.number().int(),
  seed_hex: z.string().optional(),
});

// Anti-Tamper Hooks Args Schemas
export const RootCheckArgsSchema = z.object({
  technique: z.enum(['file_exists', 'exec', 'build_tags']),
  path: z.string().optional(),
  command: z.string().optional(),
  returned: z.unknown().optional(),
});

export const DebuggerCheckArgsSchema = z.object({
  technique: z.enum(['is_debugger_connected', 'waiting_for_debugger', 'ptrace']),
  returned: z.unknown().optional(),
});

export const EmulatorCheckArgsSchema = z.object({
  field: z.string(),
  returned: z.unknown().optional(),
});

export const SslPinningArgsSchema = z.object({
  mechanism: z.enum(['custom_trustmanager', 'okhttp_certificatepinner', 'network_security_config']),
  hostname: z.string().optional(),
  source: z.enum(['runtime', 'static']),
});

/**
 * Registry mapping hook name to its Zod schema for args validation.
 */
export const hookArgs = {
  'session.start': SessionStartArgsSchema,
  'session.end': SessionEndArgsSchema,
  'session.suppressed': SessionSuppressedArgsSchema,
  'session.note': SessionNoteArgsSchema,
  'crypto.cipher_getinstance': CipherGetInstanceArgsSchema,
  'crypto.cipher_init': CipherInitArgsSchema,
  'crypto.cipher_update': CipherUpdateArgsSchema,
  'crypto.cipher_dofinal': CipherDoFinalArgsSchema,
  'crypto.mac_getinstance': MacGetInstanceArgsSchema,
  'crypto.mac_init': MacInitArgsSchema,
  'crypto.mac_dofinal': MacDoFinalArgsSchema,
  'crypto.digest_getinstance': DigestGetInstanceArgsSchema,
  'crypto.digest_digest': DigestDigestArgsSchema,
  'crypto.keygen_getinstance': KeyGenGetInstanceArgsSchema,
  'crypto.keygen_generatekey': KeyGenGenerateKeyArgsSchema,
  'crypto.native_evp_update': NativeEvpUpdateArgsSchema,
  'crypto.native_aead': NativeAeadArgsSchema,
  'crypto.cipher_update_aad': CipherUpdateAadArgsSchema,
  'crypto.kdf_generatesecret': KdfGenerateSecretArgsSchema,
  'crypto.signature_init': SignatureInitArgsSchema,
  'crypto.signature_sign': SignatureSignArgsSchema,
  'crypto.signature_verify': SignatureVerifyArgsSchema,
  'crypto.keypair_generate': KeyPairGenerateArgsSchema,
  'crypto.keystore_getinstance': KeystoreGetInstanceArgsSchema,
  'crypto.keystore_access': KeystoreAccessArgsSchema,
  'crypto.keystore_keyspec': KeystoreKeySpecArgsSchema,
  'crypto.securerandom_seed': SecureRandomSeedArgsSchema,
  'tamper.root_check': RootCheckArgsSchema,
  'tamper.debugger_check': DebuggerCheckArgsSchema,
  'tamper.emulator_check': EmulatorCheckArgsSchema,
  'tamper.ssl_pinning': SslPinningArgsSchema,
} as const;

export type HookName = keyof typeof hookArgs;

export type ParsedArgsResult<T = unknown> =
  | { ok: true; data: T }
  | { ok: false; error: z.ZodError };

/**
 * Validates arbitrary args against the registered schema for the given hook name.
 */
export function parseArgs(hook: string, args: unknown): ParsedArgsResult {
  const schema = (hookArgs as Record<string, z.ZodTypeAny>)[hook];
  if (!schema) {
    return {
      ok: false,
      error: new z.ZodError([
        {
          code: z.ZodIssueCode.custom,
          path: [],
          message: `Unknown or unmodeled hook: ${hook}`,
        },
      ]),
    };
  }

  const result = schema.safeParse(args);
  if (result.success) {
    return { ok: true, data: result.data };
  }
  return { ok: false, error: result.error };
}

/**
 * Extracts category from hook name (prefix before first dot). Defaults to 'other'.
 */
export function category(hook: string): string {
  const parts = hook.split('.');
  if (parts.length > 1 && parts[0]) {
    return parts[0];
  }
  return 'other';
}
