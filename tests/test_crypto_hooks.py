"""Behavioural tests for hooks/crypto.js run under the fake Frida runtime."""

from hookrt import make_config, run_hook

ALL_CRYPTO = {k: True for k in ("cipher", "mac", "digest", "keygen", "kdf", "signature", "keystore", "random")}

# Java classes with the real JCA overload signatures the hooks dispatch on.
CLASSES = r"""
const B = "[B";
rt.defineClass("javax.crypto.Cipher", {
  getInstance: [{ types: ["java.lang.String"], impl() { return { cipher: true }; } }],
  init: [
    { types: ["int", "java.security.Key"] },
    { types: ["int", "java.security.Key", "java.security.spec.AlgorithmParameterSpec"] },
    { types: ["int", "java.security.Key", "java.security.SecureRandom"] },
  ],
  update: [
    { types: [B], impl(input) { return input.map((b) => b ^ 1); } },
    { types: [B, "int", "int"], impl(input, off, len) { return input.slice(off, off + len); } },
    { types: [B, "int", "int", B], impl(input, off, len, out) { for (let i = 0; i < len; i++) out[i] = input[off + i]; return len; } },
  ],
  doFinal: [
    { types: [], impl() { return jbytes([0xde, 0xad]); } },
    { types: [B], impl(input) { return input.concat([0x10]); } },
    { types: [B, "int"], impl(out, off) { out[off] = 0x41; out[off + 1] = 0x42; return 2; } },
  ],
  updateAAD: [{ types: [B] }],
});
rt.defineClass("javax.crypto.Mac", {
  getInstance: [{ types: ["java.lang.String"] }],
  init: [{ types: ["java.security.Key"] }],
  doFinal: [{ types: [] , impl() { return jbytes([1, 2, 3]); } }, { types: [B], impl() { return jbytes([4, 5]); } }],
});
rt.defineClass("java.security.MessageDigest", {
  getInstance: [{ types: ["java.lang.String"] }],
  digest: [{ types: [], impl() { return jbytes([0xaa]); } }, { types: [B], impl() { return jbytes([0xbb]); } }],
});
rt.defineClass("javax.crypto.KeyGenerator", {
  getInstance: [{ types: ["java.lang.String"] }],
  generateKey: [{ types: [] }],
});
rt.defineClass("javax.crypto.SecretKeyFactory", { generateSecret: [{ types: ["java.security.spec.KeySpec"] }] });
rt.defineClass("javax.crypto.spec.PBEKeySpec", {});
rt.defineClass("java.security.Signature", {
  initSign: [{ types: ["java.security.PrivateKey"] }],
  initVerify: [{ types: ["java.security.PublicKey"] }],
  sign: [{ types: [], impl() { return new Array(256).fill(1); } }],
  verify: [{ types: [B], impl() { return true; } }],
});
rt.defineClass("java.security.KeyPairGenerator", { generateKeyPair: [{ types: [] }], genKeyPair: [{ types: [] }] });
rt.defineClass("java.security.KeyStore", {
  getInstance: [{ types: ["java.lang.String"] }],
  getKey: [{ types: ["java.lang.String", "[C"], impl(alias) { return alias === "k1" ? { getAlgorithm: () => "AES" } : null; } }],
  getEntry: [{ types: ["java.lang.String", "java.security.KeyStore$ProtectionParameter"] }],
  setEntry: [{ types: ["java.lang.String", "java.security.KeyStore$Entry", "java.security.KeyStore$ProtectionParameter"] }],
  setKeyEntry: [{ types: ["java.lang.String", "java.security.Key", "[C", "[Ljava.security.cert.Certificate;"] }],
  deleteEntry: [{ types: ["java.lang.String"] }],
  containsAlias: [{ types: ["java.lang.String"], impl() { return false; } }],
});
rt.defineClass("android.security.keystore.KeyGenParameterSpec$Builder", { build: [{ types: [] }] });
rt.defineClass("java.security.SecureRandom", {
  setSeed: [{ types: [B] }, { types: ["long"] }],
  $init: [{ types: [] }, { types: [B] }],
});

const key16 = (printable) => ({
  $className: "javax.crypto.spec.SecretKeySpec",
  getAlgorithm: () => "AES",
  getEncoded: () => printable ? Array.from("0123456789abcdef").map((c) => c.charCodeAt(0)) : jbytes([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10]),
});
const cipherObj = (alg, iv) => ({ getAlgorithm: () => alg, getIV: () => iv || null });
const hooks = (name) => rt.sent.filter((e) => e.hook === name);
"""


def run(scenario, config=None, runtime_options="{}"):
    return run_hook("crypto.js", config or make_config(crypto=ALL_CRYPTO), CLASSES + "rt.load(SOURCE);\n" + scenario, runtime_options)


def test_cipher_init_redacts_key_but_fingerprints_it():
    out = run(r"""
      rt.invoke("javax.crypto.Cipher", "init", ["int", "java.security.Key"], cipherObj("AES/ECB/PKCS5Padding"), [1, key16(true)]);
      result = hooks("crypto.cipher_init")[0].args;
    """)
    assert out["opmode"] == "ENCRYPT"
    assert out["transformation"] == "AES/ECB/PKCS5Padding"
    assert out["key_hex"] == "[redacted]"
    assert out["key_length"] == 16
    assert out["key_printable"] is True
    assert len(out["key_fingerprint"]) == 8
    # Absent values are omitted rather than sent as null (schema marks them optional).
    assert "iv_hex" not in out


def test_cipher_init_logs_raw_key_when_enabled():
    cfg = make_config(crypto=ALL_CRYPTO, log_raw_keys=True)
    out = run(r"""
      rt.invoke("javax.crypto.Cipher", "init", ["int", "java.security.Key"], cipherObj("AES"), [2, key16(false)]);
      result = hooks("crypto.cipher_init")[0].args;
    """, cfg)
    assert out["opmode"] == "DECRYPT"
    assert out["key_hex"] == "0102030405060708090a0b0c0d0e0f10"
    assert out["key_printable"] is False


def test_cipher_init_reads_gcm_iv_and_tag_length():
    out = run(r"""
      const gcm = { $className: "javax.crypto.spec.GCMParameterSpec", getIV: () => jbytes(new Array(12).fill(7)), getTLen: () => 128 };
      rt.invoke("javax.crypto.Cipher", "init", ["int", "java.security.Key", "java.security.spec.AlgorithmParameterSpec"],
                cipherObj("AES/GCM/NoPadding"), [1, key16(false), gcm]);
      result = hooks("crypto.cipher_init")[0].args;
    """)
    assert out["iv_hex"] == "07" * 12
    assert out["tag_len_bits"] == 128
    assert out["param_spec"] == "GCMParameterSpec"
    assert out["iv_source"] == "caller"


def test_cipher_init_reports_generated_iv_and_keystore_keys():
    out = run(r"""
      const ksKey = { $className: "android.security.keystore.AndroidKeyStoreSecretKey", getAlgorithm: () => "AES", getEncoded: () => null };
      rt.invoke("javax.crypto.Cipher", "init", ["int", "java.security.Key"], cipherObj("AES/CBC/PKCS7Padding", jbytes([9, 9])), [1, ksKey]);
      result = hooks("crypto.cipher_init")[0].args;
    """)
    assert out["key_source"] == "android_keystore"
    assert "key_hex" not in out
    assert out["iv_hex"] == "0909"
    assert out["iv_source"] == "generated"


def test_cipher_update_slices_input_by_offset_and_length():
    out = run(r"""
      rt.invoke("javax.crypto.Cipher", "update", ["[B", "int", "int"], cipherObj("AES"), [jbytes([1, 2, 3, 4, 5]), 1, 3]);
      result = hooks("crypto.cipher_update")[0].args;
    """)
    assert out["input_len"] == 3
    assert out["input_hex"] == "020304"
    assert out["output_hex"] == "020304"


def test_cipher_update_into_caller_buffer_reports_written_bytes():
    out = run(r"""
      const outBuf = jbytes([0, 0, 0, 0]);
      const ret = rt.invoke("javax.crypto.Cipher", "update", ["[B", "int", "int", "[B"], cipherObj("AES"), [jbytes([7, 8, 9]), 0, 2, outBuf]);
      result = { ret: ret, args: hooks("crypto.cipher_update")[0].args };
    """)
    assert out["ret"] == 2
    assert out["args"]["output_len"] == 2
    assert out["args"]["output_hex"] == "0708"


def test_dofinal_with_output_buffer_is_not_logged_as_input():
    """doFinal(byte[] output, int outputOffset): the array is the destination, not plaintext."""
    out = run(r"""
      const outBuf = jbytes([0, 0, 0, 0]);
      rt.invoke("javax.crypto.Cipher", "doFinal", ["[B", "int"], cipherObj("AES"), [outBuf, 1]);
      result = hooks("crypto.cipher_dofinal")[0].args;
    """)
    assert out["input_len"] == 0
    assert "input_hex" not in out
    assert out["output_len"] == 2
    assert out["output_hex"] == "4142"


def test_dofinal_no_args_and_byte_array():
    out = run(r"""
      rt.invoke("javax.crypto.Cipher", "doFinal", [], cipherObj("AES"), []);
      rt.invoke("javax.crypto.Cipher", "doFinal", ["[B"], cipherObj("AES"), [jbytes([0xff])]);
      result = hooks("crypto.cipher_dofinal").map((e) => e.args);
    """)
    assert out[0]["output_hex"] == "dead" and out[0]["input_len"] == 0
    assert out[1]["input_hex"] == "ff" and out[1]["output_hex"] == "ff10"


def test_hooks_return_the_original_result():
    out = run(r"""
      result = rt.invoke("javax.crypto.Cipher", "update", ["[B"], cipherObj("AES"), [jbytes([2, 4])]);
    """)
    assert out == [3, 5]


def test_kdf_reports_pbkdf2_parameters_and_redacts_password():
    out = run(r"""
      const spec = { $className: "javax.crypto.spec.PBEKeySpec", getIterationCount: () => 1000, getKeyLength: () => 256,
                     getSalt: () => jbytes([0xab, 0xcd]), getPassword: () => ["h", "u", "n", "t", "e", "r", "2"] };
      const factory = { getAlgorithm: () => "PBKDF2WithHmacSHA1" };
      rt.invoke("javax.crypto.SecretKeyFactory", "generateSecret", ["java.security.spec.KeySpec"], factory, [spec]);
      result = hooks("crypto.kdf_generatesecret")[0].args;
    """)
    assert out["algorithm"] == "PBKDF2WithHmacSHA1"
    assert out["iteration_count"] == 1000
    assert out["key_length_bits"] == 256
    assert out["salt_hex"] == "abcd"
    assert out["salt_len"] == 2
    assert out["password_len"] == 7
    assert "password" not in out


def test_signature_and_keypair_events():
    out = run(r"""
      const sig = { getAlgorithm: () => "SHA256withRSA" };
      rt.invoke("java.security.Signature", "initSign", ["java.security.PrivateKey"], sig, [{ getAlgorithm: () => "RSA" }]);
      rt.invoke("java.security.Signature", "sign", [], sig, []);
      rt.invoke("java.security.Signature", "verify", ["[B"], sig, [jbytes([1])]);
      result = rt.sent.map((e) => [e.hook, e.args]);
    """)
    hooks = dict((h, a) for h, a in out)
    assert hooks["crypto.signature_init"] == {"algorithm": "SHA256withRSA", "mode": "SIGN", "key_algorithm": "RSA"}
    assert hooks["crypto.signature_sign"]["signature_len"] == 256
    assert hooks["crypto.signature_verify"]["verified"] is True


def test_keystore_access_reports_alias_and_lookup_result():
    out = run(r"""
      const ks = { getType: () => "AndroidKeyStore" };
      rt.invoke("java.security.KeyStore", "getKey", ["java.lang.String", "[C"], ks, ["k1", null]);
      rt.invoke("java.security.KeyStore", "getKey", ["java.lang.String", "[C"], ks, ["missing", null]);
      result = hooks("crypto.keystore_access").map((e) => e.args);
    """)
    first, second = out
    assert first == {"operation": "getKey", "alias": "k1", "type": "AndroidKeyStore", "key_algorithm": "AES", "found": True}
    assert second["found"] is False


def test_keygen_parameter_spec_build_is_reported():
    scenario = r"""
      const spec = {
        getKeystoreAlias: () => "auth_key", getPurposes: () => 3, getKeySize: () => 256,
        getBlockModes: () => ["GCM"], getEncryptionPaddings: () => ["NoPadding"], getDigests: () => [],
        isUserAuthenticationRequired: () => false, isRandomizedEncryptionRequired: () => true, isStrongBoxBacked: () => false,
      };
      rt.defineClass("android.security.keystore.KeyGenParameterSpec$Builder", { build: [{ types: [], impl() { return spec; } }] });
      rt.load(SOURCE);
      rt.invoke("android.security.keystore.KeyGenParameterSpec$Builder", "build", [], {}, []);
      result = rt.sent.filter((e) => e.hook === "crypto.keystore_keyspec").pop().args;
    """
    out = run_hook("crypto.js", make_config(crypto={"keystore": True}), CLASSES + scenario)
    assert out["alias"] == "auth_key"
    assert out["purposes"] == ["ENCRYPT", "DECRYPT"]
    assert out["block_modes"] == ["GCM"]
    assert out["user_auth_required"] is False
    assert out["strongbox_backed"] is False


def test_securerandom_reports_explicit_seeds_only():
    out = run(r"""
      rt.invoke("java.security.SecureRandom", "$init", [], {}, []);
      rt.invoke("java.security.SecureRandom", "$init", ["[B"], {}, [jbytes([1, 2, 3])]);
      rt.invoke("java.security.SecureRandom", "setSeed", ["long"], {}, [42]);
      result = hooks("crypto.securerandom_seed").map((e) => e.args);
    """)
    assert out == [
        {"method": "<init>", "seed_len": 3, "seed_hex": "[redacted]"},
        {"method": "setSeed", "seed_len": 8, "seed_hex": "[redacted]"},
    ]


def test_disabled_categories_are_not_hooked():
    cfg = make_config(crypto={"cipher": False, "mac": True, "digest": False, "keygen": True,
                              "kdf": False, "signature": False, "keystore": False, "random": False})
    out = run(r"""
      result = {
        cipher: rt.isHooked("javax.crypto.Cipher", "init"),
        mac: rt.isHooked("javax.crypto.Mac", "init"),
        digest: rt.isHooked("java.security.MessageDigest", "digest"),
        keygen: rt.isHooked("javax.crypto.KeyGenerator", "generateKey"),
        kdf: rt.isHooked("javax.crypto.SecretKeyFactory", "generateSecret"),
        signature: rt.isHooked("java.security.Signature", "sign"),
        keystore: rt.isHooked("java.security.KeyStore", "getKey"),
        random: rt.isHooked("java.security.SecureRandom", "setSeed"),
      };
    """, cfg)
    assert out == {"cipher": False, "mac": True, "digest": False, "keygen": True,
                   "kdf": False, "signature": False, "keystore": False, "random": False}


def test_in_script_rate_limit_sends_one_event_past_the_limit():
    cfg = make_config(crypto=ALL_CRYPTO, max_events_per_hook=3)
    out = run(r"""
      for (let i = 0; i < 10; i++) rt.invoke("java.security.MessageDigest", "digest", [], { getAlgorithm: () => "SHA-1" }, []);
      result = hooks("crypto.digest_digest").length;
    """, cfg)
    assert out == 4  # limit + 1 so the Python logger can still emit session.suppressed


def test_stack_traces_follow_max_stack_frames():
    frames = '{ stack: ["f0", "f1", "f2", "a.B.c(B.java:1)", "d.E.f(E.java:2)", "g.H.i(H.java:3)"] }'
    with_two = run(r"""
      rt.invoke("java.security.MessageDigest", "digest", [], { getAlgorithm: () => "MD5" }, []);
      result = hooks("crypto.digest_digest")[0].stack_trace || null;
    """, make_config(crypto=ALL_CRYPTO, max_stack_frames=2), frames)
    assert with_two == ["a.B.c(B.java:1)", "d.E.f(E.java:2)"]

    disabled = run(r"""
      rt.invoke("java.security.MessageDigest", "digest", [], { getAlgorithm: () => "MD5" }, []);
      result = hooks("crypto.digest_digest")[0].stack_trace || null;
    """, make_config(crypto=ALL_CRYPTO, max_stack_frames=0), frames)
    assert disabled is None


def test_fingerprint_matches_fnv1a_reference_vectors():
    out = run(r"""
      result = [FS_fp([]), FS_fp([0x61]), FS_fp(Array.from("foobar").map((c) => c.charCodeAt(0)))];
    """.replace("FS_fp", "rt.context.FS.fingerprint"))
    assert out == [None, "e40c292c", "bf9cf968"]
