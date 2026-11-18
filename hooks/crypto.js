/**
 * Frida script for intercepting Java Cryptography Architecture (JCA) APIs.
 *
 * Toggles (config hooks.crypto.*):
 *   cipher    javax.crypto.Cipher            getInstance / init / update / doFinal
 *   mac       javax.crypto.Mac               getInstance / init / doFinal
 *   digest    java.security.MessageDigest    getInstance / digest
 *   keygen    javax.crypto.KeyGenerator      getInstance / generateKey
 *   kdf       javax.crypto.SecretKeyFactory  getInstance / generateSecret (PBKDF2 parameters)
 *   signature java.security.Signature        getInstance / initSign / initVerify / sign / verify
 *             java.security.KeyPairGenerator generateKeyPair
 *   keystore  java.security.KeyStore         getInstance / getKey / getEntry / setEntry / ...
 *             android.security.keystore.KeyGenParameterSpec$Builder.build
 *   random    java.security.SecureRandom     <init>(seed) / setSeed
 *
 * Requires hooks/_common.js (prepended by core/hook_loader.py) for the FS helper object.
 */

(function () {
    if (typeof Java === "undefined" || typeof FS === "undefined") {
        return;
    }

    var OPMODES = { 1: "ENCRYPT", 2: "DECRYPT", 3: "WRAP", 4: "UNWRAP" };

    function resolveOpmode(opmode) {
        return OPMODES[opmode] || ("OPMODE_" + opmode);
    }

    function str(v) {
        if (v === null || v === undefined) return null;
        try {
            return v.toString();
        } catch (e) {
            return null;
        }
    }

    function safe(fn) {
        try {
            return fn();
        } catch (e) {
            return null;
        }
    }

    /**
     * Work out which bytes went in and came out for each Cipher.update/doFinal overload.
     * The byte[] at index 0 is NOT always the input: doFinal(byte[] output, int offset)
     * writes into it, and the (in, off, len, out[, outOff]) forms return an int count.
     */
    function cipherInput(types, args) {
        var sig = types.join(",");
        if (sig === "[B") {
            return { bytes: args[0], off: 0, len: args[0] ? args[0].length : 0 };
        }
        if (sig.indexOf("[B,int,int") === 0) {
            return { bytes: args[0], off: args[1], len: args[2] };
        }
        if (types[0] === "java.nio.ByteBuffer") {
            return { bytes: null, off: 0, len: safe(function () { return args[0].remaining(); }) || 0 };
        }
        return { bytes: null, off: 0, len: 0 };
    }

    function cipherOutput(types, args, ret) {
        var sig = types.join(",");
        if (sig === "[B,int") {
            // doFinal(byte[] output, int outputOffset) -> int
            return { bytes: args[0], off: args[1], len: typeof ret === "number" ? ret : 0 };
        }
        if (sig === "[B,int,int,[B") {
            return { bytes: args[3], off: 0, len: typeof ret === "number" ? ret : 0 };
        }
        if (sig === "[B,int,int,[B,int") {
            return { bytes: args[3], off: args[4], len: typeof ret === "number" ? ret : 0 };
        }
        if (types[0] === "java.nio.ByteBuffer") {
            return { bytes: null, off: 0, len: typeof ret === "number" ? ret : 0 };
        }
        // Remaining overloads return the output array (or null while buffering).
        if (ret && typeof ret.length === "number") {
            return { bytes: ret, off: 0, len: ret.length };
        }
        return { bytes: null, off: 0, len: 0 };
    }

    function describeKey(key) {
        var out = {};
        if (!key) return out;
        var cls = FS.className(key) || "";
        out.key_algorithm = safe(function () { return str(key.getAlgorithm()); });
        // Certificate-based init: report the public key algorithm.
        if (!out.key_algorithm && key.getPublicKey) {
            out.key_algorithm = safe(function () { return str(key.getPublicKey().getAlgorithm()); });
        }
        if (cls.indexOf("AndroidKeyStore") !== -1) {
            // Hardware/TEE-backed keys never expose their material (getEncoded() is null).
            out.key_source = "android_keystore";
            return out;
        }
        var encoded = safe(function () { return key.getEncoded(); });
        var fields = FS.keyFields(encoded);
        for (var k in fields) out[k] = fields[k];
        return out;
    }

    function describeParamSpec(param) {
        var out = {};
        if (!param) return out;
        var cls = FS.className(param) || "";
        if (cls === "javax.crypto.spec.GCMParameterSpec") {
            var gcm = safe(function () { return Java.cast(param, Java.use("javax.crypto.spec.GCMParameterSpec")); }) || param;
            out.iv_hex = safe(function () { return FS.hex(gcm.getIV()); });
            out.tag_len_bits = safe(function () { return gcm.getTLen(); });
            out.param_spec = "GCMParameterSpec";
        } else if (cls === "javax.crypto.spec.IvParameterSpec") {
            var ivSpec = safe(function () { return Java.cast(param, Java.use("javax.crypto.spec.IvParameterSpec")); }) || param;
            out.iv_hex = safe(function () { return FS.hex(ivSpec.getIV()); });
            out.param_spec = "IvParameterSpec";
        } else if (cls) {
            out.param_spec = cls.substring(cls.lastIndexOf(".") + 1);
        }
        return out;
    }

    FS.whenJavaReady(function () {
        // =====================================================================
        // javax.crypto.Cipher
        // =====================================================================
        if (FS.hookEnabled("crypto", "cipher")) {
            var Cipher = FS.useClass("javax.crypto.Cipher");

            FS.hookAll(Cipher, "getInstance", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.cipher_getinstance")) {
                        FS.emit("crypto.cipher_getinstance", "javax.crypto.Cipher", "getInstance", {
                            transformation: str(arguments[0]) || "unknown",
                            provider: arguments.length > 1 ? str(arguments[1]) : null
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            FS.hookAll(Cipher, "init", function (original, types) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (!FS.budget("crypto.cipher_init")) return ret;
                    try {
                        var self = this;
                        var args = {
                            opmode: typeof arguments[0] === "number" ? resolveOpmode(arguments[0]) : "UNKNOWN",
                            transformation: safe(function () { return str(self.getAlgorithm()); })
                        };
                        var keyInfo = describeKey(arguments[1]);
                        for (var k in keyInfo) args[k] = keyInfo[k];
                        if (types.length > 2 && types[2] !== "java.security.SecureRandom") {
                            var spec = describeParamSpec(arguments[2]);
                            for (var s in spec) args[s] = spec[s];
                        }
                        if (args.iv_hex) {
                            args.iv_source = "caller";
                        } else {
                            // Encrypt-mode ciphers generate a random IV when none is supplied.
                            args.iv_hex = safe(function () { return FS.hex(self.getIV()); });
                            if (args.iv_hex) args.iv_source = "generated";
                        }
                        FS.emit("crypto.cipher_init", "javax.crypto.Cipher", "init", args, FS.javaStack());
                    } catch (e) {}
                    return ret;
                };
            });

            FS.hookAll(Cipher, "updateAAD", function (original, types) {
                return function () {
                    var input = cipherInput(types, arguments);
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.cipher_update_aad")) {
                        FS.emit("crypto.cipher_update_aad", "javax.crypto.Cipher", "updateAAD", {
                            input_len: input.len,
                            input_hex: input.bytes ? FS.hex(input.bytes, input.off, input.len) : null
                        });
                    }
                    return ret;
                };
            });

            ["update", "doFinal"].forEach(function (methodName) {
                var hook = methodName === "update" ? "crypto.cipher_update" : "crypto.cipher_dofinal";
                FS.hookAll(Cipher, methodName, function (original, types) {
                    return function () {
                        if (!FS.budget(hook)) {
                            return original.apply(this, arguments);
                        }
                        var self = this;
                        var input = cipherInput(types, arguments);
                        // Capture input before the call: in-place operations overwrite it.
                        var inputHex = input.bytes ? FS.hex(input.bytes, input.off, input.len) : null;
                        var ret = original.apply(this, arguments);
                        try {
                            var output = cipherOutput(types, arguments, ret);
                            FS.emit(hook, "javax.crypto.Cipher", methodName, {
                                transformation: safe(function () { return str(self.getAlgorithm()); }),
                                input_len: input.len,
                                output_len: output.len,
                                input_hex: inputHex,
                                output_hex: output.bytes ? FS.hex(output.bytes, output.off, output.len) : null
                            }, FS.javaStack());
                        } catch (e) {}
                        return ret;
                    };
                });
            });
        }

        // =====================================================================
        // javax.crypto.Mac
        // =====================================================================
        if (FS.hookEnabled("crypto", "mac")) {
            var Mac = FS.useClass("javax.crypto.Mac");

            FS.hookAll(Mac, "getInstance", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.mac_getinstance")) {
                        FS.emit("crypto.mac_getinstance", "javax.crypto.Mac", "getInstance", {
                            algorithm: str(arguments[0]) || "unknown"
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            FS.hookAll(Mac, "init", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.mac_init")) {
                        var self = this;
                        var args = { algorithm: safe(function () { return str(self.getAlgorithm()); }) };
                        var keyInfo = describeKey(arguments[0]);
                        for (var k in keyInfo) {
                            if (k !== "key_algorithm") args[k] = keyInfo[k];
                        }
                        FS.emit("crypto.mac_init", "javax.crypto.Mac", "init", args, FS.javaStack());
                    }
                    return ret;
                };
            });

            FS.hookAll(Mac, "doFinal", function (original, types) {
                return function () {
                    var self = this;
                    var inputLen = types[0] === "[B" && types.length === 1 && arguments[0] ? arguments[0].length : null;
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.mac_dofinal")) {
                        // doFinal(byte[] output, int offset) writes the MAC into the caller's buffer.
                        var macBytes = (ret && typeof ret.length === "number") ? ret : null;
                        var macHex = macBytes ? FS.hex(macBytes) : null;
                        if (!macHex && types.join(",") === "[B,int") {
                            var macLen = safe(function () { return self.getMacLength(); });
                            macHex = FS.hex(arguments[0], arguments[1], macLen || 0);
                        }
                        FS.emit("crypto.mac_dofinal", "javax.crypto.Mac", "doFinal", {
                            algorithm: safe(function () { return str(self.getAlgorithm()); }),
                            input_len: inputLen,
                            output_hex: macHex || ""
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });
        }

        // =====================================================================
        // java.security.MessageDigest
        // =====================================================================
        if (FS.hookEnabled("crypto", "digest")) {
            var MessageDigest = FS.useClass("java.security.MessageDigest");

            FS.hookAll(MessageDigest, "getInstance", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.digest_getinstance")) {
                        FS.emit("crypto.digest_getinstance", "java.security.MessageDigest", "getInstance", {
                            algorithm: str(arguments[0]) || "unknown"
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            FS.hookAll(MessageDigest, "digest", function (original, types) {
                return function () {
                    if (!FS.budget("crypto.digest_digest")) {
                        return original.apply(this, arguments);
                    }
                    var self = this;
                    var sig = types.join(",");
                    var inputLen = null;
                    var inputHex = null;
                    if (sig === "[B" && arguments[0]) {
                        inputLen = arguments[0].length;
                        inputHex = FS.hex(arguments[0]);
                    }
                    var ret = original.apply(this, arguments);
                    var outHex = null;
                    if (ret && typeof ret.length === "number") {
                        outHex = FS.hex(ret);
                    } else if (sig === "[B,int,int" && typeof ret === "number") {
                        // digest(byte[] buf, int offset, int len) writes the digest into buf.
                        outHex = FS.hex(arguments[0], arguments[1], ret);
                    }
                    FS.emit("crypto.digest_digest", "java.security.MessageDigest", "digest", {
                        algorithm: safe(function () { return str(self.getAlgorithm()); }),
                        input_len: inputLen,
                        input_hex: inputHex,
                        output_hex: outHex || ""
                    }, FS.javaStack());
                    return ret;
                };
            });
        }

        // =====================================================================
        // javax.crypto.KeyGenerator
        // =====================================================================
        if (FS.hookEnabled("crypto", "keygen")) {
            var KeyGenerator = FS.useClass("javax.crypto.KeyGenerator");

            FS.hookAll(KeyGenerator, "getInstance", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.keygen_getinstance")) {
                        FS.emit("crypto.keygen_getinstance", "javax.crypto.KeyGenerator", "getInstance", {
                            algorithm: str(arguments[0]) || "unknown",
                            provider: arguments.length > 1 ? str(arguments[1]) : null
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            FS.hookAll(KeyGenerator, "generateKey", function (original) {
                return function () {
                    var key = original.apply(this, arguments);
                    if (FS.budget("crypto.keygen_generatekey")) {
                        var self = this;
                        var info = describeKey(key);
                        var args = {
                            algorithm: safe(function () { return str(self.getAlgorithm()); }) || info.key_algorithm || "unknown",
                            key_size: info.key_length ? info.key_length * 8 : 0,
                            key_hex: info.key_hex,
                            key_fingerprint: info.key_fingerprint,
                            key_source: info.key_source,
                            provider: safe(function () { return str(self.getProvider().getName()); })
                        };
                        FS.emit("crypto.keygen_generatekey", "javax.crypto.KeyGenerator", "generateKey", args, FS.javaStack());
                    }
                    return key;
                };
            });
        }

        // =====================================================================
        // javax.crypto.SecretKeyFactory (password-based key derivation)
        // =====================================================================
        if (FS.hookEnabled("crypto", "kdf")) {
            var SecretKeyFactory = FS.useClass("javax.crypto.SecretKeyFactory");
            var PBEKeySpec = FS.useClass("javax.crypto.spec.PBEKeySpec");

            FS.hookAll(SecretKeyFactory, "generateSecret", function (original) {
                return function (spec) {
                    var self = this;
                    var args = { algorithm: safe(function () { return str(self.getAlgorithm()); }) || "unknown" };
                    // Read the spec before the call: some callers clearPassword() right after.
                    if (spec && FS.className(spec) === "javax.crypto.spec.PBEKeySpec") {
                        var pbe = safe(function () { return PBEKeySpec ? Java.cast(spec, PBEKeySpec) : spec; }) || spec;
                        args.iteration_count = safe(function () { return pbe.getIterationCount(); });
                        args.key_length_bits = safe(function () { return pbe.getKeyLength(); });
                        var salt = safe(function () { return pbe.getSalt(); });
                        if (salt) {
                            args.salt_len = salt.length;
                            args.salt_hex = FS.hex(salt);
                        }
                        var pwd = safe(function () { return pbe.getPassword(); });
                        if (pwd) {
                            args.password_len = pwd.length;
                            if (FS.logRawKeys()) {
                                args.password = safe(function () { return Java.use("java.lang.String").$new(pwd).toString(); });
                            }
                        }
                    }
                    var key = original.apply(this, arguments);
                    if (FS.budget("crypto.kdf_generatesecret")) {
                        var derived = safe(function () { return key.getEncoded(); });
                        if (derived) {
                            args.derived_key_hex = FS.logRawKeys() ? FS.hex(derived) : "[redacted]";
                            args.key_fingerprint = FS.fingerprint(derived);
                        }
                        FS.emit("crypto.kdf_generatesecret", "javax.crypto.SecretKeyFactory", "generateSecret", args, FS.javaStack());
                    }
                    return key;
                };
            });
        }

        // =====================================================================
        // java.security.Signature + KeyPairGenerator
        // =====================================================================
        if (FS.hookEnabled("crypto", "signature")) {
            var Signature = FS.useClass("java.security.Signature");

            ["initSign", "initVerify"].forEach(function (methodName) {
                FS.hookAll(Signature, methodName, function (original) {
                    return function () {
                        var ret = original.apply(this, arguments);
                        if (FS.budget("crypto.signature_init")) {
                            var self = this;
                            var key = arguments[0];
                            FS.emit("crypto.signature_init", "java.security.Signature", methodName, {
                                algorithm: safe(function () { return str(self.getAlgorithm()); }) || "unknown",
                                mode: methodName === "initSign" ? "SIGN" : "VERIFY",
                                key_algorithm: safe(function () { return str(key.getAlgorithm()); })
                                    || safe(function () { return str(key.getPublicKey().getAlgorithm()); }),
                                key_source: (FS.className(key) || "").indexOf("AndroidKeyStore") !== -1 ? "android_keystore" : null
                            }, FS.javaStack());
                        }
                        return ret;
                    };
                });
            });

            FS.hookAll(Signature, "sign", function (original, types) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.signature_sign")) {
                        var self = this;
                        FS.emit("crypto.signature_sign", "java.security.Signature", "sign", {
                            algorithm: safe(function () { return str(self.getAlgorithm()); }) || "unknown",
                            signature_len: (ret && typeof ret.length === "number") ? ret.length : (typeof ret === "number" ? ret : 0)
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            FS.hookAll(Signature, "verify", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.signature_verify")) {
                        var self = this;
                        FS.emit("crypto.signature_verify", "java.security.Signature", "verify", {
                            algorithm: safe(function () { return str(self.getAlgorithm()); }) || "unknown",
                            verified: ret === true
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            var KeyPairGenerator = FS.useClass("java.security.KeyPairGenerator");
            ["generateKeyPair", "genKeyPair"].forEach(function (methodName) {
                FS.hookAll(KeyPairGenerator, methodName, function (original) {
                    return function () {
                        var pair = original.apply(this, arguments);
                        if (FS.budget("crypto.keypair_generate")) {
                            var self = this;
                            var pub = safe(function () { return pair.getPublic(); });
                            var bits = null;
                            // RSA exposes the modulus; EC exposes the field size.
                            bits = safe(function () { return Java.cast(pub, Java.use("java.security.interfaces.RSAKey")).getModulus().bitLength(); })
                                || safe(function () { return Java.cast(pub, Java.use("java.security.interfaces.ECKey")).getParams().getCurve().getField().getFieldSize(); });
                            FS.emit("crypto.keypair_generate", "java.security.KeyPairGenerator", methodName, {
                                algorithm: safe(function () { return str(self.getAlgorithm()); }) || "unknown",
                                key_bits: bits,
                                provider: safe(function () { return str(self.getProvider().getName()); })
                            }, FS.javaStack());
                        }
                        return pair;
                    };
                });
            });
        }

        // =====================================================================
        // java.security.KeyStore + KeyGenParameterSpec (Android Keystore usage)
        // =====================================================================
        if (FS.hookEnabled("crypto", "keystore")) {
            var KeyStore = FS.useClass("java.security.KeyStore");

            FS.hookAll(KeyStore, "getInstance", function (original) {
                return function () {
                    var ret = original.apply(this, arguments);
                    if (FS.budget("crypto.keystore_getinstance")) {
                        FS.emit("crypto.keystore_getinstance", "java.security.KeyStore", "getInstance", {
                            type: str(arguments[0]) || "unknown"
                        }, FS.javaStack());
                    }
                    return ret;
                };
            });

            ["getKey", "getEntry", "setEntry", "setKeyEntry", "deleteEntry", "containsAlias"].forEach(function (methodName) {
                FS.hookAll(KeyStore, methodName, function (original) {
                    return function () {
                        var ret = original.apply(this, arguments);
                        if (FS.budget("crypto.keystore_access")) {
                            var self = this;
                            var args = {
                                operation: methodName,
                                alias: str(arguments[0]),
                                type: safe(function () { return str(self.getType()); })
                            };
                            if (methodName === "getKey" && ret) {
                                args.key_algorithm = safe(function () { return str(ret.getAlgorithm()); });
                            }
                            if (methodName === "getKey" || methodName === "getEntry" || methodName === "containsAlias") {
                                args.found = methodName === "containsAlias" ? ret === true : ret !== null && ret !== undefined;
                            }
                            FS.emit("crypto.keystore_access", "java.security.KeyStore", methodName, args, FS.javaStack());
                        }
                        return ret;
                    };
                });
            });

            var SpecBuilder = FS.useClass("android.security.keystore.KeyGenParameterSpec$Builder");
            FS.hookAll(SpecBuilder, "build", function (original) {
                return function () {
                    var spec = original.apply(this, arguments);
                    if (FS.budget("crypto.keystore_keyspec")) {
                        var list = function (getter) {
                            var arr = safe(function () { return spec[getter](); });
                            if (!arr) return [];
                            var out = [];
                            for (var i = 0; i < arr.length; i++) out.push(str(arr[i]));
                            return out;
                        };
                        var purposes = safe(function () { return spec.getPurposes(); }) || 0;
                        var names = [];
                        var PURPOSES = { 1: "ENCRYPT", 2: "DECRYPT", 4: "SIGN", 8: "VERIFY", 32: "WRAP_KEY", 64: "AGREE_KEY" };
                        for (var bit in PURPOSES) {
                            if (purposes & Number(bit)) names.push(PURPOSES[bit]);
                        }
                        FS.emit("crypto.keystore_keyspec", "android.security.keystore.KeyGenParameterSpec", "build", {
                            alias: safe(function () { return str(spec.getKeystoreAlias()); }),
                            purposes: names,
                            key_size: safe(function () { return spec.getKeySize(); }),
                            block_modes: list("getBlockModes"),
                            paddings: list("getEncryptionPaddings"),
                            digests: list("getDigests"),
                            user_auth_required: safe(function () { return spec.isUserAuthenticationRequired(); }),
                            randomized_encryption_required: safe(function () { return spec.isRandomizedEncryptionRequired(); }),
                            strongbox_backed: safe(function () { return spec.isStrongBoxBacked(); })
                        }, FS.javaStack());
                    }
                    return spec;
                };
            });
        }

        // =====================================================================
        // java.security.SecureRandom seeding
        // =====================================================================
        if (FS.hookEnabled("crypto", "random")) {
            var SecureRandom = FS.useClass("java.security.SecureRandom");

            var reportSeed = function (method, types, args) {
                // Only explicit seeds matter; the no-arg constructor must not use up the budget.
                var sig = types.join(",");
                if (!((sig === "[B" && args[0]) || sig === "long")) return;
                if (!FS.budget("crypto.securerandom_seed")) return;
                var fields = { method: method };
                if (sig === "[B") {
                    fields.seed_len = args[0].length;
                    fields.seed_hex = FS.logRawKeys() ? FS.hex(args[0]) : "[redacted]";
                } else {
                    fields.seed_len = 8;
                    fields.seed_hex = FS.logRawKeys() ? str(args[0]) : "[redacted]";
                }
                FS.emit("crypto.securerandom_seed", "java.security.SecureRandom", method, fields, FS.javaStack());
            };

            FS.hookAll(SecureRandom, "setSeed", function (original, types) {
                return function () {
                    reportSeed("setSeed", types, arguments);
                    return original.apply(this, arguments);
                };
            });
            FS.hookAll(SecureRandom, "$init", function (original, types) {
                return function () {
                    reportSeed("<init>", types, arguments);
                    return original.apply(this, arguments);
                };
            });
        }
    });
})();
