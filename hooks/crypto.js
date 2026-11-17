/**
 * Frida script for intercepting Java Cryptography Architecture (JCA) APIs.
 * Hooks: javax.crypto.Cipher, javax.crypto.Mac, java.security.MessageDigest, javax.crypto.KeyGenerator
 */

(function () {
    if (typeof Java === "undefined") {
        return;
    }

    function whenJavaReady(fn) {
        try {
            if (Java.available) {
                Java.perform(fn);
                return;
            }
        } catch (e) {
            return;
        }
        var attempts = 0;
        var timer = setInterval(function () {
            attempts++;
            try {
                if (Java.available) {
                    clearInterval(timer);
                    Java.perform(fn);
                } else if (attempts >= 200) {
                    clearInterval(timer);
                }
            } catch (e) {
                clearInterval(timer);
            }
        }, 25);
    }

    whenJavaReady(function () {
        function isHookEnabled(name) {
            if (typeof CONFIG === "undefined" || !CONFIG.hooks || !CONFIG.hooks.crypto) {
                return true;
            }
            return CONFIG.hooks.crypto[name] !== false;
        }

        function shouldLogRawKeys() {
            if (typeof CONFIG === "undefined" || !CONFIG.security) {
                return false;
            }
            return CONFIG.security.log_raw_keys === true;
        }

        var maxLoggedBytes = (typeof CONFIG !== "undefined" && CONFIG.limits && CONFIG.limits.max_logged_bytes) ? CONFIG.limits.max_logged_bytes : 512;

        function bytesToHex(bytes, maxBytes) {
            if (!bytes) return null;
            var limit = maxBytes || maxLoggedBytes;
            var len = Math.min(bytes.length, limit);
            var hex = [];
            for (var i = 0; i < len; i++) {
                var b = (bytes[i] & 0xFF).toString(16);
                if (b.length === 1) b = "0" + b;
                hex.push(b);
            }
            return hex.join("");
        }

        function getStackTrace() {
            try {
                var Thread = Java.use("java.lang.Thread");
                var trace = Thread.currentThread().getStackTrace();
                var frames = [];
                for (var i = 3; i < trace.length; i++) {
                    frames.push(trace[i].toString());
                }
                return frames;
            } catch (e) {
                return [];
            }
        }

        function resolveOpmode(opmode) {
            switch (opmode) {
                case 1: return "ENCRYPT";
                case 2: return "DECRYPT";
                case 3: return "WRAP";
                case 4: return "UNWRAP";
                default: return "OPMODE_" + opmode;
            }
        }

        // =========================================================================
        // 1. javax.crypto.Cipher
        // =========================================================================
        if (isHookEnabled("cipher")) {
            try {
                var Cipher = Java.use("javax.crypto.Cipher");

                var getInstanceOverloads = Cipher.getInstance.overloads;
                for (var i = 0; i < getInstanceOverloads.length; i++) {
                    getInstanceOverloads[i].implementation = function () {
                        var transformation = arguments[0] ? arguments[0].toString() : "unknown";
                        var result = this.getInstance.apply(this, arguments);

                        try {
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.cipher_getinstance",
                                class: "javax.crypto.Cipher",
                                method: "getInstance",
                                args: { transformation: transformation },
                                stack_trace: getStackTrace()
                            });
                        } catch (err) {}

                        return result;
                    };
                }

                function parseInitArgs(cipherInstance, args) {
                    var details = {
                        opmode: "UNKNOWN",
                        transformation: null,
                        key_algorithm: null,
                        key_hex: null,
                        key_length: null,
                        iv_hex: null
                    };

                    try { details.transformation = cipherInstance.getAlgorithm(); } catch (e) {}

                    if (args.length > 0 && typeof args[0] === "number") {
                        details.opmode = resolveOpmode(args[0]);
                    }

                    if (args.length > 1 && args[1] !== null) {
                        try {
                            var keyObj = args[1];
                            if (keyObj.getAlgorithm) {
                                details.key_algorithm = keyObj.getAlgorithm();
                            }
                            if (keyObj.getEncoded) {
                                var encoded = keyObj.getEncoded();
                                if (encoded) {
                                    details.key_length = encoded.length;
                                    if (shouldLogRawKeys()) {
                                        details.key_hex = bytesToHex(encoded, maxLoggedBytes);
                                    } else {
                                        details.key_hex = "[redacted]";
                                    }
                                }
                            }
                        } catch (e) {}
                    }

                    if (args.length > 2 && args[2] !== null) {
                        try {
                            var param = args[2];
                            var IvParameterSpec = Java.use("javax.crypto.spec.IvParameterSpec");
                            if (param.$className === "javax.crypto.spec.IvParameterSpec" || param instanceof IvParameterSpec) {
                                var ivBytes = Java.cast(param, IvParameterSpec).getIV();
                                if (ivBytes) {
                                    details.iv_hex = bytesToHex(ivBytes, maxLoggedBytes);
                                }
                            }
                        } catch (e) {}
                    }

                    if (!details.iv_hex) {
                        try {
                            var currentIv = cipherInstance.getIV();
                            if (currentIv) {
                                details.iv_hex = bytesToHex(currentIv, maxLoggedBytes);
                            }
                        } catch (e) {}
                    }

                    return details;
                }

                var initOverloads = Cipher.init.overloads;
                for (var j = 0; j < initOverloads.length; j++) {
                    initOverloads[j].implementation = function () {
                        var callArgs = arguments;
                        var res = this.init.apply(this, callArgs);

                        try {
                            var initDetails = parseInitArgs(this, callArgs);
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.cipher_init",
                                class: "javax.crypto.Cipher",
                                method: "init",
                                args: initDetails,
                                stack_trace: getStackTrace()
                            });
                        } catch (err) {}

                        return res;
                    };
                }

                var updateOverloads = Cipher.update.overloads;
                for (var k = 0; k < updateOverloads.length; k++) {
                    updateOverloads[k].implementation = function () {
                        var transformation = null;
                        try { transformation = this.getAlgorithm(); } catch (e) {}

                        var inputBytes = null;
                        var inputLen = 0;
                        var inputHex = null;

                        if (arguments.length > 0 && arguments[0] !== null) {
                            if (arguments[0].length !== undefined) {
                                inputBytes = arguments[0];
                                inputLen = inputBytes.length;
                                inputHex = bytesToHex(inputBytes, maxLoggedBytes);
                            }
                        }

                        var res = this.update.apply(this, arguments);

                        try {
                            var outputLen = res ? res.length : 0;
                            var outputHex = res ? bytesToHex(res, maxLoggedBytes) : null;

                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.cipher_update",
                                class: "javax.crypto.Cipher",
                                method: "update",
                                args: {
                                    transformation: transformation,
                                    input_len: inputLen,
                                    output_len: outputLen,
                                    input_hex: inputHex,
                                    output_hex: outputHex
                                },
                                stack_trace: getStackTrace()
                            });
                        } catch (err) {}

                        return res;
                    };
                }

                var doFinalOverloads = Cipher.doFinal.overloads;
                for (var m = 0; m < doFinalOverloads.length; m++) {
                    doFinalOverloads[m].implementation = function () {
                        var transformation = null;
                        try { transformation = this.getAlgorithm(); } catch (e) {}

                        var inputBytes = null;
                        var inputLen = 0;
                        var inputHex = null;

                        if (arguments.length > 0 && arguments[0] !== null) {
                            if (arguments[0].length !== undefined) {
                                inputBytes = arguments[0];
                                inputLen = inputBytes.length;
                                inputHex = bytesToHex(inputBytes, maxLoggedBytes);
                            }
                        }

                        var res = this.doFinal.apply(this, arguments);

                        try {
                            var outputLen = (res && res.length !== undefined) ? res.length : 0;
                            var outputHex = res ? bytesToHex(res, maxLoggedBytes) : null;

                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.cipher_dofinal",
                                class: "javax.crypto.Cipher",
                                method: "doFinal",
                                args: {
                                    transformation: transformation,
                                    input_len: inputLen,
                                    output_len: outputLen,
                                    input_hex: inputHex,
                                    output_hex: outputHex
                                },
                                stack_trace: getStackTrace()
                            });
                        } catch (err) {}

                        return res;
                    };
                }
            } catch (e) {}
        }

        // =========================================================================
        // 2. javax.crypto.Mac
        // =========================================================================
        if (isHookEnabled("mac")) {
            try {
                var Mac = Java.use("javax.crypto.Mac");

                var macGetInstanceOverloads = Mac.getInstance.overloads;
                for (var a = 0; a < macGetInstanceOverloads.length; a++) {
                    macGetInstanceOverloads[a].implementation = function () {
                        var algorithm = arguments[0] ? arguments[0].toString() : "unknown";
                        var res = this.getInstance.apply(this, arguments);
                        try {
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.mac_getinstance",
                                class: "javax.crypto.Mac",
                                method: "getInstance",
                                args: { algorithm: algorithm },
                                stack_trace: getStackTrace()
                            });
                        } catch (e) {}
                        return res;
                    };
                }

                var macInitOverloads = Mac.init.overloads;
                for (var b = 0; b < macInitOverloads.length; b++) {
                    macInitOverloads[b].implementation = function () {
                        var res = this.init.apply(this, arguments);
                        try {
                            var algorithm = null;
                            try { algorithm = this.getAlgorithm(); } catch (e) {}
                            var keyHex = null;
                            var keyLength = null;
                            if (arguments.length > 0 && arguments[0] !== null) {
                                try {
                                    var encoded = arguments[0].getEncoded();
                                    if (encoded) {
                                        keyLength = encoded.length;
                                        if (shouldLogRawKeys()) {
                                            keyHex = bytesToHex(encoded, maxLoggedBytes);
                                        } else {
                                            keyHex = "[redacted]";
                                        }
                                    }
                                } catch (e) {}
                            }
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.mac_init",
                                class: "javax.crypto.Mac",
                                method: "init",
                                args: {
                                    algorithm: algorithm,
                                    key_hex: keyHex,
                                    key_length: keyLength
                                },
                                stack_trace: getStackTrace()
                            });
                        } catch (e) {}
                        return res;
                    };
                }

                var macDoFinalOverloads = Mac.doFinal.overloads;
                for (var c = 0; c < macDoFinalOverloads.length; c++) {
                    macDoFinalOverloads[c].implementation = function () {
                        var algorithm = null;
                        try { algorithm = this.getAlgorithm(); } catch (e) {}
                        var inputLen = null;
                        if (arguments.length > 0 && arguments[0] !== null && arguments[0].length !== undefined) {
                            inputLen = arguments[0].length;
                        }
                        var res = this.doFinal.apply(this, arguments);
                        try {
                            var outputHex = res ? bytesToHex(res, maxLoggedBytes) : null;
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.mac_dofinal",
                                class: "javax.crypto.Mac",
                                method: "doFinal",
                                args: {
                                    algorithm: algorithm,
                                    input_len: inputLen,
                                    output_hex: outputHex
                                },
                                stack_trace: getStackTrace()
                            });
                        } catch (e) {}
                        return res;
                    };
                }
            } catch (e) {}
        }

        // =========================================================================
        // 3. java.security.MessageDigest
        // =========================================================================
        if (isHookEnabled("digest")) {
            try {
                var MessageDigest = Java.use("java.security.MessageDigest");

                var digestGetInstanceOverloads = MessageDigest.getInstance.overloads;
                for (var d = 0; d < digestGetInstanceOverloads.length; d++) {
                    digestGetInstanceOverloads[d].implementation = function () {
                        var algorithm = arguments[0] ? arguments[0].toString() : "unknown";
                        var res = this.getInstance.apply(this, arguments);
                        try {
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.digest_getinstance",
                                class: "java.security.MessageDigest",
                                method: "getInstance",
                                args: { algorithm: algorithm },
                                stack_trace: getStackTrace()
                            });
                        } catch (e) {}
                        return res;
                    };
                }

                var digestOverloads = MessageDigest.digest.overloads;
                for (var f = 0; f < digestOverloads.length; f++) {
                    digestOverloads[f].implementation = function () {
                        var algorithm = null;
                        try { algorithm = this.getAlgorithm(); } catch (e) {}
                        var inputLen = null;
                        var inputHex = null;
                        if (arguments.length > 0 && arguments[0] !== null && arguments[0].length !== undefined) {
                            inputLen = arguments[0].length;
                            inputHex = bytesToHex(arguments[0], maxLoggedBytes);
                        }
                        var res = this.digest.apply(this, arguments);
                        try {
                            var outputHex = (res && res.length !== undefined) ? bytesToHex(res, maxLoggedBytes) : null;
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.digest_digest",
                                class: "java.security.MessageDigest",
                                method: "digest",
                                args: {
                                    algorithm: algorithm,
                                    input_len: inputLen,
                                    input_hex: inputHex,
                                    output_hex: outputHex
                                },
                                stack_trace: getStackTrace()
                            });
                        } catch (e) {}
                        return res;
                    };
                }
            } catch (e) {}
        }

        // =========================================================================
        // 4. javax.crypto.KeyGenerator
        // =========================================================================
        if (isHookEnabled("keygen")) {
            try {
                var KeyGenerator = Java.use("javax.crypto.KeyGenerator");

                var keygenGetInstanceOverloads = KeyGenerator.getInstance.overloads;
                for (var g = 0; g < keygenGetInstanceOverloads.length; g++) {
                    keygenGetInstanceOverloads[g].implementation = function () {
                        var algorithm = arguments[0] ? arguments[0].toString() : "unknown";
                        var res = this.getInstance.apply(this, arguments);
                        try {
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "crypto.keygen_getinstance",
                                class: "javax.crypto.KeyGenerator",
                                method: "getInstance",
                                args: { algorithm: algorithm },
                                stack_trace: getStackTrace()
                            });
                        } catch (e) {}
                        return res;
                    };
                }

                var keygenOverloads = KeyGenerator.generateKey.overloads || [KeyGenerator.generateKey];
                for (var h = 0; h < keygenOverloads.length; h++) {
                    keygenOverloads[h].implementation = function () {
                        var key = this.generateKey.apply(this, arguments);
                        try {
                            var algorithm = null;
                            var keySize = 0;
                            var keyHex = null;

                        try { algorithm = this.getAlgorithm(); } catch (e) {}
                        if (key) {
                            try {
                                if (!algorithm && key.getAlgorithm) {
                                    algorithm = key.getAlgorithm();
                                }
                                if (key.getEncoded) {
                                    var enc = key.getEncoded();
                                    if (enc && enc.length) {
                                        keySize = enc.length * 8;
                                        if (shouldLogRawKeys()) {
                                            keyHex = bytesToHex(enc, maxLoggedBytes);
                                        } else {
                                            keyHex = "[redacted]";
                                        }
                                    }
                                }
                            } catch (e) {}
                        }

                        var eventArgs = {
                            algorithm: algorithm || "unknown",
                            key_size: keySize
                        };
                        if (keyHex !== null) {
                            eventArgs.key_hex = keyHex;
                        }

                        send({
                            schema_version: 1,
                            timestamp: new Date().toISOString(),
                            hook: "crypto.keygen_generatekey",
                            class: "javax.crypto.KeyGenerator",
                            method: "generateKey",
                            args: eventArgs,
                            stack_trace: getStackTrace()
                        });
                    } catch (e) {}
                    return key;
                };
            }
        } catch (e) {}
        }
    });
})();
