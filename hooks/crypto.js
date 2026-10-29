/**
 * Frida script for intercepting Java Cryptography Architecture (JCA) APIs.
 * Hooks: javax.crypto.Cipher
 */

(function () {
    if (typeof Java === "undefined" || !Java.available) {
        return;
    }

    Java.perform(function () {
        // Configuration check
        if (typeof CONFIG !== "undefined" && CONFIG.hooks && CONFIG.hooks.crypto) {
            if (CONFIG.hooks.crypto.cipher === false) {
                return;
            }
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
                // Skip the top Frida/Thread frames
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

        var Cipher = null;
        try {
            Cipher = Java.use("javax.crypto.Cipher");
        } catch (e) {
            return;
        }

        // 1. Hook Cipher.getInstance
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
                        args: {
                            transformation: transformation
                        },
                        stack_trace: getStackTrace()
                    });
                } catch (err) {}

                return result;
            };
        }

        // Helper to extract key and IV from init arguments
        function parseInitArgs(cipherInstance, args) {
            var details = {
                opmode: "UNKNOWN",
                transformation: null,
                key_algorithm: null,
                key_hex: null,
                iv_hex: null
            };

            try {
                details.transformation = cipherInstance.getAlgorithm();
            } catch (e) {}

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
                            details.key_hex = bytesToHex(encoded, maxLoggedBytes);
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

        // 2. Hook Cipher.init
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

        // 3. Hook Cipher.update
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

        // 4. Hook Cipher.doFinal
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
    });
})();
