/**
 * Frida script for intercepting native OpenSSL/BoringSSL crypto entry points.
 * Hooks: EVP_EncryptUpdate, EVP_DecryptUpdate
 */

(function () {
    if (typeof Process === "undefined") {
        return;
    }

    if (typeof CONFIG !== "undefined" && CONFIG.hooks && CONFIG.hooks.crypto) {
        if (CONFIG.hooks.crypto.native === false) {
            return;
        }
    }

    var maxLoggedBytes = (typeof CONFIG !== "undefined" && CONFIG.limits && CONFIG.limits.max_logged_bytes) ? CONFIG.limits.max_logged_bytes : 512;

    function bytesToHex(buffer) {
        if (!buffer) return null;
        var bytes = new Uint8Array(buffer);
        var hex = [];
        for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i].toString(16);
            if (b.length === 1) b = "0" + b;
            hex.push(b);
        }
        return hex.join("");
    }

    var candidateNames = ["libcrypto.so", "libssl.so", "libboringssl.so"];
    var modulesToScan = [];

    for (var i = 0; i < candidateNames.length; i++) {
        try {
            var m = Process.findModuleByName(candidateNames[i]);
            if (m) {
                modulesToScan.push(m);
            }
        } catch (e) {}
    }

    // Fallback: search loaded modules containing crypto/ssl
    if (modulesToScan.length === 0) {
        try {
            var allModules = Process.enumerateModules();
            for (var j = 0; j < allModules.length; j++) {
                var lower = allModules[j].name.toLowerCase();
                if (lower.indexOf("crypto") !== -1 || lower.indexOf("ssl") !== -1) {
                    modulesToScan.push(allModules[j]);
                }
            }
        } catch (e) {}
    }

    var hookedCount = 0;
    var targetFunctions = ["EVP_EncryptUpdate", "EVP_DecryptUpdate"];

    for (var mIdx = 0; mIdx < modulesToScan.length; mIdx++) {
        var mod = modulesToScan[mIdx];

        for (var fIdx = 0; fIdx < targetFunctions.length; fIdx++) {
            var funcName = targetFunctions[fIdx];
            var funcPtr = null;
            try {
                funcPtr = Module.findExportByName(mod.name, funcName);
            } catch (findErr) {}
            if (!funcPtr) {
                continue;
            }

            (function (targetFunc, targetMod, ptr) {
                try {
                    Interceptor.attach(ptr, {
                        onEnter: function (args) {
                            try {
                                var inPtr = args[3];
                                var inLen = (args[4] && typeof args[4].toInt32 === "function") ? args[4].toInt32() : Number(args[4] || 0);
                                var dataHex = null;

                                var isNullPtr = inPtr && (typeof inPtr.isNull === "function" ? inPtr.isNull() : false);
                                if (inPtr && !isNullPtr && inLen > 0) {
                                    var readLen = Math.min(inLen, maxLoggedBytes);
                                    if (typeof inPtr.readByteArray === "function") {
                                        var buf = inPtr.readByteArray(readLen);
                                        dataHex = bytesToHex(buf);
                                    }
                                }

                                send({
                                    schema_version: 1,
                                    timestamp: new Date().toISOString(),
                                    hook: "crypto.native_evp_update",
                                    class: targetMod.name,
                                    method: targetFunc,
                                    args: {
                                        function: targetFunc,
                                        library: targetMod.name,
                                        len: inLen,
                                        data_hex: dataHex
                                    }
                                });
                            } catch (err) {}
                        }
                    });
                    hookedCount++;
                } catch (attachErr) {}
            })(funcName, mod, funcPtr);
        }
    }

    // PCR-010: If no native crypto libraries or symbols were hooked, emit session.note
    if (hookedCount === 0) {
        send({
            schema_version: 1,
            timestamp: new Date().toISOString(),
            hook: "session.note",
            args: {
                level: "info",
                code: "native_crypto_absent",
                message: "Native crypto library/symbols not detected in process."
            }
        });
    }
})();
