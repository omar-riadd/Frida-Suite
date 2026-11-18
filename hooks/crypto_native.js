/**
 * Frida script for intercepting native OpenSSL/BoringSSL crypto entry points.
 *
 *   EVP_EncryptUpdate / EVP_DecryptUpdate      -> crypto.native_evp_update
 *   EVP_AEAD_CTX_seal / EVP_AEAD_CTX_open      -> crypto.native_aead   (BoringSSL AEAD: AES-GCM,
 *                                                 ChaCha20-Poly1305; used by TLS and Conscrypt)
 *
 * Frida 17 removed the static Module.findExportByName(); exports are resolved through the
 * Module instance. Libraries loaded after the script starts (dlopen of an app's own
 * libcrypto, lazily loaded SDKs) are picked up through Process.attachModuleObserver.
 *
 * Requires hooks/_common.js (prepended by core/hook_loader.py) for the FS helper object.
 */

(function () {
    if (typeof Process === "undefined" || typeof Interceptor === "undefined" || typeof FS === "undefined") {
        return;
    }
    if (!FS.hookEnabled("crypto", "native")) {
        return;
    }

    var LIBRARY_PATTERN = /(crypto|ssl|boringssl|conscrypt)/i;
    var hookedAddresses = {};
    var hookedLibraries = [];

    function num(p) {
        if (p === null || p === undefined) return 0;
        if (typeof p === "number") return p;
        if (typeof p.toUInt32 === "function") return p.toUInt32();
        if (typeof p.toInt32 === "function") return p.toInt32();
        return Number(p) || 0;
    }

    function isNull(p) {
        return !p || (typeof p.isNull === "function" && p.isNull());
    }

    function readHex(p, len) {
        if (isNull(p) || len <= 0 || typeof p.readByteArray !== "function") return null;
        try {
            return FS.hex(p.readByteArray(Math.min(len, FS.maxLoggedBytes)));
        } catch (e) {
            return null;
        }
    }

    // ---------------------------------------------------------------------
    // Hook definitions
    // ---------------------------------------------------------------------

    // int EVP_{En,De}cryptUpdate(EVP_CIPHER_CTX *ctx, uint8_t *out, int *out_len, const uint8_t *in, int in_len)
    function evpUpdate(fn, library) {
        return {
            onEnter: function (args) {
                if (!FS.budget("crypto.native_evp_update")) return;
                var len = num(args[4]);
                FS.emit("crypto.native_evp_update", library, fn, {
                    "function": fn,
                    library: library,
                    len: len,
                    data_hex: readHex(args[3], len)
                });
            }
        };
    }

    // int EVP_AEAD_CTX_{seal,open}(const EVP_AEAD_CTX *ctx, uint8_t *out, size_t *out_len, size_t max_out_len,
    //                              const uint8_t *nonce, size_t nonce_len, const uint8_t *in, size_t in_len,
    //                              const uint8_t *ad, size_t ad_len)
    function aead(fn, library) {
        return {
            onEnter: function (args) {
                this.report = FS.budget("crypto.native_aead");
                if (!this.report) return;
                var inLen = num(args[7]);
                var nonceLen = num(args[5]);
                this.out = args[1];
                this.outLenPtr = args[2];
                this.fields = {
                    "function": fn,
                    library: library,
                    direction: fn === "EVP_AEAD_CTX_seal" ? "seal" : "open",
                    len: inLen,
                    nonce_hex: readHex(args[4], nonceLen),
                    ad_len: num(args[9]),
                    data_hex: readHex(args[6], inLen)
                };
            },
            onLeave: function (retval) {
                if (!this.report) return;
                var fields = this.fields;
                fields.ok = num(retval) === 1;
                if (fields.ok && !isNull(this.outLenPtr)) {
                    try {
                        var outLen = num(this.outLenPtr.readPointer());
                        fields.output_len = outLen;
                        fields.output_hex = readHex(this.out, outLen);
                    } catch (e) {}
                }
                FS.emit("crypto.native_aead", library, fields["function"], fields);
            }
        };
    }

    var TARGETS = [
        { name: "EVP_EncryptUpdate", build: evpUpdate },
        { name: "EVP_DecryptUpdate", build: evpUpdate },
        { name: "EVP_AEAD_CTX_seal", build: aead },
        { name: "EVP_AEAD_CTX_open", build: aead }
    ];

    // ---------------------------------------------------------------------
    // Installation
    // ---------------------------------------------------------------------

    function hookModule(mod) {
        if (!mod || !LIBRARY_PATTERN.test(mod.name)) return 0;
        var count = 0;
        for (var i = 0; i < TARGETS.length; i++) {
            var target = TARGETS[i];
            var addr = null;
            try {
                addr = mod.findExportByName(target.name);
            } catch (e) {}
            if (isNull(addr)) continue;
            var key = String(addr);
            // Several module names can re-export one implementation; hook each address once.
            if (hookedAddresses[key]) continue;
            try {
                Interceptor.attach(addr, target.build(target.name, mod.name));
                hookedAddresses[key] = true;
                count++;
            } catch (e) {}
        }
        if (count > 0) {
            hookedLibraries.push(mod.name);
        }
        return count;
    }

    var initial = 0;
    try {
        var modules = Process.enumerateModules();
        for (var m = 0; m < modules.length; m++) {
            initial += hookModule(modules[m]);
        }
    } catch (e) {}

    var watching = false;
    if (typeof Process.attachModuleObserver === "function") {
        try {
            Process.attachModuleObserver({
                onAdded: function (mod) {
                    if (hookModule(mod) > 0) {
                        FS.note("info", "native_crypto_hooked", "Hooked native crypto in late-loaded " + mod.name + ".");
                    }
                }
            });
            watching = true;
        } catch (e) {}
    }

    if (initial > 0) {
        FS.note("info", "native_crypto_hooked", "Hooked native crypto in " + hookedLibraries.join(", ") + ".");
    } else {
        FS.note("info", "native_crypto_absent",
            "Native crypto library/symbols not detected in process" +
            (watching ? "; will hook them if a library loads later." : "."));
    }
})();
