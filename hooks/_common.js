/**
 * Shared helpers for every frida-suite hook script.
 *
 * core/hook_loader.py prepends this file (after the CONFIG header) to each hook script,
 * so every script gets the same event envelope, limits and redaction rules.
 * Written in ES5 so it runs unchanged on Frida's QuickJS and V8 runtimes.
 */

var FS = (function () {
    var cfg = (typeof CONFIG !== "undefined" && CONFIG) ? CONFIG : {};
    var limits = cfg.limits || {};
    var maxLoggedBytes = limits.max_logged_bytes || 512;
    var maxEventsPerHook = limits.max_events_per_hook || 500;
    var maxStackFrames = (typeof limits.max_stack_frames === "number") ? limits.max_stack_frames : 32;
    var counts = {};
    var ThreadClass = null;

    function hookEnabled(category, name) {
        if (!cfg.hooks || !cfg.hooks[category]) {
            return true;
        }
        return cfg.hooks[category][name] !== false;
    }

    function logRawKeys() {
        return !!(cfg.security && cfg.security.log_raw_keys === true);
    }

    /**
     * In-script rate limit. The Python logger drops events past max_events_per_hook and
     * writes one session.suppressed marker; we send exactly one event past the limit so
     * that marker still appears, then stop paying for hex dumps, stack walks and IPC.
     */
    function budget(hook) {
        var used = counts[hook] || 0;
        counts[hook] = used + 1;
        return used <= maxEventsPerHook;
    }

    /** Drop null/undefined fields: the event schema marks them optional, not nullable. */
    function compact(obj) {
        var out = {};
        for (var k in obj) {
            if (Object.prototype.hasOwnProperty.call(obj, k) && obj[k] !== null && obj[k] !== undefined) {
                out[k] = obj[k];
            }
        }
        return out;
    }

    function javaStack() {
        if (maxStackFrames <= 0 || typeof Java === "undefined") {
            return undefined;
        }
        try {
            if (ThreadClass === null) {
                ThreadClass = Java.use("java.lang.Thread");
            }
            var trace = ThreadClass.currentThread().getStackTrace();
            var frames = [];
            // Skip getStackTrace, the hook trampoline and the hooked method itself.
            for (var i = 3; i < trace.length && frames.length < maxStackFrames; i++) {
                frames.push(trace[i].toString());
            }
            return frames;
        } catch (e) {
            return undefined;
        }
    }

    function emit(hook, cls, method, args, stack) {
        var event = {
            schema_version: 1,
            timestamp: new Date().toISOString(),
            hook: hook,
            args: compact(args || {})
        };
        if (cls) event["class"] = cls;
        if (method) event.method = method;
        if (stack && stack.length) event.stack_trace = stack;
        try {
            send(event);
        } catch (e) {}
    }

    /** Hex of bytes[offset, offset+length), capped at max_logged_bytes. Accepts Java arrays and ArrayBuffers. */
    function hex(bytes, offset, length) {
        if (bytes === null || bytes === undefined) return null;
        // readByteArray() returns an ArrayBuffer; detect it without instanceof (realm-safe).
        if (typeof bytes.byteLength === "number" && typeof bytes.length !== "number") {
            bytes = new Uint8Array(bytes);
        }
        if (typeof bytes.length !== "number") return null;
        var start = offset || 0;
        var count = (typeof length === "number") ? length : bytes.length - start;
        count = Math.max(0, Math.min(count, bytes.length - start, maxLoggedBytes));
        var parts = new Array(count);
        for (var i = 0; i < count; i++) {
            var b = (bytes[start + i] & 0xff).toString(16);
            parts[i] = b.length === 1 ? "0" + b : b;
        }
        return parts.join("");
    }

    /**
     * Short non-reversible fingerprint (FNV-1a, 32-bit) of key material. Lets reports spot the
     * same key being reused across operations or app restarts without logging the key itself.
     */
    function fingerprint(bytes) {
        if (!bytes || typeof bytes.length !== "number" || bytes.length === 0) return null;
        var h = 0x811c9dc5;
        for (var i = 0; i < bytes.length; i++) {
            h ^= (bytes[i] & 0xff);
            h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
        }
        var s = h.toString(16);
        while (s.length < 8) s = "0" + s;
        return s;
    }

    /** True when every byte is printable ASCII: a strong hint the key is a hard-coded string. */
    function isPrintable(bytes) {
        if (!bytes || typeof bytes.length !== "number" || bytes.length === 0) return false;
        for (var i = 0; i < bytes.length; i++) {
            var b = bytes[i] & 0xff;
            if (b < 0x20 || b > 0x7e) return false;
        }
        return true;
    }

    /** Describe key material according to the log_raw_keys setting. */
    function keyFields(encoded) {
        if (!encoded || typeof encoded.length !== "number") return {};
        return {
            key_length: encoded.length,
            key_hex: logRawKeys() ? hex(encoded) : "[redacted]",
            key_fingerprint: fingerprint(encoded),
            key_printable: isPrintable(encoded)
        };
    }

    function typeNames(overload) {
        var types = overload.argumentTypes || [];
        var names = [];
        for (var i = 0; i < types.length; i++) {
            var t = types[i];
            names.push(t && (t.className || t.name) ? (t.className || t.name) : String(t));
        }
        return names;
    }

    /**
     * Replace every overload of klass.methodName. `factory(original, argTypes)` returns the new
     * implementation; it must call `original.apply(this, arguments)` itself. Calling the
     * captured overload (instead of this.method(...)) avoids re-dispatch through Frida's
     * overload resolution, which is slower and can pick the wrong overload for null args.
     */
    function hookAll(klass, methodName, factory) {
        var method = klass ? klass[methodName] : null;
        if (!method) return 0;
        var overloads = method.overloads || [method];
        var hooked = 0;
        for (var i = 0; i < overloads.length; i++) {
            try {
                overloads[i].implementation = factory(overloads[i], typeNames(overloads[i]));
                hooked++;
            } catch (e) {}
        }
        return hooked;
    }

    function useClass(name) {
        try {
            return Java.use(name);
        } catch (e) {
            return null;
        }
    }

    function className(obj) {
        try {
            if (obj && obj.$className) return obj.$className;
            if (obj && obj.getClass) return obj.getClass().getName();
        } catch (e) {}
        return null;
    }

    function note(level, code, message) {
        emit("session.note", null, null, { level: level, code: code, message: message });
    }

    function whenJavaReady(fn) {
        if (typeof Java === "undefined") return;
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

    return {
        maxLoggedBytes: maxLoggedBytes,
        hookEnabled: hookEnabled,
        logRawKeys: logRawKeys,
        budget: budget,
        compact: compact,
        javaStack: javaStack,
        emit: emit,
        hex: hex,
        fingerprint: fingerprint,
        isPrintable: isPrintable,
        keyFields: keyFields,
        typeNames: typeNames,
        hookAll: hookAll,
        useClass: useClass,
        className: className,
        note: note,
        whenJavaReady: whenJavaReady
    };
})();
