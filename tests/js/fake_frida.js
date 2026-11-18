/**
 * Minimal fake of the Frida Java bridge for running hook scripts under plain Node.
 *
 * It models the parts the hooks rely on: Java.use() returning class wrappers whose methods
 * expose `.overloads`, each overload carrying `argumentTypes` and an assignable
 * `implementation`, and being callable with `.apply(thisObj, args)` to reach the original.
 *
 * Usage (from a test):
 *   const { createRuntime } = require("./tests/js/fake_frida.js");
 *   const rt = createRuntime();
 *   rt.defineClass("javax.crypto.Cipher", { init: [{ types: ["int", "java.security.Key"], impl() {} }] });
 *   rt.load(sourceCode);              // the exact string core/hook_loader.py builds
 *   rt.invoke("javax.crypto.Cipher", "init", ["int", "java.security.Key"], cipherObj, [1, key]);
 *   rt.sent                           // events passed to send()
 */
"use strict";

const vm = require("vm");

function createRuntime(options) {
    const opts = options || {};
    const classes = {};
    const sent = [];
    const attached = [];

    function makeOverload(className, methodName, spec) {
        const original = function () {
            return spec.impl ? spec.impl.apply(this, arguments) : undefined;
        };
        let replacement = null;
        Object.defineProperty(original, "implementation", {
            get() { return replacement; },
            set(fn) { replacement = fn; },
        });
        original.argumentTypes = (spec.types || []).map((t) => ({ className: t, name: t }));
        original.methodName = methodName;
        original.holder = className;
        return original;
    }

    function defineClass(name, methods) {
        const wrapper = { $className: name };
        for (const methodName of Object.keys(methods || {})) {
            const overloads = methods[methodName].map((spec) => makeOverload(name, methodName, spec));
            const dispatcher = function () {
                return overloads[0].apply(this, arguments);
            };
            dispatcher.overloads = overloads;
            wrapper[methodName] = dispatcher;
        }
        classes[name] = wrapper;
        return wrapper;
    }

    function findOverload(className, methodName, types) {
        const klass = classes[className];
        if (!klass || !klass[methodName]) {
            throw new Error("no such method " + className + "." + methodName);
        }
        const wanted = (types || []).join(",");
        const match = klass[methodName].overloads.find(
            (o) => o.argumentTypes.map((t) => t.className).join(",") === wanted
        );
        if (!match) throw new Error("no overload " + className + "." + methodName + "(" + wanted + ")");
        return match;
    }

    /** Call a method the way the app would: through the hook if one is installed. */
    function invoke(className, methodName, types, thisObj, args) {
        const ov = findOverload(className, methodName, types);
        const target = ov.implementation || ov;
        return target.apply(thisObj, args || []);
    }

    function isHooked(className, methodName) {
        const klass = classes[className];
        if (!klass || !klass[methodName]) return false;
        return klass[methodName].overloads.some((o) => o.implementation !== null);
    }

    const Java = {
        available: true,
        perform(fn) { fn(); },
        use(name) {
            if (classes[name]) return classes[name];
            if (name === "java.lang.Thread") {
                return {
                    currentThread() {
                        return {
                            getStackTrace() {
                                return (opts.stack || []).map((f) => ({ toString: () => f }));
                            },
                        };
                    },
                };
            }
            throw new Error("java.lang.ClassNotFoundException: " + name);
        },
        cast(obj) { return obj; },
    };

    const context = {
        Java,
        send(msg) { sent.push(JSON.parse(JSON.stringify(msg))); },
        console,
        setInterval,
        clearInterval,
        setTimeout,
        clearTimeout,
        Process: opts.Process,
        Module: opts.Module,
        Interceptor: opts.Interceptor || {
            attach(ptr, callbacks) { attached.push({ ptr, callbacks }); },
        },
    };
    if (opts.noJava) delete context.Java;
    vm.createContext(context);

    return {
        sent,
        attached,
        classes,
        defineClass,
        invoke,
        isHooked,
        load(source) { vm.runInContext(source, context, { filename: "hook.js" }); },
        context,
    };
}

/** Java byte[] stand-in: a plain array of signed bytes. */
function jbytes(values) {
    return values.map((v) => (v > 127 ? v - 256 : v));
}

module.exports = { createRuntime, jbytes };
