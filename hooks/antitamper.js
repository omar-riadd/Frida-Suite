/**
 * Frida script for intercepting application root, debugger, and emulator checks.
 * Observes application defense mechanisms without bypassing them.
 */

(function () {
    if (typeof Java === "undefined" || !Java.available) {
        return;
    }

    function isHookEnabled(name) {
        if (typeof CONFIG === "undefined" || !CONFIG.hooks) return true;
        if (!CONFIG.hooks.antitamper) return true;
        return CONFIG.hooks.antitamper[name] !== false;
    }

    var rootEnabled = isHookEnabled("root");
    var debuggerEnabled = isHookEnabled("debugger");
    var emulatorEnabled = isHookEnabled("emulator");

    if (!rootEnabled && !debuggerEnabled && !emulatorEnabled) {
        return;
    }

    Java.perform(function () {
        // ==========================================
        // 1. Root Detection Hooks (T-009)
        // ==========================================
        if (rootEnabled) {
            var ROOT_FILE_INDICATORS = [
                "/su", "superuser", "supersu", "magisk", "daemonsu", "busybox",
                "/system/xbin/which", "/system/bin/which", "/data/local/su",
                "/system/sd/xbin/su", "/system/bin/failsafe/su"
            ];

            // 1.1 java.io.File.exists
            try {
                var FileClass = Java.use("java.io.File");
                var origExists = FileClass.exists;
                FileClass.exists.implementation = function () {
                    var ret = origExists.call(this);
                    try {
                        var path = this.getAbsolutePath();
                        var lowerPath = path.toLowerCase();
                        for (var i = 0; i < ROOT_FILE_INDICATORS.length; i++) {
                            if (lowerPath.indexOf(ROOT_FILE_INDICATORS[i]) !== -1) {
                                send({
                                    schema_version: 1,
                                    timestamp: new Date().toISOString(),
                                    hook: "tamper.root_check",
                                    class: "java.io.File",
                                    method: "exists",
                                    args: {
                                        technique: "file_exists",
                                        path: path,
                                        returned: ret
                                    },
                                    result_summary: "returned " + ret
                                });
                                break;
                            }
                        }
                    } catch (e) {}
                    return ret;
                };
            } catch (err) {}

            // 1.2 java.lang.Runtime.exec
            try {
                var RuntimeClass = Java.use("java.lang.Runtime");
                var ROOT_CMDS = ["su", "which", "busybox", "mount", "getprop ro.build.tags"];
                var execOverloads = RuntimeClass.exec.overloads;

                for (var j = 0; j < execOverloads.length; j++) {
                    (function (origExec) {
                        origExec.implementation = function () {
                            var cmdStr = "";
                            if (arguments.length > 0) {
                                var arg0 = arguments[0];
                                if (typeof arg0 === "string") {
                                    cmdStr = arg0;
                                } else if (arg0 && arg0.length !== undefined) {
                                    var parts = [];
                                    for (var a = 0; a < arg0.length; a++) {
                                        parts.push(arg0[a]);
                                    }
                                    cmdStr = parts.join(" ");
                                } else if (arg0) {
                                    cmdStr = arg0.toString();
                                }
                            }

                            var ret = origExec.apply(this, arguments);

                            try {
                                var lowerCmd = cmdStr.toLowerCase();
                                var isRootExec = false;
                                for (var c = 0; c < ROOT_CMDS.length; c++) {
                                    if (lowerCmd.indexOf(ROOT_CMDS[c]) !== -1) {
                                        isRootExec = true;
                                        break;
                                    }
                                }

                                if (isRootExec) {
                                    send({
                                        schema_version: 1,
                                        timestamp: new Date().toISOString(),
                                        hook: "tamper.root_check",
                                        class: "java.lang.Runtime",
                                        method: "exec",
                                        args: {
                                            technique: "exec",
                                            command: cmdStr,
                                            returned: "Process"
                                        },
                                        result_summary: "executed: " + cmdStr
                                    });
                                }
                            } catch (e) {}

                            return ret;
                        };
                    })(execOverloads[j]);
                }
            } catch (err) {}
        }

        // ==========================================
        // 2. Debugger Detection Hooks (T-009)
        // ==========================================
        if (debuggerEnabled) {
            try {
                var DebugClass = Java.use("android.os.Debug");

                if (DebugClass.isDebuggerConnected) {
                    var origIsDebuggerConnected = DebugClass.isDebuggerConnected;
                    DebugClass.isDebuggerConnected.implementation = function () {
                        var ret = origIsDebuggerConnected.call(this);
                        try {
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "tamper.debugger_check",
                                class: "android.os.Debug",
                                method: "isDebuggerConnected",
                                args: {
                                    technique: "is_debugger_connected",
                                    returned: ret
                                },
                                result_summary: "returned " + ret
                            });
                        } catch (e) {}
                        return ret;
                    };
                }

                if (DebugClass.waitingForDebugger) {
                    var origWaiting = DebugClass.waitingForDebugger;
                    DebugClass.waitingForDebugger.implementation = function () {
                        var ret = origWaiting.call(this);
                        try {
                            send({
                                schema_version: 1,
                                timestamp: new Date().toISOString(),
                                hook: "tamper.debugger_check",
                                class: "android.os.Debug",
                                method: "waitingForDebugger",
                                args: {
                                    technique: "waiting_for_debugger",
                                    returned: ret
                                },
                                result_summary: "returned " + ret
                            });
                        } catch (e) {}
                        return ret;
                    };
                }
            } catch (err) {}
        }

        // ==========================================
        // 3. Emulator Detection Hooks (T-009 / PCR-010)
        // ==========================================
        if (emulatorEnabled) {
            // PCR-010: Emit tool notice regarding Build field hooking limitation on ART
            try {
                send({
                    schema_version: 1,
                    timestamp: new Date().toISOString(),
                    hook: "session.note",
                    args: {
                        level: "warning",
                        code: "hook_unsupported",
                        message: "Build field hooking unsupported on this runtime; falling back to property inspection."
                    }
                });
            } catch (e) {}

            // Fallback: hook android.os.SystemProperties inspection for emulator artifacts
            try {
                var SysPropClass = Java.use("android.os.SystemProperties");
                var EMULATOR_PROPS = [
                    "ro.kernel.qemu", "ro.hardware", "ro.product.model", "ro.product.name",
                    "ro.product.device", "ro.build.flavor", "qemu.hw.mainkeys", "ro.bootloader",
                    "ro.hardware.virtual_device", "ro.product.cpu.abi"
                ];

                var getOverloads = SysPropClass.get.overloads;
                for (var p = 0; p < getOverloads.length; p++) {
                    (function (origGet) {
                        origGet.implementation = function () {
                            var propKey = arguments.length > 0 ? String(arguments[0]) : "";
                            var ret = origGet.apply(this, arguments);

                            try {
                                var lowerKey = propKey.toLowerCase();
                                for (var ep = 0; ep < EMULATOR_PROPS.length; ep++) {
                                    if (lowerKey === EMULATOR_PROPS[ep] || lowerKey.indexOf("qemu") !== -1) {
                                        send({
                                            schema_version: 1,
                                            timestamp: new Date().toISOString(),
                                            hook: "tamper.emulator_check",
                                            class: "android.os.SystemProperties",
                                            method: "get",
                                            args: {
                                                field: propKey,
                                                returned: ret
                                            },
                                            result_summary: "property " + propKey + " -> " + ret
                                        });
                                        break;
                                    }
                                }
                            } catch (e) {}

                            return ret;
                        };
                    })(getOverloads[p]);
                }
            } catch (err) {}
        }
    });
})();
