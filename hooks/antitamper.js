/**
 * Frida script for intercepting application root, debugger, and emulator checks.
 * Observes application defense mechanisms without bypassing them.
 */

(function () {
    if (typeof Java === "undefined") {
        return;
    }

    function isHookEnabled(name) {
        if (typeof CONFIG === "undefined" || !CONFIG.hooks) return true;
        if (!CONFIG.hooks.antitamper) return true;
        return CONFIG.hooks.antitamper[name] !== false;
    }

    var rootEnabled = isHookEnabled("root");
    var rootExecEnabled = rootEnabled && isHookEnabled("root_exec");
    var debuggerEnabled = isHookEnabled("debugger");
    var emulatorEnabled = isHookEnabled("emulator");
    var sslPinningEnabled = isHookEnabled("ssl_pinning");

    if (!rootEnabled && !debuggerEnabled && !emulatorEnabled && !sslPinningEnabled) {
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
        // ==========================================
        // 1. Root Detection Hooks (T-009)
        // ==========================================
        if (rootEnabled) {
            // Binaries matched by exact file name ("/su" as a substring also hit paths
            // like /sdcard/subtitles), plus path fragments for root managers and their
            // module/hiding frameworks (Magisk, KernelSU, APatch, Zygisk, LSPosed, Riru).
            var ROOT_BINARIES = {
                "su": true, "busybox": true, "daemonsu": true, "magisk": true, "magiskhide": true,
                "magiskpolicy": true, "resetprop": true, "ksud": true, "apd": true
            };
            var ROOT_PATH_FRAGMENTS = [
                "superuser", "supersu", "magisk", "/data/adb/ksu", "/data/adb/ap", "/data/adb/modules",
                "zygisk", "lsposed", "edxposed", "riru", "shamiko",
                "/system/xbin/which", "/system/bin/which", "/data/local/su",
                "/system/sd/xbin/su", "/system/bin/failsafe/su"
            ];

            // 1.1 File-existence checks, observed at the native libc layer.
            // java.io.File.exists is deliberately NOT patched through the Java bridge:
            // it is a hot framework method and patching it crashed the target (ART
            // SIGSEGV / JNI abort) on the Android 11 x86 emulator. Hooking libc
            // access/faccessat/stat/open covers Java and native root checks alike.
            (function installNativeFileCheckHooks() {
                if (typeof Interceptor === "undefined" || typeof Process === "undefined") {
                    return;
                }
                var libc = null;
                try {
                    libc = Process.getModuleByName("libc.so");
                } catch (e) {
                    return;
                }

                // pathArg = index of the path argument in each libc function
                var NATIVE_TARGETS = [
                    { name: "access", pathArg: 0, isSuccess: function (r) { return r.toInt32() === 0; } },
                    { name: "faccessat", pathArg: 1, isSuccess: function (r) { return r.toInt32() === 0; } },
                    { name: "stat", pathArg: 0, isSuccess: function (r) { return r.toInt32() === 0; } },
                    { name: "stat64", pathArg: 0, isSuccess: function (r) { return r.toInt32() === 0; } },
                    { name: "lstat", pathArg: 0, isSuccess: function (r) { return r.toInt32() === 0; } },
                    { name: "lstat64", pathArg: 0, isSuccess: function (r) { return r.toInt32() === 0; } },
                    { name: "open", pathArg: 0, isSuccess: function (r) { return r.toInt32() >= 0; } },
                    { name: "openat", pathArg: 1, isSuccess: function (r) { return r.toInt32() >= 0; } },
                    { name: "fopen", pathArg: 0, isSuccess: function (r) { return !r.isNull(); } },
                    { name: "readlink", pathArg: 0, isSuccess: function (r) { return r.toInt32() >= 0; } },
                    { name: "readlinkat", pathArg: 1, isSuccess: function (r) { return r.toInt32() >= 0; } }
                ];
                // Re-entrancy guard per thread: sending and symbolicating can themselves
                // open files. A single global flag also silenced checks made concurrently
                // on other threads, which is exactly when root detectors run in parallel.
                var busyThreads = {};
                function currentThread() {
                    try { return Process.getCurrentThreadId(); } catch (e) { return 0; }
                }

                function matchesRootIndicator(path) {
                    var lowerPath = path.toLowerCase();
                    var base = lowerPath.substring(lowerPath.lastIndexOf("/") + 1);
                    if (ROOT_BINARIES[base] === true) {
                        return true;
                    }
                    for (var i = 0; i < ROOT_PATH_FRAGMENTS.length; i++) {
                        if (lowerPath.indexOf(ROOT_PATH_FRAGMENTS[i]) !== -1) {
                            return true;
                        }
                    }
                    return false;
                }

                function nativeBacktrace(context) {
                    try {
                        var frames = [];
                        if (typeof Backtracer !== "undefined" && Backtracer.ACCURATE) {
                            try {
                                frames = Thread.backtrace(context, Backtracer.ACCURATE);
                            } catch (e) {
                                frames = [];
                            }
                        }
                        if ((!frames || frames.length === 0) && typeof Backtracer !== "undefined" && Backtracer.FUZZY) {
                            try {
                                frames = Thread.backtrace(context, Backtracer.FUZZY);
                            } catch (e) {
                                frames = [];
                            }
                        }
                        return (frames || [])
                            .slice(0, 10)
                            .map(function (addr) { return String(DebugSymbol.fromAddress(addr)); });
                    } catch (e) {
                        return [];
                    }
                }

                NATIVE_TARGETS.forEach(function (target) {
                    var addr = null;
                    try {
                        addr = libc.findExportByName(target.name);
                    } catch (e) {}
                    if (!addr) {
                        return;
                    }
                    try {
                        Interceptor.attach(addr, {
                            onEnter: function (args) {
                                this.rootPath = null;
                                this.tid = currentThread();
                                if (busyThreads[this.tid]) {
                                    return;
                                }
                                try {
                                    var ptr = args[target.pathArg];
                                    if (ptr && !ptr.isNull()) {
                                        var p = ptr.readCString();
                                        if (p && matchesRootIndicator(p)) {
                                            this.rootPath = p;
                                            this.rootTrace = nativeBacktrace(this.context);
                                        }
                                    }
                                } catch (e) {}
                            },
                            onLeave: function (retval) {
                                if (this.rootPath === null || busyThreads[this.tid]) {
                                    return;
                                }
                                busyThreads[this.tid] = true;
                                try {
                                    var exists = false;
                                    if (target.isSuccess) {
                                        exists = Boolean(target.isSuccess(retval));
                                    } else {
                                        exists = retval.toInt32() === 0;
                                    }
                                    send({
                                        schema_version: 1,
                                        timestamp: new Date().toISOString(),
                                        hook: "tamper.root_check",
                                        class: "libc",
                                        method: target.name,
                                        args: {
                                            technique: "file_exists",
                                            path: this.rootPath,
                                            returned: exists
                                        },
                                        result_summary: "returned " + exists,
                                        stack_trace: this.rootTrace
                                    });
                                } catch (e) {}
                                delete busyThreads[this.tid];
                            }
                        });
                    } catch (e) {}
                });
            })();

            // 1.2 Native process execution check (libjavacore.so ExecStrings)
            // Intercepts the native C++ ExecStrings constructor in libjavacore.so that transforms
            // Java String[] commands into native char** argv before process execution.
            // Avoids patching Java methods (ProcessBuilder/Runtime) which corrupts ART DexCache on x86 emulators.
            if (rootExecEnabled) {
                (function installNativeExecHooks() {
                    if (typeof Interceptor === "undefined" || typeof Process === "undefined") {
                        return;
                    }
                    var javacore = null;
                    try {
                        javacore = Process.findModuleByName("libjavacore.so");
                    } catch (e) {}
                    if (!javacore) {
                        return;
                    }

                    var ROOT_CMDS = ["su", "which", "busybox", "mount", "getprop ro.build.tags"];
                    var ctorSymbols = [
                        "_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray",
                        "_ZN11ExecStringsC2EP7_JNIEnvP13_jobjectArray"
                    ];

                    ctorSymbols.forEach(function (sym) {
                        var addr = null;
                        try {
                            addr = javacore.findExportByName(sym);
                        } catch (e) {}
                        if (!addr) {
                            return;
                        }

                        try {
                            Interceptor.attach(addr, {
                                onEnter: function (args) {
                                    this.self = args[0];
                                },
                                onLeave: function (retval) {
                                    try {
                                        if (!this.self) return;
                                        // In ExecStrings struct: offset 0 is JNIEnv*, offset 1 is jobjectArray, offset 2 is char** argv
                                        var ptrSize = Process.pointerSize || 4;
                                        var argvPtr = this.self.add(ptrSize * 2).readPointer();
                                        if (argvPtr.isNull()) return;

                                        var parts = [];
                                        for (var i = 0; i < 30; i++) {
                                            var strPtr = argvPtr.add(i * ptrSize).readPointer();
                                            if (strPtr.isNull()) break;
                                            var arg = strPtr.readCString();
                                            if (arg) parts.push(arg);
                                        }

                                        var cmdStr = parts.join(" ");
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
                                                class: "libjavacore",
                                                method: "ExecStrings",
                                                args: {
                                                    technique: "exec",
                                                    command: cmdStr,
                                                    returned: "Process"
                                                },
                                                result_summary: "executed: " + cmdStr
                                            });
                                        }
                                    } catch (e) {}
                                }
                            });
                        } catch (e) {}
                    });
                })();
            }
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

        // ==========================================
        // 4. SSL Pinning Detection Hooks (T-010)
        // ==========================================
        if (sslPinningEnabled) {
            var hookedTrustManagers = {};

            function hookCustomTrustManager(className) {
                if (!className || hookedTrustManagers[className]) return;
                hookedTrustManagers[className] = true;

                // Ignore standard platform / system trust managers
                var lowerCls = className.toLowerCase();
                if (
                    lowerCls.indexOf("conscrypt") !== -1 ||
                    lowerCls.indexOf("android.security.") !== -1 ||
                    className === "javax.net.ssl.X509TrustManager"
                ) {
                    return;
                }

                try {
                    var TMClass = Java.use(className);
                    if (TMClass && TMClass.checkServerTrusted) {
                        var overloads = TMClass.checkServerTrusted.overloads;
                        for (var o = 0; o < overloads.length; o++) {
                            (function (origCheck) {
                                origCheck.implementation = function () {
                                    try {
                                        send({
                                            schema_version: 1,
                                            timestamp: new Date().toISOString(),
                                            hook: "tamper.ssl_pinning",
                                            class: className,
                                            method: "checkServerTrusted",
                                            args: {
                                                mechanism: "custom_trustmanager",
                                                source: "runtime"
                                            },
                                            result_summary: "Custom TrustManager checkServerTrusted called on " + className
                                        });
                                    } catch (e) {}
                                    return origCheck.apply(this, arguments);
                                };
                            })(overloads[o]);
                        }
                    }
                } catch (err) {}
            }

            // 4.1 Discover custom TrustManagers via SSLContext.init
            try {
                var SSLContextClass = Java.use("javax.net.ssl.SSLContext");
                var initOverloads = SSLContextClass.init.overloads;
                for (var s = 0; s < initOverloads.length; s++) {
                    (function (origInit) {
                        origInit.implementation = function (keyManagers, trustManagers, secureRandom) {
                            try {
                                if (trustManagers) {
                                    for (var t = 0; t < trustManagers.length; t++) {
                                        var tm = trustManagers[t];
                                        if (tm) {
                                            var tmCls = tm.$className || (tm.getClass ? tm.getClass().getName() : "");
                                            if (tmCls) {
                                                hookCustomTrustManager(tmCls);
                                            }
                                        }
                                    }
                                }
                            } catch (e) {}
                            return origInit.apply(this, arguments);
                        };
                    })(initOverloads[s]);
                }
            } catch (err) {}

            // 4.2 Discover custom TrustManagers via TrustManagerFactory.getTrustManagers
            try {
                var TMFClass = Java.use("javax.net.ssl.TrustManagerFactory");
                if (TMFClass.getTrustManagers) {
                    var origGetTM = TMFClass.getTrustManagers;
                    TMFClass.getTrustManagers.implementation = function () {
                        var ret = origGetTM.call(this);
                        try {
                            if (ret) {
                                for (var i = 0; i < ret.length; i++) {
                                    var tmObj = ret[i];
                                    if (tmObj) {
                                        var cls = tmObj.$className || (tmObj.getClass ? tmObj.getClass().getName() : "");
                                        if (cls) {
                                            hookCustomTrustManager(cls);
                                        }
                                    }
                                }
                            }
                        } catch (e) {}
                        return ret;
                    };
                }
            } catch (err) {}

            // 4.3 Hook OkHttp CertificatePinner.check
            function hookOkHttpCertPinnerClass(pinnerClassName) {
                try {
                    var CertPinnerClass = Java.use(pinnerClassName);
                    if (CertPinnerClass && CertPinnerClass.check) {
                        var checkOverloads = CertPinnerClass.check.overloads;
                        for (var c = 0; c < checkOverloads.length; c++) {
                            (function (origCheck) {
                                origCheck.implementation = function () {
                                    var hostname = "";
                                    if (arguments.length > 0 && arguments[0] !== null) {
                                        hostname = String(arguments[0]);
                                    }
                                    try {
                                        send({
                                            schema_version: 1,
                                            timestamp: new Date().toISOString(),
                                            hook: "tamper.ssl_pinning",
                                            class: pinnerClassName,
                                            method: "check",
                                            args: {
                                                mechanism: "okhttp_certificatepinner",
                                                hostname: hostname,
                                                source: "runtime"
                                            },
                                            result_summary: "CertificatePinner.check called for " + hostname
                                        });
                                    } catch (e) {}
                                    return origCheck.apply(this, arguments);
                                };
                            })(checkOverloads[c]);
                        }
                        return true;
                    }
                } catch (err) {}
                return false;
            }

            var okhttp3Hooked = hookOkHttpCertPinnerClass("okhttp3.CertificatePinner");
            var okhttp2Hooked = hookOkHttpCertPinnerClass("com.squareup.okhttp.CertificatePinner");

            // If not yet loaded, listen on ClassLoader.loadClass
            if (!okhttp3Hooked || !okhttp2Hooked) {
                try {
                    var ClassLoaderClass = Java.use("java.lang.ClassLoader");
                    var origLoadClass = ClassLoaderClass.loadClass.overload("java.lang.String");
                    origLoadClass.implementation = function (className) {
                        var ret = origLoadClass.call(this, className);
                        if (!okhttp3Hooked && className === "okhttp3.CertificatePinner") {
                            if (hookOkHttpCertPinnerClass("okhttp3.CertificatePinner")) {
                                okhttp3Hooked = true;
                            }
                        }
                        if (!okhttp2Hooked && className === "com.squareup.okhttp.CertificatePinner") {
                            if (hookOkHttpCertPinnerClass("com.squareup.okhttp.CertificatePinner")) {
                                okhttp2Hooked = true;
                            }
                        }
                        return ret;
                    };
                } catch (err) {}
            }
        }
    });
})();

