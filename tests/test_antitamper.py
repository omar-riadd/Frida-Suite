"""Unit tests for anti-tamper detection hooks (T-009)."""

import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock, patch
import pytest

from core.config import Config, load_config
from core.hook_loader import get_hooks_dir, load_enabled_hook_scripts, load_hook_script
from core.session import Session


def test_antitamper_script_exists_and_injects_config():
    hooks_dir = get_hooks_dir()
    assert (hooks_dir / "antitamper.js").is_file()

    code = load_hook_script("antitamper.js")
    assert code.startswith("var CONFIG = {")
    assert "tamper.root_check" in code
    assert "file_exists" in code
    assert "tamper.debugger_check" in code
    assert "is_debugger_connected" in code
    assert "tamper.emulator_check" in code
    assert "hook_unsupported" in code
    assert "tamper.ssl_pinning" in code
    assert "okhttp_certificatepinner" in code
    assert "custom_trustmanager" in code


def test_load_enabled_hook_scripts_tamper_toggling():
    # Only root anti-tamper enabled
    cfg_root_only = Config(
        hooks={
            "crypto": {"cipher": False, "mac": False, "digest": False, "keygen": False, "native": False},
            "antitamper": {"root": True, "debugger": False, "emulator": False, "ssl_pinning": False},
        }
    )
    scripts = load_enabled_hook_scripts(cfg_root_only)
    names = [s[0] for s in scripts]
    assert "antitamper.js" in names
    assert "crypto.js" not in names

    # All anti-tamper disabled
    cfg_no_tamper = Config(
        hooks={
            "crypto": {"cipher": True},
            "antitamper": {"root": False, "debugger": False, "emulator": False, "ssl_pinning": False},
        }
    )
    scripts2 = load_enabled_hook_scripts(cfg_no_tamper)
    names2 = [s[0] for s in scripts2]
    assert "crypto.js" in names2
    assert "antitamper.js" not in names2


def test_session_records_antitamper_events(tmp_path: Path):
    log_file = tmp_path / "antitamper_session.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session
    mock_session.enumerate_modules.return_value = []

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.bank", mode="attach", output_path=log_file)
        session.start()

        # 1. Root check via File.exists
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.100+00:00",
                "hook": "tamper.root_check",
                "class": "java.io.File",
                "method": "exists",
                "args": {
                    "technique": "file_exists",
                    "path": "/system/xbin/su",
                    "returned": False,
                },
                "result_summary": "returned False",
            },
        }, None)

        # 2. Root check via Runtime.exec
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.110+00:00",
                "hook": "tamper.root_check",
                "class": "java.lang.Runtime",
                "method": "exec",
                "args": {
                    "technique": "exec",
                    "command": "su",
                    "returned": "Process",
                },
                "result_summary": "executed: su",
            },
        }, None)

        # 3. Debugger check
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.120+00:00",
                "hook": "tamper.debugger_check",
                "class": "android.os.Debug",
                "method": "isDebuggerConnected",
                "args": {
                    "technique": "is_debugger_connected",
                    "returned": False,
                },
                "result_summary": "returned False",
            },
        }, None)

        # 4. Emulator check
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.130+00:00",
                "hook": "tamper.emulator_check",
                "class": "android.os.SystemProperties",
                "method": "get",
                "args": {
                    "field": "ro.kernel.qemu",
                    "returned": "0",
                },
                "result_summary": "property ro.kernel.qemu -> 0",
            },
        }, None)

        # 5. Fallback notice (PCR-010)
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.135+00:00",
                "hook": "session.note",
                "args": {
                    "level": "warning",
                    "code": "hook_unsupported",
                    "message": "Build field hooking unsupported on this runtime; falling back to property inspection.",
                },
            },
        }, None)

        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 7  # start + 4 tamper + 1 note + end
    records = [json.loads(line) for line in lines]

    assert records[0]["hook"] == "session.start"
    assert records[1]["hook"] == "tamper.root_check"
    assert records[1]["args"]["technique"] == "file_exists"
    assert records[1]["args"]["path"] == "/system/xbin/su"

    assert records[2]["hook"] == "tamper.root_check"
    assert records[2]["args"]["technique"] == "exec"
    assert records[2]["args"]["command"] == "su"

    assert records[3]["hook"] == "tamper.debugger_check"
    assert records[3]["args"]["technique"] == "is_debugger_connected"

    assert records[4]["hook"] == "tamper.emulator_check"
    assert records[4]["args"]["field"] == "ro.kernel.qemu"

    assert records[5]["hook"] == "session.note"
    assert records[5]["args"]["code"] == "hook_unsupported"

    assert records[6]["hook"] == "session.end"
    assert records[6]["args"]["events_written"] == 4  # 4 application tamper events


def test_antitamper_runtime_in_node():
    """Verify in JavaScript runtime that antitamper.js behaves correctly under Node."""
    node_script = """
    var fs = require("fs");
    var sentMessages = [];
    var send = function(msg) { sentMessages.push(msg); };

    var runtimeExecImpl = null;
    var debugConnectedImpl = null;
    var sysPropImpl = null;
    var nativeHooks = {};

    var Process = {
      pointerSize: 4,
      findModuleByName: function(name) {
        return {
          findExportByName: function(sym) { return sym; }
        };
      },
      getModuleByName: function(name) {
        return {
          findExportByName: function(sym) { return sym; }
        };
      }
    };
    var Interceptor = {
      attach: function(addr, callbacks) { nativeHooks[addr] = callbacks; }
    };
    var Thread = {
      backtrace: function(ctx, type) {
        if (type === 1) return [];
        return ["0x1"];
      }
    };
    var Backtracer = { ACCURATE: 1, FUZZY: 2 };
    var DebugSymbol = { fromAddress: function(a) { return "libc.so!access"; } };

    function fakeLibcCall(fnName, path, retval) {
      var ctx = {};
      var pathArg = (fnName === "faccessat" || fnName === "openat" || fnName === "readlinkat") ? 1 : 0;
      var argv = [];
      for (var i = 0; i < 4; i++) {
        argv.push({ isNull: function() { return true; }, readCString: function() { return ""; } });
      }
      argv[pathArg] = {
        isNull: function() { return false; },
        readCString: function() { return path; }
      };
      nativeHooks[fnName].onEnter.call(ctx, argv);
      var retObj = typeof retval === "number" ?
        { toInt32: function() { return retval; }, isNull: function() { return retval === 0; } } :
        retval;
      nativeHooks[fnName].onLeave.call(ctx, retObj);
    }

    function fakeExecStringsCall(parts) {
      var sym = "_ZN11ExecStringsC1EP7_JNIEnvP13_jobjectArray";
      var ctx = {};
      var dummyArgv = parts.map(function(p) {
        return {
          isNull: function() { return false; },
          readCString: function() { return p; }
        };
      });
      dummyArgv.push({ isNull: function() { return true; } });
      var argvPtr = {
        isNull: function() { return false; },
        add: function(offset) {
          var idx = offset / 4;
          return {
            readPointer: function() {
              return dummyArgv[idx] || { isNull: function() { return true; } };
            }
          };
        }
      };
      var dummySelf = {
        add: function(offset) {
          return {
            readPointer: function() { return argvPtr; }
          };
        }
      };
      nativeHooks[sym].onEnter.call(ctx, [dummySelf]);
      nativeHooks[sym].onLeave.call(ctx, {});
    }

    var Java = {
      available: true,
      perform: function(cb) { cb(); },
      use: function(cls) {
        if (cls === "android.os.Debug") {
          var mockDebug = {
            isDebuggerConnected: {
              call: function(thiz) { return false; }
            },
            waitingForDebugger: {
              call: function(thiz) { return false; }
            }
          };
          Object.defineProperty(mockDebug.isDebuggerConnected, "implementation", {
            set: function(fn) { debugConnectedImpl = fn; }
          });
          return mockDebug;
        }
        if (cls === "android.os.SystemProperties") {
          var propOverload = {
            apply: function(thiz, args) { return "1"; }
          };
          Object.defineProperty(propOverload, "implementation", {
            set: function(fn) { sysPropImpl = fn; }
          });
          return {
            get: { overloads: [propOverload] }
          };
        }
        return { overloads: [] };
      }
    };

    var CONFIG = {
      hooks: {
        antitamper: {
          root: true,
          root_exec: true,
          debugger: true,
          emulator: true
        }
      }
    };

    var scriptCode = fs.readFileSync("hooks/antitamper.js", "utf8");
    eval(scriptCode);

    // Test 1: libc access() on a root path that exists
    fakeLibcCall("access", "/system/xbin/su", 0);

    // Test 2: libc access() on a normal path (must not be reported)
    fakeLibcCall("access", "/storage/emulated/0/DCIM/photo.jpg", 0);

    // Test 2b: libc faccessat() on missing root path
    fakeLibcCall("faccessat", "/system/app/Superuser.apk", -1);

    // Test 2c: libc open() on existing root path
    fakeLibcCall("open", "/system/bin/which", 3);

    // Test 2d: libc fopen() on null (missing) root path
    fakeLibcCall("fopen", "/data/local/su", { isNull: function() { return true; } });

    // Test 3: ExecStrings on "su"
    fakeExecStringsCall(["su"]);

    // Test 4: ExecStrings on normal command
    fakeExecStringsCall(["ls", "-la"]);

    // Test 5: Debug.isDebuggerConnected
    debugConnectedImpl.call({});

    // Test 6: SystemProperties on emulator property
    sysPropImpl.call({}, ["ro.kernel.qemu"]);

    console.log(JSON.stringify({
      totalSent: sentMessages.length,
      events: sentMessages
    }));
    """

    res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)

    events = out["events"]
    hooks = [e["hook"] for e in events]

    # Confirm fallback note was emitted on script load
    assert "session.note" in hooks
    note_event = [e for e in events if e["hook"] == "session.note"][0]
    assert note_event["args"]["code"] == "hook_unsupported"

    # Confirm root checks fired for native root paths and su exec
    root_events = [e for e in events if e["hook"] == "tamper.root_check"]
    assert len(root_events) == 5
    assert root_events[0]["args"]["technique"] == "file_exists"
    assert root_events[0]["args"]["path"] == "/system/xbin/su"
    assert root_events[0]["args"]["returned"] is True
    assert root_events[0]["class"] == "libc"
    assert root_events[0]["method"] == "access"
    assert root_events[1]["args"]["technique"] == "file_exists"
    assert root_events[1]["args"]["path"] == "/system/app/Superuser.apk"
    assert root_events[1]["args"]["returned"] is False
    assert root_events[1]["method"] == "faccessat"
    assert root_events[2]["args"]["technique"] == "file_exists"
    assert root_events[2]["args"]["path"] == "/system/bin/which"
    assert root_events[2]["args"]["returned"] is True
    assert root_events[2]["method"] == "open"
    assert root_events[3]["args"]["technique"] == "file_exists"
    assert root_events[3]["args"]["path"] == "/data/local/su"
    assert root_events[3]["args"]["returned"] is False
    assert root_events[3]["method"] == "fopen"
    assert root_events[4]["class"] == "libjavacore"
    assert root_events[4]["method"] == "ExecStrings"
    assert root_events[4]["args"]["technique"] == "exec"
    assert root_events[4]["args"]["command"] == "su"

    # Confirm debugger check fired
    debug_events = [e for e in events if e["hook"] == "tamper.debugger_check"]
    assert len(debug_events) == 1
    assert debug_events[0]["args"]["technique"] == "is_debugger_connected"

    # Confirm emulator check fired
    emu_events = [e for e in events if e["hook"] == "tamper.emulator_check"]
    assert len(emu_events) == 1
    assert emu_events[0]["args"]["field"] == "ro.kernel.qemu"


def test_antitamper_toggling_in_node():
    """Verify in JavaScript runtime that disabling root or root_exec behaves correctly."""
    node_script = """
    var fs = require("fs");
    var nativeAttached = 0;
    var execCtorAttached = 0;

    var Process = {
      pointerSize: 4,
      findModuleByName: function() {
        return {
          findExportByName: function(sym) { return sym; }
        };
      },
      getModuleByName: function() {
        return {
          findExportByName: function(sym) { return sym; }
        };
      }
    };
    var Interceptor = {
      attach: function(addr, callbacks) {
        nativeAttached++;
        if (typeof addr === "string" && addr.indexOf("ExecStrings") !== -1) {
          execCtorAttached++;
        }
      }
    };

    var Java = {
      available: true,
      perform: function(cb) { cb(); },
      use: function(cls) {
        return { overloads: [] };
      }
    };

    // Case 1: root enabled, root_exec disabled
    var CONFIG = {
      hooks: {
        antitamper: {
          root: true,
          root_exec: false,
          debugger: false,
          emulator: false
        }
      }
    };

    var scriptCode = fs.readFileSync("hooks/antitamper.js", "utf8");
    eval(scriptCode);

    var resCase1 = { nativeAttached: nativeAttached, execCtorAttached: execCtorAttached };

    // Case 2: root disabled entirely
    nativeAttached = 0;
    execCtorAttached = 0;
    CONFIG.hooks.antitamper.root = false;
    eval(scriptCode);

    var resCase2 = { nativeAttached: nativeAttached, execCtorAttached: execCtorAttached };

    console.log(JSON.stringify({ case1: resCase1, case2: resCase2 }));
    """

    res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)
    # Case 1: native libc hooks attached (> 0), ExecStrings NOT attached
    assert out["case1"]["nativeAttached"] > 0
    assert out["case1"]["execCtorAttached"] == 0
    # Case 2: root disabled completely, 0 native hooks attached
    assert out["case2"]["nativeAttached"] == 0
    assert out["case2"]["execCtorAttached"] == 0



def test_ssl_pinning_runtime_in_node():
    """Verify in JavaScript runtime that SSL pinning hooks intercept OkHttp and custom TrustManager."""
    node_script = """
    var fs = require("fs");
    var sentMessages = [];
    var send = function(msg) { sentMessages.push(msg); };

    var certPinnerCheckImpl = null;
    var sslContextInitImpl = null;
    var customTMCheckImpl = null;

    var Java = {
      available: true,
      perform: function(cb) { cb(); },
      use: function(cls) {
        if (cls === "okhttp3.CertificatePinner") {
          var checkOverload = {
            apply: function(thiz, args) { return "ok"; }
          };
          Object.defineProperty(checkOverload, "implementation", {
            set: function(fn) { certPinnerCheckImpl = fn; }
          });
          return {
            check: { overloads: [checkOverload] }
          };
        }
        if (cls === "javax.net.ssl.SSLContext") {
          var initOverload = {
            apply: function(thiz, args) { return "init_ok"; }
          };
          Object.defineProperty(initOverload, "implementation", {
            set: function(fn) { sslContextInitImpl = fn; }
          });
          return {
            init: { overloads: [initOverload] }
          };
        }
        if (cls === "javax.net.ssl.TrustManagerFactory") {
          return { getTrustManagers: null };
        }
        if (cls === "com.example.bank.MyCustomTrustManager") {
          var tmCheckOverload = {
            apply: function(thiz, args) { return "trusted"; }
          };
          Object.defineProperty(tmCheckOverload, "implementation", {
            set: function(fn) { customTMCheckImpl = fn; }
          });
          return {
            checkServerTrusted: { overloads: [tmCheckOverload] }
          };
        }
        return { overloads: [] };
      }
    };

    var CONFIG = {
      hooks: {
        antitamper: {
          root: false,
          debugger: false,
          emulator: false,
          ssl_pinning: true
        }
      }
    };

    var scriptCode = fs.readFileSync("hooks/antitamper.js", "utf8");
    eval(scriptCode);

    // 1. Test OkHttp CertificatePinner.check
    if (certPinnerCheckImpl) {
      certPinnerCheckImpl.apply({}, ["api.securebank.com", []]);
    }

    // 2. Test SSLContext.init passing custom trust manager
    if (sslContextInitImpl) {
      var mockCustomTM = {
        $className: "com.example.bank.MyCustomTrustManager"
      };
      sslContextInitImpl.call({}, null, [mockCustomTM], null);
    }

    // 3. Now execute custom trust manager checkServerTrusted
    if (customTMCheckImpl) {
      customTMCheckImpl.call({}, [[], "RSA"]);
    }

    console.log(JSON.stringify({
      events: sentMessages
    }));
    """

    res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)
    events = out["events"]
    assert len(events) == 2

    # Verify OkHttp event
    okhttp_event = events[0]
    assert okhttp_event["hook"] == "tamper.ssl_pinning"
    assert okhttp_event["class"] == "okhttp3.CertificatePinner"
    assert okhttp_event["method"] == "check"
    assert okhttp_event["args"]["mechanism"] == "okhttp_certificatepinner"
    assert okhttp_event["args"]["hostname"] == "api.securebank.com"
    assert okhttp_event["args"]["source"] == "runtime"

    # Verify Custom TrustManager event
    tm_event = events[1]
    assert tm_event["hook"] == "tamper.ssl_pinning"
    assert tm_event["class"] == "com.example.bank.MyCustomTrustManager"
    assert tm_event["method"] == "checkServerTrusted"
    assert tm_event["args"]["mechanism"] == "custom_trustmanager"
    assert tm_event["args"]["source"] == "runtime"


def test_session_records_ssl_pinning_events(tmp_path: Path):
    """Verify session logger records runtime and static SSL pinning events."""
    log_file = tmp_path / "ssl_pinning_session.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session
    mock_session.enumerate_modules.return_value = []

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.bank", mode="attach", output_path=log_file)
        session.start()

        # OkHttp pinning event
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.140+00:00",
                "hook": "tamper.ssl_pinning",
                "class": "okhttp3.CertificatePinner",
                "method": "check",
                "args": {
                    "mechanism": "okhttp_certificatepinner",
                    "hostname": "api.example.com",
                    "source": "runtime",
                },
                "result_summary": "CertificatePinner.check called for api.example.com",
            },
        }, None)

        # Custom TrustManager event
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.150+00:00",
                "hook": "tamper.ssl_pinning",
                "class": "com.example.bank.CustomTM",
                "method": "checkServerTrusted",
                "args": {
                    "mechanism": "custom_trustmanager",
                    "source": "runtime",
                },
                "result_summary": "Custom TrustManager checkServerTrusted called",
            },
        }, None)

        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4  # start + 2 ssl_pinning + end
    records = [json.loads(line) for line in lines]

    assert records[0]["hook"] == "session.start"
    assert records[1]["hook"] == "tamper.ssl_pinning"
    assert records[1]["args"]["mechanism"] == "okhttp_certificatepinner"
    assert records[1]["args"]["hostname"] == "api.example.com"

    assert records[2]["hook"] == "tamper.ssl_pinning"
    assert records[2]["args"]["mechanism"] == "custom_trustmanager"

    assert records[3]["hook"] == "session.end"
    assert records[3]["args"]["events_written"] == 2

