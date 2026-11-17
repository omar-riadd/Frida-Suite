"""Unit tests for hook script loader and config injection."""

import json
from pathlib import Path
import subprocess
from unittest.mock import MagicMock, patch
import pytest

from core.config import Config, LimitsConfig, SecurityConfig
from core.hook_loader import (
    HookLoaderError,
    get_hook_script_path,
    get_hooks_dir,
    load_enabled_hook_scripts,
    load_hook_script,
)
from core.session import Session


def test_get_hooks_dir_exists():
    hooks_dir = get_hooks_dir()
    assert hooks_dir.is_dir()
    assert (hooks_dir / "crypto.js").is_file()


def test_get_hooks_dir_via_package_and_fallback():
    """Verify get_hooks_dir resolves via hooks package and fallback path."""
    import hooks
    hooks_dir = get_hooks_dir()
    assert hooks_dir == Path(hooks.__file__).resolve().parent
    assert (hooks_dir / "crypto.js").is_file()

    with patch.dict("sys.modules", {"hooks": None}):
        fallback_dir = get_hooks_dir()
        assert fallback_dir.is_dir()
        assert (fallback_dir / "crypto.js").is_file()


def test_get_hook_script_path():
    path = get_hook_script_path("crypto.js")
    assert path.name == "crypto.js"
    assert path.is_file()

    with pytest.raises(HookLoaderError):
        get_hook_script_path("non_existent_hook.js")


def test_load_hook_script_injects_config():
    custom_limits = LimitsConfig(max_events_per_hook=250, max_logged_bytes=128)
    custom_sec = SecurityConfig(log_raw_keys=True)
    custom_config = Config(
        hooks={"crypto": {"cipher": True, "mac": False}},
        limits=custom_limits,
        security=custom_sec,
    )

    script_code = load_hook_script("crypto.js", custom_config)
    assert script_code.startswith("var CONFIG = {")
    assert '"max_events_per_hook": 250' in script_code
    assert '"max_logged_bytes": 128' in script_code
    assert '"log_raw_keys": true' in script_code
    assert "Java.perform" in script_code
    assert "javax.crypto.Cipher" in script_code


def test_load_enabled_hook_scripts():
    cfg = Config(hooks={"crypto": {"cipher": True}, "antitamper": {"root": False}})
    scripts = load_enabled_hook_scripts(cfg)
    names = [s[0] for s in scripts]
    assert "crypto.js" in names


def test_session_injects_scripts_into_frida_session(tmp_path: Path):
    log_file = tmp_path / "script_injection.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"

    mock_session = MagicMock()
    mock_script = MagicMock()
    mock_session.create_script.return_value = mock_script
    mock_session.enumerate_modules.return_value = []
    mock_dev.attach.return_value = mock_session

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.cryptoapp", mode="attach", output_path=log_file)
        session.start()

        # Confirm script was created and loaded
        assert mock_session.create_script.called
        assert mock_script.load.called
        assert mock_script.on.called
        assert len(session.scripts) > 0

        # Simulate Frida message callback from JS hook
        fake_message = {
            "type": "send",
            "payload": {
                "hook": "crypto.cipher_init",
                "class": "javax.crypto.Cipher",
                "method": "init",
                "args": {
                    "transformation": "AES/CBC/PKCS5Padding",
                    "opmode": "ENCRYPT",
                    "key_algorithm": "AES",
                    "key_hex": "00112233445566778899aabbccddeeff",
                    "iv_hex": "0102030405060708090a0b0c0d0e0f10",
                },
            },
        }
        session.on_message(fake_message, None)
        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    rec_start = json.loads(lines[0])
    rec_cipher = json.loads(lines[1])
    rec_end = json.loads(lines[2])

    assert rec_start["hook"] == "session.start"
    assert rec_cipher["hook"] == "crypto.cipher_init"
    assert rec_cipher["args"]["transformation"] == "AES/CBC/PKCS5Padding"
    assert rec_cipher["args"]["opmode"] == "ENCRYPT"
    assert rec_cipher["args"]["key_hex"] == "00112233445566778899aabbccddeeff"
    assert rec_end["hook"] == "session.end"
    assert rec_end["args"]["events_written"] == 1


def test_crypto_script_contains_all_hook_definitions():
    code = load_hook_script("crypto.js")
    assert "javax.crypto.Cipher" in code
    assert "javax.crypto.Mac" in code
    assert "java.security.MessageDigest" in code
    assert "javax.crypto.KeyGenerator" in code
    assert "crypto.mac_getinstance" in code
    assert "crypto.mac_init" in code
    assert "crypto.mac_dofinal" in code
    assert "crypto.digest_getinstance" in code
    assert "crypto.digest_digest" in code
    assert "crypto.keygen_getinstance" in code
    assert "crypto.keygen_generatekey" in code


def test_session_records_mac_digest_keygen_events(tmp_path: Path):
    log_file = tmp_path / "extended_crypto.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session
    mock_session.enumerate_modules.return_value = []

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.cryptoapp", mode="attach", output_path=log_file)
        session.start()

        # 1. Mac event
        session.on_message({
            "type": "send",
            "payload": {
                "hook": "crypto.mac_dofinal",
                "class": "javax.crypto.Mac",
                "method": "doFinal",
                "args": {
                    "algorithm": "HmacSHA256",
                    "input_len": 32,
                    "output_hex": "1122334455667788",
                },
            },
        }, None)

        # 2. Digest event
        session.on_message({
            "type": "send",
            "payload": {
                "hook": "crypto.digest_digest",
                "class": "java.security.MessageDigest",
                "method": "digest",
                "args": {
                    "algorithm": "SHA-256",
                    "input_len": 16,
                    "input_hex": "aabbccdd",
                    "output_hex": "eeff001122334455",
                },
            },
        }, None)

        # 3. Keygen event without raw keys (default config: log_raw_keys = False)
        session.on_message({
            "type": "send",
            "payload": {
                "hook": "crypto.keygen_generatekey",
                "class": "javax.crypto.KeyGenerator",
                "method": "generateKey",
                "args": {
                    "algorithm": "AES",
                    "key_size": 256,
                },
            },
        }, None)

        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 5  # start + 3 crypto events + end
    records = [json.loads(line) for line in lines]

    assert records[1]["hook"] == "crypto.mac_dofinal"
    assert records[1]["args"]["algorithm"] == "HmacSHA256"

    assert records[2]["hook"] == "crypto.digest_digest"
    assert records[2]["args"]["algorithm"] == "SHA-256"

    assert records[3]["hook"] == "crypto.keygen_generatekey"
    assert records[3]["args"]["algorithm"] == "AES"
    assert records[3]["args"]["key_size"] == 256
    assert "key_hex" not in records[3]["args"]

    assert records[4]["hook"] == "session.end"
    assert records[4]["args"]["events_written"] == 3


def test_native_crypto_script_structure_and_injection():
    code = load_hook_script("crypto_native.js")
    assert code.startswith("var CONFIG = {")
    assert "EVP_EncryptUpdate" in code
    assert "EVP_DecryptUpdate" in code
    assert "crypto.native_evp_update" in code
    assert "native_crypto_absent" in code


def test_load_enabled_hook_scripts_native_toggling():
    # Only native crypto enabled
    cfg_native_only = Config(
        hooks={
            "crypto": {"cipher": False, "mac": False, "digest": False, "keygen": False, "native": True},
            "antitamper": {},
        }
    )
    scripts = load_enabled_hook_scripts(cfg_native_only)
    names = [s[0] for s in scripts]
    assert "crypto_native.js" in names
    assert "crypto.js" not in names

    # Native crypto disabled
    cfg_no_native = Config(
        hooks={
            "crypto": {"cipher": True, "mac": False, "digest": False, "keygen": False, "native": False},
            "antitamper": {},
        }
    )
    scripts2 = load_enabled_hook_scripts(cfg_no_native)
    names2 = [s[0] for s in scripts2]
    assert "crypto.js" in names2
    assert "crypto_native.js" not in names2


def test_session_records_native_crypto_events(tmp_path: Path):
    log_file = tmp_path / "native_crypto.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session
    mock_session.enumerate_modules.return_value = []

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.nativeapp", mode="attach", output_path=log_file)
        session.start()

        # 1. Native EVP update event
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.123+00:00",
                "hook": "crypto.native_evp_update",
                "class": "libcrypto.so",
                "method": "EVP_EncryptUpdate",
                "args": {
                    "function": "EVP_EncryptUpdate",
                    "library": "libcrypto.so",
                    "len": 64,
                    "data_hex": "0102030405060708",
                },
            },
        }, None)

        # 2. Session note when absent
        session.on_message({
            "type": "send",
            "payload": {
                "schema_version": 1,
                "timestamp": "2026-11-02T10:15:03.125+00:00",
                "hook": "session.note",
                "args": {
                    "level": "info",
                    "code": "native_crypto_absent",
                    "message": "Native crypto library/symbols not detected in process.",
                },
            },
        }, None)

        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4  # start, native_evp_update, note, end
    records = [json.loads(line) for line in lines]

    assert records[1]["hook"] == "crypto.native_evp_update"
    assert records[1]["args"]["function"] == "EVP_EncryptUpdate"
    assert records[1]["args"]["library"] == "libcrypto.so"
    assert records[1]["args"]["len"] == 64
    assert records[1]["args"]["data_hex"] == "0102030405060708"

    assert records[2]["hook"] == "session.note"
    assert records[2]["args"]["code"] == "native_crypto_absent"


def test_crypto_native_runtime_in_node():
    """Verify in JavaScript runtime that crypto_native.js behaves correctly under Node."""
    node_script = """
    var fs = require("fs");
    var sentMessages = [];
    var send = function(msg) { sentMessages.push(msg); };

    // Case 1: Present module with exports
    var attachedFuncs = [];
    var Process = {
      findModuleByName: function(name) {
        if (name === "libcrypto.so") {
          return { name: "libcrypto.so" };
        }
        return null;
      },
      enumerateModules: function() { return []; }
    };
    var Module = {
      findExportByName: function(modName, funcName) {
        if (modName === "libcrypto.so") {
          return { ptr: "0x1234" };
        }
        return null;
      }
    };
    var Interceptor = {
      attach: function(targetPtr, callbacks) {
        attachedFuncs.push(callbacks);
      }
    };

    var CONFIG = {
      hooks: { crypto: { native: true } },
      limits: { max_logged_bytes: 32 }
    };

    var scriptCode = fs.readFileSync("hooks/crypto_native.js", "utf8");
    eval(scriptCode);

    // Trigger onEnter for the first attached hook (EVP_EncryptUpdate)
    var fakeBuffer = [0xde, 0xad, 0xbe, 0xef];
    attachedFuncs[0].onEnter([
      null, // ctx
      null, // out
      null, // outl
      {
        isNull: function() { return false; },
        readByteArray: function(len) { return fakeBuffer; }
      },
      { toInt32: function() { return 4; } }
    ]);

    // Case 2: Absent modules -> emits session.note
    var absentMessages = [];
    (function() {
      var send = function(msg) { absentMessages.push(msg); };
      var Process = {
        findModuleByName: function() { return null; },
        enumerateModules: function() { return []; }
      };
      eval(scriptCode);
    })();

    console.log(JSON.stringify({
      attachedCount: attachedFuncs.length,
      firstSent: sentMessages[0],
      absentNote: absentMessages[0]
    }));
    """

    res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)

    # 2 functions (EVP_EncryptUpdate, EVP_DecryptUpdate) attached
    assert out["attachedCount"] == 2
    assert out["firstSent"]["hook"] == "crypto.native_evp_update"
    assert out["firstSent"]["args"]["function"] == "EVP_EncryptUpdate"
    assert out["firstSent"]["args"]["data_hex"] == "deadbeef"

    # Absent modules emitted session.note
    assert out["absentNote"]["hook"] == "session.note"
    assert out["absentNote"]["args"]["code"] == "native_crypto_absent"


def test_crypto_key_logging_raw_vs_redacted():
    """Verify that Cipher.init, Mac.init, and KeyGenerator redact key_hex unless log_raw_keys is true."""
    node_script = """
    var fs = require("fs");
    var scriptCode = fs.readFileSync("hooks/crypto.js", "utf8");

    function execute(logRawKeys) {
        var sentMessages = [];
        var send = function(msg) { sentMessages.push(msg); };

        var FakeCipher = {
            getInstance: { overloads: [] },
            init: { overloads: [{ implementation: null }] },
            update: { overloads: [] },
            doFinal: { overloads: [] }
        };
        var FakeMac = {
            getInstance: { overloads: [] },
            init: { overloads: [{ implementation: null }] },
            update: { overloads: [] },
            doFinal: { overloads: [] }
        };
        var FakeKeyGen = {
            getInstance: { overloads: [] },
            generateKey: { overloads: [{ implementation: null }] }
        };

        var Java = {
            available: true,
            perform: function(fn) { fn(); },
            use: function(name) {
                if (name === "javax.crypto.Cipher") return FakeCipher;
                if (name === "javax.crypto.Mac") return FakeMac;
                if (name === "javax.crypto.KeyGenerator") return FakeKeyGen;
                if (name === "java.security.MessageDigest") return { getInstance: { overloads: [] }, digest: { overloads: [] }, update: { overloads: [] } };
                if (name === "java.lang.Thread") {
                    return {
                        currentThread: function() {
                            return { getStackTrace: function() { return []; } };
                        }
                    };
                }
                return { overloads: [] };
            },
            cast: function() {}
        };

        var CONFIG = {
            hooks: { crypto: { cipher: true, mac: true, digest: false, keygen: true } },
            limits: { max_logged_bytes: 32 },
            security: { log_raw_keys: logRawKeys }
        };

        eval(scriptCode);

        // Test Cipher.init
        var fakeKey = {
            getAlgorithm: function() { return "AES"; },
            getEncoded: function() { return [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]; }
        };
        var cipherInstance = {
            init: function() {},
            getAlgorithm: function() { return "AES/CBC/PKCS5Padding"; },
            getIV: function() { return null; }
        };
        FakeCipher.init.overloads[0].implementation.call(cipherInstance, 1, fakeKey);

        // Test Mac.init
        var macInstance = {
            init: function() {},
            getAlgorithm: function() { return "HmacSHA256"; }
        };
        FakeMac.init.overloads[0].implementation.call(macInstance, fakeKey);

        // Test KeyGenerator.generateKey
        var keygenInstance = {
            generateKey: function() { return fakeKey; },
            getAlgorithm: function() { return "AES"; }
        };
        FakeKeyGen.generateKey.overloads[0].implementation.call(keygenInstance);

        return sentMessages;
    }

    var redactedMessages = execute(false);
    var rawMessages = execute(true);

    console.log(JSON.stringify({
        redacted: redactedMessages,
        raw: rawMessages
    }));
    """

    res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, check=True)
    out = json.loads(res.stdout)

    redacted = out["redacted"]
    assert len(redacted) == 3
    # Cipher.init
    assert redacted[0]["hook"] == "crypto.cipher_init"
    assert redacted[0]["args"]["key_hex"] == "[redacted]"
    assert redacted[0]["args"]["key_length"] == 16
    # Mac.init
    assert redacted[1]["hook"] == "crypto.mac_init"
    assert redacted[1]["args"]["key_hex"] == "[redacted]"
    assert redacted[1]["args"]["key_length"] == 16
    # KeyGenerator.generateKey
    assert redacted[2]["hook"] == "crypto.keygen_generatekey"
    assert redacted[2]["args"]["key_hex"] == "[redacted]"

    raw = out["raw"]
    assert len(raw) == 3
    # Cipher.init
    assert raw[0]["hook"] == "crypto.cipher_init"
    assert raw[0]["args"]["key_hex"] == "0102030405060708090a0b0c0d0e0f10"
    assert raw[0]["args"]["key_length"] == 16
    # Mac.init
    assert raw[1]["hook"] == "crypto.mac_init"
    assert raw[1]["args"]["key_hex"] == "0102030405060708090a0b0c0d0e0f10"
    assert raw[1]["args"]["key_length"] == 16
    # KeyGenerator.generateKey
    assert raw[2]["hook"] == "crypto.keygen_generatekey"
    assert raw[2]["args"]["key_hex"] == "0102030405060708090a0b0c0d0e0f10"


