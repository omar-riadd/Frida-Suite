"""End-to-end unit tests for config-driven hook toggling."""

import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from core.config import Config, load_config
from core.hook_loader import load_enabled_hook_scripts, load_hook_script
from core.session import Session


def test_config_toggling_python_injection(tmp_path: Path):
    custom_yaml = tmp_path / "toggled.yaml"
    custom_yaml.write_text("""
hooks:
  crypto:
    cipher: false
    mac: true
    digest: false
    keygen: false
    native: false
""")
    cfg = load_config(custom_yaml)
    assert cfg.is_hook_enabled("crypto", "cipher") is False
    assert cfg.is_hook_enabled("crypto", "mac") is True
    assert cfg.is_hook_enabled("crypto", "digest") is False

    enabled = cfg.get_enabled_hooks()
    assert "crypto.cipher" not in enabled
    assert "crypto.mac" in enabled
    assert "crypto.digest" not in enabled

    script_code = load_hook_script("crypto.js", cfg)
    assert '"cipher": false' in script_code
    assert '"mac": true' in script_code
    assert '"digest": false' in script_code


def test_session_start_omits_disabled_hooks(tmp_path: Path):
    log_file = tmp_path / "toggled_session.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session
    mock_session.enumerate_modules.return_value = []

    cfg = Config(
        hooks={
            "crypto": {"cipher": False, "mac": True, "digest": False, "keygen": False, "native": False},
            "antitamper": {"root": True, "debugger": False, "emulator": False, "ssl_pinning": False},
        }
    )

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.toggled", mode="attach", config=cfg, output_path=log_file)
        session.start()
        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    rec_start = json.loads(lines[0])

    enabled = rec_start["args"]["enabled_hooks"]
    assert "crypto.mac" in enabled
    assert "antitamper.root" in enabled
    assert "crypto.cipher" not in enabled
    assert "crypto.digest" not in enabled
    assert "antitamper.debugger" not in enabled


def test_disabling_all_crypto_hooks_skips_crypto_script():
    cfg = Config(
        hooks={
            "crypto": {"cipher": False, "mac": False, "digest": False, "keygen": False, "native": False},
            "antitamper": {"root": True},
        }
    )
    scripts = load_enabled_hook_scripts(cfg)
    names = [s[0] for s in scripts]
    assert "crypto.js" not in names


def test_runtime_hook_installation_toggling_in_node():
    """Verify in JavaScript runtime that disabled hooks do not install implementations."""
    node_test_script = """
    var fs = require("fs");
    var cipherHooked = false;
    var macHooked = false;
    var digestHooked = false;
    var keygenHooked = false;

    var Java = {
      available: true,
      perform: function(cb) { cb(); },
      use: function(cls) {
        if (cls === "javax.crypto.Cipher") {
          var cipherMock = {
            getInstance: { overloads: [{ implementation: null }] },
            init: { overloads: [{ implementation: null }] },
            update: { overloads: [{ implementation: null }] },
            doFinal: { overloads: [{ implementation: null }] }
          };
          Object.defineProperty(cipherMock.init.overloads[0], "implementation", {
            set: function() { cipherHooked = true; }
          });
          return cipherMock;
        }
        if (cls === "javax.crypto.Mac") {
          var macMock = {
            getInstance: { overloads: [{ implementation: null }] },
            init: { overloads: [{ implementation: null }] },
            doFinal: { overloads: [{ implementation: null }] }
          };
          Object.defineProperty(macMock.init.overloads[0], "implementation", {
            set: function() { macHooked = true; }
          });
          return macMock;
        }
        if (cls === "java.security.MessageDigest") {
          var digestMock = {
            getInstance: { overloads: [{ implementation: null }] },
            digest: { overloads: [{ implementation: null }] }
          };
          Object.defineProperty(digestMock.digest.overloads[0], "implementation", {
            set: function() { digestHooked = true; }
          });
          return digestMock;
        }
        if (cls === "javax.crypto.KeyGenerator") {
          var keygenMock = {
            getInstance: { overloads: [{ implementation: null }] },
            generateKey: { overloads: [{ implementation: null }] }
          };
          Object.defineProperty(keygenMock.generateKey.overloads[0], "implementation", {
            set: function() { keygenHooked = true; }
          });
          return keygenMock;
        }
        return { overloads: [] };
      }
    };
    var send = function() {};

    // Test with cipher: false, mac: true, digest: false, keygen: true
    var CONFIG = {
      hooks: {
        crypto: {
          cipher: false,
          mac: true,
          digest: false,
          keygen: true
        }
      }
    };

    var scriptCode = fs.readFileSync("hooks/crypto.js", "utf8");
    eval(scriptCode);

    var results = {
      cipherHooked: cipherHooked,
      macHooked: macHooked,
      digestHooked: digestHooked,
      keygenHooked: keygenHooked
    };
    console.log(JSON.stringify(results));
    """

    res = subprocess.run(["node", "-e", node_test_script], capture_output=True, text=True, check=True)
    results = json.loads(res.stdout)

    # Disallowed/disabled hooks should NOT be hooked
    assert results["cipherHooked"] is False
    assert results["digestHooked"] is False

    # Allowed/enabled hooks SHOULD be hooked
    assert results["macHooked"] is True
    assert results["keygenHooked"] is True
