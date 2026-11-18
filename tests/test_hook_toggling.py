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

