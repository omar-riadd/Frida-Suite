"""Unit tests for hook script loader and config injection."""

import json
from pathlib import Path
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
