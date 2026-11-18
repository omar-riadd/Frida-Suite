"""Unit tests for JSONLLogger, session lifecycle events, and limits."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
from core.config import LimitsConfig
from core.logger import JSONLLogger
from core.session import Session, SessionError, get_default_session_path, select_device


def test_logger_event_schema(tmp_path: Path):
    log_file = tmp_path / "test.jsonl"
    logger = JSONLLogger(filepath=log_file, session_id="fixed-test-uuid")

    event = {
        "hook": "crypto.cipher_init",
        "class": "javax.crypto.Cipher",
        "method": "init",
        "args": {"opmode": "ENCRYPT", "transformation": "AES/CBC/PKCS5Padding"},
    }
    logger.log_event(event)
    logger.close()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])

    # PCR-001: schema_version is integer 1
    assert record["schema_version"] == 1
    assert record["session_id"] == "fixed-test-uuid"
    assert record["hook"] == "crypto.cipher_init"
    assert record["class"] == "javax.crypto.Cipher"
    assert record["method"] == "init"
    assert record["args"]["opmode"] == "ENCRYPT"
    # PCR-006: ISO 8601 timestamp with offset
    assert "T" in record["timestamp"]
    assert "+00:00" in record["timestamp"] or record["timestamp"].endswith("Z")


def test_logger_session_lifecycle_and_counts(tmp_path: Path):
    log_file = tmp_path / "lifecycle.jsonl"
    logger = JSONLLogger(filepath=log_file, session_id="test-session-123")

    logger.log_session_start(
        package="com.example.app",
        device_id="emulator-5554",
        mode="attach",
        framework="dalvik",
        tool_version="0.1.0",
        frida_version="17.21.0",
        log_raw_keys=False,
        enabled_hooks=["crypto.cipher", "tamper.root"],
    )

    logger.log_event({"hook": "crypto.cipher_init", "args": {"key": "value"}})
    logger.log_event({"hook": "tamper.root_check", "args": {"path": "/system/bin/su"}})

    logger.log_session_end(reason="normal")

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 4

    start_event = json.loads(lines[0])
    assert start_event["hook"] == "session.start"
    assert start_event["args"]["package"] == "com.example.app"
    assert start_event["args"]["mode"] == "attach"
    assert start_event["args"]["framework"] == "dalvik"
    assert start_event["args"]["tool_version"] == "0.1.0"
    assert start_event["args"]["frida_version"] == "17.21.0"
    assert start_event["args"]["enabled_hooks"] == ["crypto.cipher", "tamper.root"]

    end_event = json.loads(lines[3])
    assert end_event["hook"] == "session.end"
    assert end_event["args"]["reason"] == "normal"
    # events_written excludes session.* events
    assert end_event["args"]["events_written"] == 2


def test_logger_truncation(tmp_path: Path):
    log_file = tmp_path / "truncation.jsonl"
    # Limit max bytes to 8 bytes (so hex max len is 16 chars, general string max len is 8)
    limits = LimitsConfig(max_events_per_hook=100, max_logged_bytes=8)
    logger = JSONLLogger(filepath=log_file, limits=limits)

    long_hex = "a" * 32  # 32 chars > 16
    short_hex = "bbbb"
    long_str = "abcdefghijklmnop"  # 16 chars > 8

    logger.log_event({
        "hook": "crypto.cipher_dofinal",
        "args": {
            "input_hex": long_hex,
            "iv_hex": short_hex,
            "description": long_str,
        },
    })
    logger.close()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])

    assert record["args"]["input_hex"] == "a" * 16
    assert record["args"]["iv_hex"] == "bbbb"
    assert record["args"]["description"] == "abcdefgh"

    # PCR-005: truncated list of field paths
    assert "truncated" in record
    assert "args.input_hex" in record["truncated"]
    assert "args.description" in record["truncated"]
    assert "args.iv_hex" not in record["truncated"]


def test_logger_event_suppression(tmp_path: Path):
    log_file = tmp_path / "suppression.jsonl"
    limits = LimitsConfig(max_events_per_hook=3, max_logged_bytes=512)
    logger = JSONLLogger(filepath=log_file, limits=limits)

    # Fire 5 events of crypto.digest_digest
    for i in range(5):
        logger.log_event({"hook": "crypto.digest_digest", "args": {"call": i}})

    logger.close()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    records = [json.loads(line) for line in lines]

    # Exactly 3 hook events + 1 session.suppressed event = 4 lines total
    digest_events = [r for r in records if r["hook"] == "crypto.digest_digest"]
    suppressed_events = [r for r in records if r["hook"] == "session.suppressed"]

    assert len(digest_events) == 3
    assert len(suppressed_events) == 1
    # PCR-004: args target_hook and limit
    assert suppressed_events[0]["args"]["target_hook"] == "crypto.digest_digest"
    assert suppressed_events[0]["args"]["limit"] == 3


def test_default_session_path_generation():
    path = get_default_session_path("com.test.app")
    assert path.parent == Path("sessions")
    assert path.name.startswith("com.test.app_")
    assert path.name.endswith(".jsonl")


def test_select_device_multiple_raises_error():
    dev1 = MagicMock()
    dev1.id = "dev1"
    dev1.name = "Device One"
    dev1.type = "usb"

    dev2 = MagicMock()
    dev2.id = "dev2"
    dev2.name = "Device Two"
    dev2.type = "usb"

    with patch("frida.enumerate_devices", return_value=[dev1, dev2]):
        with pytest.raises(SessionError) as exc_info:
            select_device(None)
        assert "Multiple devices connected" in str(exc_info.value)
        assert "dev1" in str(exc_info.value)
        assert "dev2" in str(exc_info.value)


def test_select_device_by_id():
    dev1 = MagicMock()
    dev1.id = "my-target-id"
    dev1.name = "Target Device"
    dev1.type = "usb"

    with patch("frida.enumerate_devices", return_value=[dev1]):
        selected = select_device("my-target-id")
        assert selected.id == "my-target-id"


def test_session_attach_nonexistent_package(tmp_path: Path):
    log_file = tmp_path / "session_err.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    import frida
    mock_dev.attach.side_effect = frida.ProcessNotFoundError("Process not found")

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.nonexistent.pkg", mode="attach", output_path=log_file)
        with pytest.raises(SessionError) as exc_info:
            session.start()
        assert "Target package 'com.nonexistent.pkg' is not running" in str(exc_info.value)

    # Verify session.start and session.end with reason target_exited were logged
    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    r_start = json.loads(lines[0])
    r_end = json.loads(lines[1])
    assert r_start["hook"] == "session.start"
    assert r_end["hook"] == "session.end"
    assert r_end["args"]["reason"] == "target_exited"


def test_session_ctrl_c_interrupted(tmp_path: Path):
    log_file = tmp_path / "interrupt.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.test.app", mode="attach", output_path=log_file)
        session.start()
        session.logger.log_event({"hook": "crypto.cipher_init", "args": {}})
        # Simulate Ctrl+C / interrupt stop
        session.stop(reason="interrupted")

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    r_start = json.loads(lines[0])
    r_event = json.loads(lines[1])
    r_end = json.loads(lines[2])

    assert r_start["hook"] == "session.start"
    assert r_event["hook"] == "crypto.cipher_init"
    assert r_end["hook"] == "session.end"
    assert r_end["args"]["reason"] == "interrupted"
    assert r_end["args"]["events_written"] == 1


def test_select_device_ignores_local_and_socket_pseudo_devices():
    # Mirrors frida.enumerate_devices() on a machine with no phone attached.
    pseudo = [
        MagicMock(id="local", type="local"),
        MagicMock(id="socket", type="remote"),
        MagicMock(id="barebone", type="remote"),
    ]
    with patch("core.session.list_devices", return_value=pseudo):
        with pytest.raises(SessionError, match="No Android device found"):
            select_device(None)
