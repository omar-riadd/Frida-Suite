"""Unit tests for live console summary reporter."""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from core.console_reporter import ConsoleReporter
from core.session import Session


def test_format_event_line_crypto():
    reporter = ConsoleReporter()

    line_init = reporter.format_event_line({
        "hook": "crypto.cipher_init",
        "args": {
            "opmode": "ENCRYPT",
            "transformation": "AES/CBC/PKCS5Padding",
        },
    })
    assert "[crypto]" in line_init
    assert "Cipher.init" in line_init
    assert "ENCRYPT" in line_init
    assert "AES/CBC/PKCS5Padding" in line_init

    line_dofinal = reporter.format_event_line({
        "hook": "crypto.cipher_dofinal",
        "args": {
            "transformation": "AES/CBC/PKCS5Padding",
            "output_len": 128,
        },
    })
    assert "Cipher.dofinal" in line_dofinal
    assert "(128 bytes out)" in line_dofinal


def test_format_event_line_native_crypto():
    reporter = ConsoleReporter()
    line_native = reporter.format_event_line({
        "hook": "crypto.native_evp_update",
        "class": "libcrypto.so",
        "method": "EVP_EncryptUpdate",
        "args": {
            "function": "EVP_EncryptUpdate",
            "library": "libcrypto.so",
            "len": 256,
        },
    })
    assert "[crypto]" in line_native
    assert "Native libcrypto.so:EVP_EncryptUpdate (256 bytes)" in line_native


def test_format_event_line_tamper():
    reporter = ConsoleReporter()
    line_root = reporter.format_event_line({
        "hook": "tamper.root_check",
        "args": {
            "technique": "file_exists",
            "path": "/system/xbin/su",
        },
    })
    assert "[tamper]" in line_root
    assert "tamper.root_check" in line_root
    assert "file_exists" in line_root
    assert "/system/xbin/su" in line_root


def test_format_event_line_session_markers():
    reporter = ConsoleReporter()

    line_start = reporter.format_event_line({
        "hook": "session.start",
        "args": {"package": "com.target.app", "device_id": "emu", "mode": "attach"},
    })
    assert "[session]" in line_start
    assert "com.target.app" in line_start

    line_suppressed = reporter.format_event_line({
        "hook": "session.suppressed",
        "args": {"target_hook": "crypto.digest_digest", "limit": 500},
    })
    assert "Capped crypto.digest_digest at 500" in line_suppressed

    line_note = reporter.format_event_line({
        "hook": "session.note",
        "args": {"level": "warning", "message": "Test warning message"},
    })
    assert "[WARNING] Test warning message" in line_note


def test_reporter_tallies_and_periodic_summary(capsys):
    reporter = ConsoleReporter(summary_interval=3)

    reporter.on_event({"hook": "crypto.cipher_init", "args": {}})
    reporter.on_event({"hook": "crypto.cipher_dofinal", "args": {}})
    reporter.on_event({"hook": "tamper.root_check", "args": {}})

    captured = capsys.readouterr()
    assert "--- [Progress: 3 events] (crypto: 2, tamper: 1) ---" in captured.out
    assert reporter.total_events == 3
    assert reporter.category_counts["crypto"] == 2
    assert reporter.category_counts["tamper"] == 1


def test_reporter_final_summary(capsys):
    reporter = ConsoleReporter()
    reporter.on_event({"hook": "crypto.cipher_init", "args": {}})
    reporter.on_event({"hook": "crypto.cipher_dofinal", "args": {}})
    reporter.on_event({"hook": "tamper.root_check", "args": {}})

    reporter.print_final_summary(output_path="sessions/test.jsonl")
    captured = capsys.readouterr()

    assert "SESSION SUMMARY" in captured.out
    assert "Log file: sessions/test.jsonl" in captured.out
    assert "Total events recorded: 3" in captured.out
    assert "[crypto] total: 2" in captured.out
    assert "  - crypto.cipher_init: 1" in captured.out
    assert "  - crypto.cipher_dofinal: 1" in captured.out
    assert "[tamper] total: 1" in captured.out
    assert "  - tamper.root_check: 1" in captured.out


def test_session_integration_prints_live_lines(tmp_path: Path, capsys):
    log_file = tmp_path / "live_summary.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.bank", mode="attach", output_path=log_file)
        session.start()
        # Simulate incoming script event
        session.on_message({
            "type": "send",
            "payload": {
                "hook": "crypto.cipher_dofinal",
                "args": {"transformation": "AES/CBC/PKCS5Padding", "output_len": 64},
            },
        }, None)
        session.stop()

    captured = capsys.readouterr()
    assert "[session]" in captured.out
    assert "Cipher.dofinal" in captured.out
    assert "SESSION SUMMARY" in captured.out
    assert "Total events recorded: 1" in captured.out
