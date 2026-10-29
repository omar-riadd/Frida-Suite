"""Unit tests for pre-flight framework detection heuristics and session warnings."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from core.framework_detect import (
    FRAMEWORK_DALVIK,
    FRAMEWORK_FLUTTER,
    FRAMEWORK_REACT_NATIVE,
    FRAMEWORK_UNKNOWN,
    FRAMEWORK_XAMARIN,
    detect_framework,
    detect_framework_from_modules,
)
from core.session import Session


def test_detect_framework_from_modules_dalvik():
    modules = ["/apex/com.android.art/lib64/libart.so", "libandroid_runtime.so", "libc.so"]
    assert detect_framework_from_modules(modules) == FRAMEWORK_DALVIK


def test_detect_framework_from_modules_flutter():
    modules = ["/data/app/com.example/lib/arm64/libflutter.so", "libart.so", "libapp.so"]
    assert detect_framework_from_modules(modules) == FRAMEWORK_FLUTTER


def test_detect_framework_from_modules_react_native():
    modules = ["libreactnativejni.so", "libart.so"]
    assert detect_framework_from_modules(modules) == FRAMEWORK_REACT_NATIVE

    hermes_modules = ["libhermes.so", "libart.so"]
    assert detect_framework_from_modules(hermes_modules) == FRAMEWORK_REACT_NATIVE


def test_detect_framework_from_modules_xamarin():
    modules = ["libmonodroid.so", "libmonosgen-2.0.so", "libart.so"]
    assert detect_framework_from_modules(modules) == FRAMEWORK_XAMARIN


def test_detect_framework_from_modules_unknown():
    modules = ["libc.so", "libm.so", "libdl.so"]
    assert detect_framework_from_modules(modules) == FRAMEWORK_UNKNOWN
    assert detect_framework_from_modules([]) == FRAMEWORK_UNKNOWN


def test_detect_framework_session_mock():
    mock_session = MagicMock()
    mod1 = MagicMock()
    mod1.name = "libflutter.so"
    mod1.path = "/data/app/libflutter.so"
    mock_session.enumerate_modules.return_value = [mod1]

    assert detect_framework(mock_session) == FRAMEWORK_FLUTTER


def test_session_start_with_flutter_emits_note_and_warning(tmp_path: Path, capsys):
    log_file = tmp_path / "flutter_session.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-emulator"

    mock_session = MagicMock()
    mod_flutter = MagicMock()
    mod_flutter.name = "libflutter.so"
    mod_flutter.path = "/data/app/libflutter.so"
    mock_session.enumerate_modules.return_value = [mod_flutter]
    mock_dev.attach.return_value = mock_session

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.flutterapp", mode="attach", output_path=log_file)
        session.start()
        session.stop()

    captured = capsys.readouterr()
    assert "Non-Dalvik framework detected (flutter)" in captured.out

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    rec_start = json.loads(lines[0])
    rec_note = json.loads(lines[1])
    rec_end = json.loads(lines[2])

    # PCR-003: framework is flutter
    assert rec_start["hook"] == "session.start"
    assert rec_start["args"]["framework"] == "flutter"

    # PCR-010: session.note emitted with code and warning message
    assert rec_note["hook"] == "session.note"
    assert rec_note["args"]["level"] == "warning"
    assert rec_note["args"]["code"] == "non_dalvik_framework"
    assert "Non-Dalvik framework detected (flutter)" in rec_note["args"]["message"]

    assert rec_end["hook"] == "session.end"


def test_session_start_with_dalvik_no_warning(tmp_path: Path, capsys):
    log_file = tmp_path / "dalvik_session.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-emulator"

    mock_session = MagicMock()
    mod_art = MagicMock()
    mod_art.name = "libart.so"
    mod_art.path = "/system/lib64/libart.so"
    mock_session.enumerate_modules.return_value = [mod_art]
    mock_dev.attach.return_value = mock_session

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(package="com.example.dalvikapp", mode="attach", output_path=log_file)
        session.start()
        session.stop()

    captured = capsys.readouterr()
    assert "Warning: Non-Dalvik" not in captured.out

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2
    rec_start = json.loads(lines[0])
    rec_end = json.loads(lines[1])

    assert rec_start["hook"] == "session.start"
    assert rec_start["args"]["framework"] == "dalvik"
    assert rec_end["hook"] == "session.end"
