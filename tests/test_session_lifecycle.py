"""Lifecycle tests for core.session: detach handling, idempotent stop, spawn cleanup."""

import json
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import frida
import pytest

from core.session import Session, SessionError
from core.version import __version__


def _mock_device(session_obj=None):
    dev = MagicMock()
    dev.id = "mock-dev"
    sess = session_obj or MagicMock()
    sess.enumerate_modules.return_value = []
    dev.attach.return_value = sess
    return dev, sess


def _records(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_detached_target_ends_session_with_target_exited(tmp_path: Path):
    log_file = tmp_path / "detached.jsonl"
    dev, sess = _mock_device()

    with patch("core.session.select_device", return_value=dev):
        session = Session(package="com.example.app", mode="attach", output_path=log_file)

        # Fire the registered "detached" callback shortly after run() starts blocking.
        def fire_detach():
            handler = next(c.args[1] for c in sess.on.call_args_list if c.args[0] == "detached")
            handler("process-terminated", None)

        timer = threading.Timer(0.1, fire_detach)
        timer.start()
        session.run(wait_seconds=5)
        timer.join()

    recs = _records(log_file)
    assert recs[0]["hook"] == "session.start"
    assert recs[-1]["hook"] == "session.end"
    assert recs[-1]["args"]["reason"] == "target_exited"


def test_stop_is_idempotent_and_writes_single_end(tmp_path: Path):
    log_file = tmp_path / "idempotent.jsonl"
    dev, _ = _mock_device()

    with patch("core.session.select_device", return_value=dev):
        session = Session(package="com.example.app", mode="attach", output_path=log_file)
        session.start()
        session.stop(reason="interrupted")
        session.stop(reason="normal")

    ends = [r for r in _records(log_file) if r["hook"] == "session.end"]
    assert len(ends) == 1
    assert ends[0]["args"]["reason"] == "interrupted"


def test_concurrent_messages_during_stop_do_not_crash(tmp_path: Path):
    """Frida delivers messages on its own thread; they may race with teardown."""
    log_file = tmp_path / "race.jsonl"
    dev, _ = _mock_device()
    errors = []

    with patch("core.session.select_device", return_value=dev):
        session = Session(package="com.example.app", mode="attach", output_path=log_file)
        session.reporter.enabled = False
        session.start()

        def spam():
            try:
                for _ in range(400):
                    session.on_message({"type": "send", "payload": {"hook": "crypto.digest_digest", "args": {}}}, None)
            except Exception as exc:  # pragma: no cover - the assertion below reports it
                errors.append(exc)

        workers = [threading.Thread(target=spam) for _ in range(4)]
        for w in workers:
            w.start()
        session.stop()
        for w in workers:
            w.join()

    assert errors == []
    recs = _records(log_file)
    assert recs[-1]["hook"] == "session.end"
    # Every line written must be valid JSON (no interleaved partial writes).
    assert all("hook" in r for r in recs)


def test_spawn_kills_suspended_process_when_attach_fails(tmp_path: Path):
    dev = MagicMock()
    dev.id = "mock-dev"
    dev.spawn.return_value = 4242
    dev.attach.side_effect = frida.TransportError("boom")

    with patch("core.session.select_device", return_value=dev):
        session = Session(package="com.example.app", mode="spawn", output_path=tmp_path / "spawn.jsonl")
        with pytest.raises(SessionError):
            session.start()

    dev.kill.assert_called_once_with(4242)


def test_failed_start_still_writes_parseable_log(tmp_path: Path):
    log_file = tmp_path / "notrunning.jsonl"
    dev = MagicMock()
    dev.id = "mock-dev"
    dev.attach.side_effect = frida.ProcessNotFoundError("nope")
    dev.enumerate_applications.return_value = []

    with patch("core.session.select_device", return_value=dev):
        session = Session(package="com.example.app", mode="attach", output_path=log_file)
        with pytest.raises(SessionError, match="not running"):
            session.start()

    recs = _records(log_file)
    assert [r["hook"] for r in recs] == ["session.start", "session.end"]
    assert recs[0]["args"]["tool_version"] == __version__
