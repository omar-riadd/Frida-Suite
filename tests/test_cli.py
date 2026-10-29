"""Unit tests for frida-suite CLI skeleton."""

from click.testing import CliRunner
from cli.main import cli


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "attach" in result.output
    assert "spawn" in result.output
    assert "report" in result.output
    assert "list-hooks" in result.output


def test_list_hooks_output():
    runner = CliRunner()
    result = runner.invoke(cli, ["list-hooks"])
    assert result.exit_code == 0
    assert "crypto.cipher" in result.output
    assert "ENABLED" in result.output


from unittest.mock import patch, MagicMock
from core.session import SessionError

def test_attach_missing_device():
    runner = CliRunner()
    with patch("core.session.select_device", side_effect=SessionError("No device found")):
        result = runner.invoke(cli, ["attach", "com.example.test"])
        assert result.exit_code != 0
        assert "Error: No device found" in result.output


def test_spawn_missing_device():
    runner = CliRunner()
    with patch("core.session.select_device", side_effect=SessionError("No device found")):
        result = runner.invoke(cli, ["spawn", "com.example.test"])
        assert result.exit_code != 0
        assert "Error: No device found" in result.output


def test_attach_with_apk_argument(tmp_path):
    apk_file = tmp_path / "dummy.apk"
    apk_file.write_text("dummy", encoding="utf-8")
    runner = CliRunner()

    with patch("core.session.Session.run") as mock_run, \
         patch("core.session.select_device"):
        result = runner.invoke(cli, ["attach", "com.example.test", "--apk", str(apk_file)])
        assert result.exit_code == 0
        assert mock_run.called


def test_unauthorized_target_rejected():
    runner = CliRunner()
    result = runner.invoke(cli, ["attach", "com.arbitrary.unauthorized.app"])
    assert result.exit_code != 0
    assert "not in the recognized lab allow-list" in result.output
    assert "--i-have-authorization" in result.output


def test_unauthorized_target_allowed_with_flag():
    runner = CliRunner()
    with patch("core.session.Session.run") as mock_run, \
         patch("core.session.select_device"):
        result = runner.invoke(cli, ["attach", "com.arbitrary.unauthorized.app", "--i-have-authorization"])
        assert result.exit_code == 0
        assert mock_run.called

