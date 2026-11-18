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



# --- shared options, package normalization, devices, doctor -------------------

from core.session import get_default_session_path
from cli.main import normalize_package


def test_attach_and_spawn_expose_identical_options():
    attach = {p.name for p in cli.commands["attach"].params}
    spawn = {p.name for p in cli.commands["spawn"].params}
    assert attach == spawn
    assert {"package", "config", "out", "device_id", "apk_path", "duration", "i_have_authorization"} <= attach


def test_normalize_package_accepts_pm_list_output():
    assert normalize_package("package:com.android.insecurebankv2") == "com.android.insecurebankv2"
    assert normalize_package("  com.example.app ") == "com.example.app"


def test_pm_list_prefix_passes_authorization_and_reaches_session():
    runner = CliRunner()
    with patch("core.session.Session.__init__", return_value=None) as init, \
         patch("core.session.Session.run") as run:
        result = runner.invoke(cli, ["spawn", "package:de.fgerbig.spacepeng", "--duration", "3"])
    assert result.exit_code == 0, result.output
    assert init.call_args.kwargs["package"] == "de.fgerbig.spacepeng"
    assert init.call_args.kwargs["mode"] == "spawn"
    run.assert_called_once_with(wait_seconds=3.0)


def test_default_session_path_is_safe_on_windows():
    path = get_default_session_path("package:de.fgerbig/../x")
    name = path.name
    assert path.parent.name == "sessions"
    assert not any(ch in name for ch in ':*?"<>|/' + "\\")
    assert name.startswith("package_de.fgerbig_.._x_")


def test_devices_lists_ids():
    dev = MagicMock(id="emulator-5554", type="usb")
    dev.name = "Android Emulator"
    runner = CliRunner()
    with patch("core.session.list_devices", return_value=[dev]):
        result = runner.invoke(cli, ["devices"])
    assert result.exit_code == 0
    assert "emulator-5554" in result.output
    assert "Android Emulator" in result.output


def test_doctor_passes_with_healthy_device():
    dev = MagicMock(id="emulator-5554", type="usb")
    dev.name = "Android Emulator"
    dev.query_system_parameters.return_value = {"os": {"name": "Android", "version": "14"}, "arch": "x64"}
    dev.enumerate_processes.return_value = [object()] * 12
    runner = CliRunner()
    with patch("core.session.select_device", return_value=dev):
        result = runner.invoke(cli, ["doctor"])
    assert "frida-server reachable: Android 14, arch x64" in result.output
    assert "12 processes visible" in result.output
    assert result.exit_code == 0, result.output


def test_doctor_fails_when_server_unreachable():
    dev = MagicMock(id="emulator-5554", type="usb")
    dev.name = "Android Emulator"
    dev.query_system_parameters.side_effect = RuntimeError("unable to connect")
    dev.enumerate_processes.side_effect = RuntimeError("unable to connect")
    runner = CliRunner()
    with patch("core.session.select_device", return_value=dev):
        result = runner.invoke(cli, ["doctor"])
    assert result.exit_code == 1
    assert "[FAIL] frida-server reachable" in result.output
