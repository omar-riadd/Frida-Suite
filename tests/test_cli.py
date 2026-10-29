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


def test_attach_stub():
    runner = CliRunner()
    result = runner.invoke(cli, ["attach", "com.example.test"])
    assert result.exit_code == 0
    assert "attach com.example.test: not implemented" in result.output


def test_spawn_stub():
    runner = CliRunner()
    result = runner.invoke(cli, ["spawn", "com.example.test"])
    assert result.exit_code == 0
    assert "spawn com.example.test: not implemented" in result.output
