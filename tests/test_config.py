"""Unit tests for config loader and schema validator."""

import pytest
from pathlib import Path
from click.testing import CliRunner
from core.config import ConfigError, load_config
from cli.main import cli


def test_load_default_config():
    cfg = load_config()
    assert cfg.limits.max_events_per_hook == 500
    assert cfg.limits.max_logged_bytes == 512
    assert cfg.security.log_raw_keys is False

    # Check all default hooks are enabled
    for cat in ("crypto", "antitamper"):
        for hook_name, enabled in cfg.hooks[cat].items():
            assert enabled is True, f"Hook {cat}.{hook_name} should be enabled by default"

    enabled_list = cfg.get_enabled_hooks()
    assert "crypto.cipher" in enabled_list
    assert "antitamper.root" in enabled_list
    assert "antitamper.root_exec" in enabled_list
    assert len(enabled_list) == 10

    hooks = cfg.list_hooks()
    assert len(hooks) == 10
    for h in hooks:
        assert h["enabled"] is True
        assert len(h["description"]) > 0


def test_load_custom_config_toggling(tmp_path: Path):
    custom_yaml = tmp_path / "custom.yaml"
    custom_yaml.write_text("""
hooks:
  crypto:
    cipher: false
    mac: true
limits:
  max_events_per_hook: 100
  max_logged_bytes: 256
security:
  log_raw_keys: true
""")
    cfg = load_config(custom_yaml)
    assert cfg.is_hook_enabled("crypto", "cipher") is False
    assert cfg.is_hook_enabled("crypto", "mac") is True
    # unmentioned known hooks default to True
    assert cfg.is_hook_enabled("crypto", "digest") is True
    assert cfg.limits.max_events_per_hook == 100
    assert cfg.limits.max_logged_bytes == 256
    assert cfg.security.log_raw_keys is True


def test_missing_file_raises_config_error(tmp_path: Path):
    non_existent = tmp_path / "does_not_exist.yaml"
    with pytest.raises(ConfigError) as exc_info:
        load_config(non_existent)
    assert "Config file not found" in str(exc_info.value)


def test_malformed_yaml_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("hooks: [unclosed list")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "YAML parsing error" in str(exc_info.value)


def test_non_dict_root_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "list_root.yaml"
    bad_yaml.write_text("- item1\n- item2")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "Config root must be a YAML mapping" in str(exc_info.value)


def test_unknown_section_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "unknown_sec.yaml"
    bad_yaml.write_text("unknown_section:\n  foo: bar")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "Unknown section(s) in configuration: unknown_section" in str(exc_info.value)


def test_unknown_category_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "bad_cat.yaml"
    bad_yaml.write_text("hooks:\n  invalid_category:\n    cipher: true")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "Unknown hook category: invalid_category" in str(exc_info.value)


def test_unknown_hook_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "unknown_hook.yaml"
    bad_yaml.write_text("hooks:\n  crypto:\n    not_a_hook: true")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "Unknown hook(s) in category 'crypto': not_a_hook" in str(exc_info.value)


def test_non_boolean_hook_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "non_bool.yaml"
    bad_yaml.write_text("hooks:\n  crypto:\n    cipher: 'enabled'")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "Value for hook 'crypto.cipher' must be a boolean" in str(exc_info.value)


def test_invalid_limits_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "bad_limits.yaml"
    bad_yaml.write_text("limits:\n  max_events_per_hook: -5")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "'max_events_per_hook' must be a positive integer" in str(exc_info.value)


def test_boolean_limits_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "bool_limits.yaml"
    bad_yaml.write_text("limits:\n  max_events_per_hook: true")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "'max_events_per_hook' must be a positive integer" in str(exc_info.value)

    bad_yaml2 = tmp_path / "bool_limits2.yaml"
    bad_yaml2.write_text("limits:\n  max_logged_bytes: false")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml2)
    assert "'max_logged_bytes' must be a positive integer" in str(exc_info.value)


def test_invalid_security_setting_raises_config_error(tmp_path: Path):
    bad_yaml = tmp_path / "bad_sec.yaml"
    bad_yaml.write_text("security:\n  unknown_opt: true")
    with pytest.raises(ConfigError) as exc_info:
        load_config(bad_yaml)
    assert "Unknown security setting: unknown_opt" in str(exc_info.value)


def test_cli_list_hooks_command():
    runner = CliRunner()
    result = runner.invoke(cli, ["list-hooks"])
    assert result.exit_code == 0
    assert "crypto.cipher" in result.output
    assert "antitamper.root" in result.output
    assert "ENABLED" in result.output


def test_cli_list_hooks_bad_config(tmp_path: Path):
    runner = CliRunner()
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("invalid_section: true")
    result = runner.invoke(cli, ["list-hooks", "-c", str(bad_yaml)])
    assert result.exit_code != 0
    assert "Error: Unknown section" in result.output
    # Ensure no python traceback dump
    assert "Traceback (most recent call last)" not in result.output
