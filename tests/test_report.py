"""Unit and contract tests for report generator (T-011 / PCR-009)."""

import json
from pathlib import Path
import pytest
from click.testing import CliRunner

from cli.main import cli
from report.generator import (
    ReportError,
    generate_report,
    generate_summary_stats,
    parse_session_log,
    render_report,
)


def get_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def test_shared_contract_with_expected_summary():
    """PCR-009: Verify stats from session-example.jsonl match expected-summary.json exactly."""
    root = get_repo_root()
    example_log = root / "docs" / "examples" / "session-example.jsonl"
    expected_file = root / "docs" / "examples" / "expected-summary.json"

    assert example_log.is_file(), f"Missing shared contract fixture: {example_log}"
    assert expected_file.is_file(), f"Missing shared contract expected summary: {expected_file}"

    expected = json.loads(expected_file.read_text(encoding="utf-8"))

    metadata, events = parse_session_log(example_log)
    summary = generate_summary_stats(events, metadata)

    # 1. Total events
    assert summary["total_events"] == expected["total_events"]

    # 2. Counts by category
    assert summary["counts_by_category"] == expected["counts_by_category"]

    # 3. Counts by hook
    assert summary["counts_by_hook"] == expected["counts_by_hook"]

    # 4. Distinct algorithms
    assert summary["distinct_algorithms"] == expected["distinct_algorithms"]

    # 5. Tamper checks
    # Sort both by hook and value for reliable comparison
    def sort_key(item):
        val = item.get("technique") or item.get("mechanism") or item.get("field") or ""
        return (item["hook"], val)

    actual_tamper = sorted(summary["tamper_checks"], key=sort_key)
    expected_tamper = sorted(expected["tamper_checks"], key=sort_key)
    assert actual_tamper == expected_tamper

    # 6. Capped hooks
    assert summary["capped_hooks"] == expected["capped_hooks"]

    # 7. Tool notes
    assert summary["tool_notes"] == expected["tool_notes"]


def test_generate_report_markdown_output(tmp_path: Path):
    root = get_repo_root()
    example_log = root / "docs" / "examples" / "session-example.jsonl"
    out_file = tmp_path / "test_report.md"

    md_content = generate_report(example_log, output_md=out_file)

    assert out_file.is_file()
    saved_content = out_file.read_text(encoding="utf-8")
    assert md_content == saved_content

    # Assert essential sections and metadata in markdown
    assert "# Frida Suite Session Report" in md_content
    assert "com.example.bank" in md_content
    assert "emulator-5554" in md_content
    assert "crypto.cipher_init" in md_content
    assert "tamper.root_check" in md_content
    assert "tamper.ssl_pinning" in md_content
    assert "AES/CBC/PKCS5Padding" in md_content
    assert "Total Application Events:** 19" in md_content
    assert "Tool Notices & Runtime Notes" in md_content
    assert "hook_unsupported" in md_content
    assert "Event Limits & Suppressions" in md_content


def test_report_cli_command(tmp_path: Path):
    root = get_repo_root()
    example_log = root / "docs" / "examples" / "session-example.jsonl"
    out_file = tmp_path / "cli_report.md"

    runner = CliRunner()

    # Test stdout output
    res1 = runner.invoke(cli, ["report", str(example_log)])
    assert res1.exit_code == 0
    assert "# Frida Suite Session Report" in res1.output

    # Test file output
    res2 = runner.invoke(cli, ["report", str(example_log), "--out", str(out_file)])
    assert res2.exit_code == 0
    assert f"Report written to: {out_file}" in res2.output
    assert out_file.is_file()


def test_report_missing_file_raises_error():
    runner = CliRunner()
    result = runner.invoke(cli, ["report", "non_existent_file.jsonl"])
    assert result.exit_code != 0
    assert "does not exist" in result.output.lower() or "not found" in result.output.lower()


def test_report_empty_file_raises_error(tmp_path: Path):
    empty_file = tmp_path / "empty.jsonl"
    empty_file.write_text("", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(cli, ["report", str(empty_file)])
    assert result.exit_code != 0
    assert "empty" in result.output.lower()


def test_parse_session_log_skips_malformed_lines(tmp_path: Path):
    log_file = tmp_path / "malformed.jsonl"
    log_file.write_text(
        '{"schema_version": 1, "timestamp": "2026-11-02T10:15:00.000Z", "hook": "session.start", "args": {"package": "com.pkg"}}\n'
        'NOT VALID JSON LINE\n'
        '{"schema_version": 1, "timestamp": "2026-11-02T10:15:01.000Z", "hook": "crypto.cipher_init", "args": {"transformation": "AES"}}\n'
        '{"schema_version": 1, "timestamp": "2026-11-02T10:15:02.000Z", "hook": "session.end", "args": {"reason": "normal"}}\n',
        encoding="utf-8",
    )

    metadata, events = parse_session_log(log_file)
    assert len(events) == 3
    assert metadata["package"] == "com.pkg"
    summary = generate_summary_stats(events, metadata)
    assert summary["total_events"] == 1
    assert summary["counts_by_category"]["crypto"] == 1
    assert summary["distinct_algorithms"] == ["AES"]
