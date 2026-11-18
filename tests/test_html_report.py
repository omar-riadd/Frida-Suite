"""Tests for the self-contained HTML report."""

import json
import re
from pathlib import Path

from click.testing import CliRunner

from cli.main import cli
from report.html_report import activity_timeline, hook_bars, render_html

REPO = Path(__file__).resolve().parent.parent
REAL_SESSION = REPO / "sessions" / "com.android.insecurebankv2_20261117-024023.jsonl"


def test_real_session_renders_findings_and_charts():
    html = render_html(REAL_SESSION)
    assert html.startswith("<!doctype html>")
    assert "All-zero initialization vector" in html
    assert "com.android.insecurebankv2.CryptoClass.aes256encrypt" in html
    assert '<svg class="timeline"' in html
    assert "AES/CBC/PKCS5Padding" in html


def test_report_is_offline_and_script_free():
    html = render_html(REAL_SESSION)
    assert "default-src 'none'" in html
    assert "<script" not in html.lower()
    # No external resources of any kind.
    assert not re.search(r"""(src|href)=["']https?://""", html)


def test_app_controlled_strings_are_escaped(tmp_path):
    """Hostnames, paths and class names come from the app under test and must not inject markup."""
    evil = '<img src=x onerror=alert(1)>"</td><script>alert(2)</script>'
    log = tmp_path / "evil.jsonl"
    events = [
        {"hook": "session.start", "session_id": "s", "timestamp": "2026-11-17T00:00:00+00:00",
         "args": {"package": evil, "enabled_hooks": ["antitamper.ssl_pinning"]}},
        {"hook": "tamper.ssl_pinning", "session_id": "s", "timestamp": "2026-11-17T00:00:01+00:00",
         "args": {"mechanism": "custom_trustmanager", "hostname": evil, "source": "runtime"},
         "stack_trace": [evil]},
    ]
    log.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
    html = render_html(log)
    assert "<script>alert(2)</script>" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html


def test_hook_bars_scale_to_busiest_hook():
    rows = hook_bars({"crypto.cipher_init": 10, "tamper.root_check": 5, "x.y": 1})
    assert rows[0] == {"hook": "crypto.cipher_init", "count": 10, "pct": 100.0, "color": "#4cc2ff"}
    assert rows[1]["pct"] == 50.0
    assert rows[2]["color"] == "#9aa4b2"


def test_timeline_needs_two_timestamped_events():
    assert activity_timeline([{"hook": "crypto.a", "timestamp": "2026-11-17T00:00:00+00:00"}]) is None
    tl = activity_timeline([
        {"hook": "crypto.a", "timestamp": "2026-11-17T00:00:00+00:00"},
        {"hook": "tamper.b", "timestamp": "2026-11-17T00:00:10+00:00"},
        {"hook": "session.note", "timestamp": "2026-11-17T00:00:20+00:00"},
    ], bins=10)
    assert tl["duration_s"] == 10.0
    assert len(tl["rects"]) == 2


def test_report_cli_infers_html_from_extension(tmp_path):
    out = tmp_path / "r.html"
    result = CliRunner().invoke(cli, ["report", str(REAL_SESSION), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")

    md = CliRunner().invoke(cli, ["report", str(REAL_SESSION)])
    assert md.output.startswith("# Frida Suite Session Report")

    forced = CliRunner().invoke(cli, ["report", str(REAL_SESSION), "-f", "html"])
    assert "<!doctype html>" in forced.output
