"""Tests for report/findings.py rules, output formats and the `analyze` command."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from cli.main import cli
from report.findings import analyze_sessions, app_frame, meets_threshold, split_transformation
from report.formats import to_sarif, to_text

REPO = Path(__file__).resolve().parent.parent
REAL_SESSION = REPO / "sessions" / "com.android.insecurebankv2_20261116-040806.jsonl"


def write_session(path: Path, events, session_id="s1", package="com.example.app",
                  enabled=("antitamper.root", "antitamper.ssl_pinning")):
    lines = [{"hook": "session.start", "session_id": session_id, "timestamp": "t0",
              "args": {"package": package, "enabled_hooks": list(enabled)}}]
    for e in events:
        lines.append(dict({"session_id": session_id, "timestamp": "t"}, **e))
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")
    return path


def rules(findings):
    return {f.rule_id: f for f in findings}


def cipher_init(**args):
    base = {"opmode": "ENCRYPT", "transformation": "AES/CBC/PKCS5Padding"}
    base.update(args)
    return {"hook": "crypto.cipher_init", "args": base}


def test_split_transformation():
    assert split_transformation("AES/GCM/NoPadding") == ("AES", "GCM", "NOPADDING")
    assert split_transformation("AES") == ("AES", None, None)
    assert split_transformation(None) == ("", None, None)


@pytest.mark.parametrize("transformation,expected", [
    ("AES", True), ("AES/ECB/PKCS5Padding", True), ("DESede", True),
    ("AES/GCM/NoPadding", False), ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", False),
])
def test_ecb_rule(tmp_path, transformation, expected):
    log = write_session(tmp_path / "s.jsonl", [{"hook": "crypto.cipher_getinstance", "args": {"transformation": transformation}}])
    assert ("FS-CRYPTO-001" in rules(analyze_sessions([log]))) is expected


def test_broken_cipher_and_weak_digest(tmp_path):
    log = write_session(tmp_path / "s.jsonl", [
        {"hook": "crypto.cipher_getinstance", "args": {"transformation": "DES/CBC/PKCS5Padding"}},
        {"hook": "crypto.digest_getinstance", "args": {"algorithm": "MD5"}},
        {"hook": "crypto.digest_getinstance", "args": {"algorithm": "SHA-256"}},
    ])
    found = rules(analyze_sessions([log]))
    assert found["FS-CRYPTO-002"].severity == "high"
    assert found["FS-CRYPTO-003"].title == "Weak hash function (MD5)"
    assert found["FS-CRYPTO-003"].occurrences == 1


def test_zero_iv_is_critical_for_gcm(tmp_path):
    log = write_session(tmp_path / "s.jsonl", [cipher_init(transformation="AES/GCM/NoPadding", iv_hex="00" * 12)])
    assert rules(analyze_sessions([log]))["FS-CRYPTO-004"].severity == "critical"


def test_iv_reuse_requires_same_key_and_ignores_generated_ivs(tmp_path):
    log = write_session(tmp_path / "s.jsonl", [
        cipher_init(iv_hex="11" * 16, key_fingerprint="aaaa0000"),
        cipher_init(iv_hex="11" * 16, key_fingerprint="aaaa0000"),
        cipher_init(iv_hex="22" * 16, key_fingerprint="bbbb0000"),
        cipher_init(iv_hex="22" * 16, key_fingerprint="cccc0000"),
        cipher_init(iv_hex="33" * 16, key_fingerprint="dddd0000", iv_source="generated"),
        cipher_init(iv_hex="33" * 16, key_fingerprint="dddd0000", iv_source="generated"),
    ])
    reuse = rules(analyze_sessions([log]))["FS-CRYPTO-005"]
    assert reuse.occurrences == 2
    assert reuse.severity == "high"


def test_printable_key_flagged_from_flag_or_raw_hex(tmp_path):
    log = write_session(tmp_path / "s.jsonl", [
        cipher_init(key_hex="[redacted]", key_printable=True, key_length=16),
        cipher_init(key_hex=b"0123456789abcdef".hex()),
        cipher_init(key_hex="00ff" * 8),
    ])
    assert rules(analyze_sessions([log]))["FS-CRYPTO-006"].occurrences == 2


def test_key_reused_across_sessions_only_counts_distinct_sessions(tmp_path):
    a = write_session(tmp_path / "a.jsonl", [cipher_init(key_fingerprint="feedbeef"), cipher_init(key_fingerprint="feedbeef")], "A")
    b = write_session(tmp_path / "b.jsonl", [cipher_init(key_fingerprint="feedbeef")], "B")
    assert "FS-CRYPTO-007" not in rules(analyze_sessions([a]))
    assert rules(analyze_sessions([a, b]))["FS-CRYPTO-007"].occurrences == 2


def test_short_keys_and_weak_kdf(tmp_path):
    log = write_session(tmp_path / "s.jsonl", [
        {"hook": "crypto.keypair_generate", "args": {"algorithm": "RSA", "key_bits": 1024}},
        {"hook": "crypto.keypair_generate", "args": {"algorithm": "RSA", "key_bits": 3072}},
        {"hook": "crypto.kdf_generatesecret", "args": {"algorithm": "PBKDF2WithHmacSHA1", "iteration_count": 1000,
                                                        "key_length_bits": 256, "salt_len": 8}},
        {"hook": "crypto.kdf_generatesecret", "args": {"algorithm": "PBKDF2WithHmacSHA256", "iteration_count": 600000,
                                                        "key_length_bits": 256, "salt_len": 16}},
    ])
    found = rules(analyze_sessions([log]))
    assert found["FS-CRYPTO-008"].title == "Insufficient key length (RSA 1024-bit)"
    assert found["FS-CRYPTO-009"].severity == "high"
    assert found["FS-CRYPTO-009"].occurrences == 1
    assert found["FS-CRYPTO-010"].occurrences == 1


def test_rsa_padding_and_seeded_random(tmp_path):
    log = write_session(tmp_path / "s.jsonl", [
        {"hook": "crypto.cipher_getinstance", "args": {"transformation": "RSA/ECB/NoPadding"}},
        {"hook": "crypto.securerandom_seed", "args": {"method": "setSeed", "seed_len": 8}},
    ])
    found = rules(analyze_sessions([log]))
    assert found["FS-CRYPTO-011"].severity == "high"
    assert found["FS-CRYPTO-012"].severity == "medium"


def test_controls_observed_and_absent(tmp_path):
    with_checks = write_session(tmp_path / "a.jsonl", [
        {"hook": "tamper.root_check", "args": {"technique": "file_exists", "path": "/system/xbin/su", "returned": False}},
        {"hook": "tamper.ssl_pinning", "args": {"mechanism": "okhttp_certificatepinner", "hostname": "api.example.com", "source": "runtime"}},
    ])
    found = rules(analyze_sessions([with_checks]))
    assert found["FS-RES-001"].severity == "info"
    assert found["FS-NET-002"].severity == "info"
    assert "FS-NET-003" not in found and "FS-RES-004" not in found

    nothing = write_session(tmp_path / "b.jsonl", [])
    found = rules(analyze_sessions([nothing]))
    assert found["FS-NET-003"].severity == "low"
    assert found["FS-RES-004"].severity == "low"

    disabled = write_session(tmp_path / "c.jsonl", [], enabled=())
    assert rules(analyze_sessions([disabled])) == {}


def test_app_frame_prefers_target_package():
    event = {"stack_trace": ["javax.crypto.Cipher.init(Cipher.java:1)", "com.android.internal.Foo.x(Foo.java:2)",
                             "com.android.insecurebankv2.Crypto.enc(Crypto.java:56)"]}
    assert app_frame(event, "com.android.insecurebankv2") == "com.android.insecurebankv2.Crypto.enc(Crypto.java:56)"
    assert app_frame(event) == "com.android.insecurebankv2.Crypto.enc(Crypto.java:56)"


def test_real_insecurebank_session_regression():
    """InsecureBankv2 ships a string AES key and a zero IV; both must be reported with the app frame."""
    found = rules(analyze_sessions([REAL_SESSION]))
    assert found["FS-CRYPTO-004"].severity == "high"
    assert found["FS-CRYPTO-006"].severity == "high"
    frame = found["FS-CRYPTO-006"].evidence[0].app_frame
    assert frame.startswith("com.android.insecurebankv2.CryptoClass.aes256")
    assert meets_threshold(found.values(), "high")
    assert not meets_threshold([f for f in found.values() if f.severity == "info"], "low")


def test_sarif_is_well_formed_and_points_at_lines():
    sarif = json.loads(to_sarif(analyze_sessions([REAL_SESSION])))
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {res["ruleId"] for res in run["results"]} <= rule_ids
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].endswith(".jsonl")
    assert loc["region"]["startLine"] >= 1


def test_text_output_handles_no_findings(tmp_path):
    assert to_text([]) == "No findings.\n"


def test_analyze_cli_formats_and_fail_on(tmp_path):
    runner = CliRunner()
    result = runner.invoke(cli, ["analyze", str(REAL_SESSION)])
    assert result.exit_code == 0
    assert "FS-CRYPTO-006" in result.output

    result = runner.invoke(cli, ["analyze", str(REAL_SESSION), "--fail-on", "high"])
    assert result.exit_code == 2

    out = tmp_path / "f.json"
    result = runner.invoke(cli, ["analyze", str(REAL_SESSION), "-f", "json", "-o", str(out)])
    assert result.exit_code == 0
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["high"] >= 2


def test_markdown_report_includes_findings(tmp_path):
    runner = CliRunner()
    result = runner.invoke(cli, ["report", str(REAL_SESSION)])
    assert result.exit_code == 0
    assert "## Findings" in result.output
    assert "[HIGH] FS-CRYPTO-006" in result.output


def test_app_frame_skips_platform_native_frames():
    native_only = {"stack_trace": ["0xe6fc8645 libc.so!access+0x25",
                                   "0xda524c8a libjavacore.so!Linux_access+0x5a",
                                   "0x70a3c8c5 boot-core-libart.oat!art_jni_trampoline+0x95",
                                   "0xdb246210"]}
    assert app_frame(native_only) is None
    with_app_lib = {"stack_trace": ["0xe6fc8645 libc.so!access+0x25", "0x7a10 libnative-lib.so!checkRoot+0x10"]}
    assert app_frame(with_app_lib) == "0x7a10 libnative-lib.so!checkRoot+0x10"


def test_analyze_accepts_a_directory(tmp_path):
    a = write_session(tmp_path / "a.jsonl", [cipher_init(key_fingerprint="feedbeef")], "A")
    write_session(tmp_path / "b.jsonl", [cipher_init(key_fingerprint="feedbeef")], "B")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    result = CliRunner().invoke(cli, ["analyze", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert "FS-CRYPTO-007" in result.output  # cross-session rule needs both files

    empty = tmp_path / "empty"
    empty.mkdir()
    assert CliRunner().invoke(cli, ["analyze", str(empty)]).exit_code != 0
    assert a.exists()
