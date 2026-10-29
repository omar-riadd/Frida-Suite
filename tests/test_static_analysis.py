"""Unit tests for static analysis of network security config pinning (T-010)."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from core.logger import JSONLLogger
from core.session import Session
from core.static_analysis import (
    check_xml_content_for_pinning,
    find_network_security_config_file,
    inspect_decompiled_dir,
    inspect_static_ssl_pinning,
    run_static_ssl_pinning_check,
)


PINNING_XML = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.insecurebank.com</domain>
        <pin-set expiration="2027-01-01">
            <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
"""

NO_PINNING_XML = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.bank">
    <application
        android:allowBackup="true"
        android:networkSecurityConfig="@xml/network_security_config"
        android:supportsRtl="true">
        <activity android:name=".MainActivity" />
    </application>
</manifest>
"""


def test_check_xml_content_for_pinning():
    assert check_xml_content_for_pinning(PINNING_XML) is True
    assert check_xml_content_for_pinning(NO_PINNING_XML) is False
    assert check_xml_content_for_pinning("<invalid><xml") is False
    # Fallback regex test
    assert check_xml_content_for_pinning("<root><pin-set><pin/></pin-set></root>") is True


def test_find_and_inspect_decompiled_dir_with_pinning(tmp_path: Path):
    decompiled_dir = tmp_path / "decompiled_app"
    decompiled_dir.mkdir()

    manifest_file = decompiled_dir / "AndroidManifest.xml"
    manifest_file.write_text(MANIFEST_XML, encoding="utf-8")

    res_xml_dir = decompiled_dir / "res" / "xml"
    res_xml_dir.mkdir(parents=True)
    config_file = res_xml_dir / "network_security_config.xml"
    config_file.write_text(PINNING_XML, encoding="utf-8")

    m_path, c_path = find_network_security_config_file(decompiled_dir)
    assert m_path == manifest_file
    assert c_path == config_file

    res = inspect_decompiled_dir(decompiled_dir)
    assert res["pinned"] is True
    assert res["mechanism"] == "network_security_config"
    assert res["source"] == "static"


def test_inspect_decompiled_dir_without_pinning(tmp_path: Path):
    decompiled_dir = tmp_path / "decompiled_app_clean"
    decompiled_dir.mkdir()

    manifest_file = decompiled_dir / "AndroidManifest.xml"
    manifest_file.write_text(MANIFEST_XML, encoding="utf-8")

    res_xml_dir = decompiled_dir / "res" / "xml"
    res_xml_dir.mkdir(parents=True)
    config_file = res_xml_dir / "network_security_config.xml"
    config_file.write_text(NO_PINNING_XML, encoding="utf-8")

    res = inspect_decompiled_dir(decompiled_dir)
    assert res["pinned"] is False


def test_inspect_static_ssl_pinning_direct_xml(tmp_path: Path):
    xml_path = tmp_path / "network_security_config.xml"
    xml_path.write_text(PINNING_XML, encoding="utf-8")

    res = inspect_static_ssl_pinning(xml_path)
    assert res["pinned"] is True
    assert res["mechanism"] == "network_security_config"
    assert res["source"] == "static"


def test_run_static_ssl_pinning_check_emits_event(tmp_path: Path):
    xml_path = tmp_path / "network_security_config.xml"
    xml_path.write_text(PINNING_XML, encoding="utf-8")

    log_file = tmp_path / "test_session.jsonl"
    logger = JSONLLogger(filepath=log_file)

    event = run_static_ssl_pinning_check(
        target=xml_path,
        session_id=logger.session_id,
        logger=logger,
    )
    assert event is not None
    assert event["hook"] == "tamper.ssl_pinning"
    assert event["args"]["mechanism"] == "network_security_config"
    assert event["args"]["source"] == "static"
    # Ensure no class/method as per PCR-006
    assert "class" not in event or event.get("class") is None
    assert "method" not in event or event.get("method") is None


def test_session_integration_with_apk_path(tmp_path: Path):
    """Verify session automatically runs static check and logs event on start."""
    decompiled_dir = tmp_path / "apk_dir"
    decompiled_dir.mkdir()
    (decompiled_dir / "AndroidManifest.xml").write_text(MANIFEST_XML, encoding="utf-8")
    res_xml = decompiled_dir / "res" / "xml"
    res_xml.mkdir(parents=True)
    (res_xml / "network_security_config.xml").write_text(PINNING_XML, encoding="utf-8")

    log_file = tmp_path / "session_with_apk.jsonl"
    mock_dev = MagicMock()
    mock_dev.id = "mock-dev"
    mock_session = MagicMock()
    mock_dev.attach.return_value = mock_session
    mock_session.enumerate_modules.return_value = []

    with patch("core.session.select_device", return_value=mock_dev):
        session = Session(
            package="com.example.bank",
            mode="attach",
            output_path=log_file,
            apk_path=decompiled_dir,
        )
        session.start()
        session.stop()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3  # start, tamper.ssl_pinning (static), end
    records = [json.loads(line) for line in lines]

    assert records[0]["hook"] == "session.start"
    assert records[1]["hook"] == "tamper.ssl_pinning"
    assert records[1]["args"]["mechanism"] == "network_security_config"
    assert records[1]["args"]["source"] == "static"
    assert records[2]["hook"] == "session.end"
    assert records[2]["args"]["events_written"] == 1
