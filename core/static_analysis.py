"""Static analysis module for detecting Android Network Security Config SSL pinning (T-010)."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, Optional, Tuple
import xml.etree.ElementTree as ET


def check_xml_content_for_pinning(xml_content: str) -> bool:
    """Check if an XML content string contains <pin-set> pinning declarations."""
    try:
        root = ET.fromstring(xml_content)
        # Search for pin-set tag in any namespace
        for elem in root.iter():
            tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
            if tag == "pin-set":
                return True
    except ET.ParseError:
        # Fallback to regex check if XML parsing fails due to unparsed entities or formatting
        if re.search(r"<\s*pin-set[\s>]", xml_content, re.IGNORECASE):
            return True
    return False


def find_network_security_config_file(decompiled_dir: Path) -> Tuple[Optional[Path], Optional[Path]]:
    """Locate AndroidManifest.xml and referenced network_security_config.xml in a decompiled tree."""
    manifest_candidates = [
        decompiled_dir / "AndroidManifest.xml",
        decompiled_dir / "resources" / "AndroidManifest.xml",
    ]

    manifest_path: Optional[Path] = None
    for p in manifest_candidates:
        if p.is_file():
            manifest_path = p
            break

    if not manifest_path:
        # Search recursively for AndroidManifest.xml if not in root
        found = list(decompiled_dir.rglob("AndroidManifest.xml"))
        if found:
            manifest_path = found[0]

    if not manifest_path:
        return None, None

    # Read manifest and search for android:networkSecurityConfig attribute
    try:
        manifest_text = manifest_path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return manifest_path, None

    # Match android:networkSecurityConfig="@xml/..."
    match = re.search(r'android:networkSecurityConfig=["\']@xml/([^"\']+)["\']', manifest_text)
    if not match:
        # Check without namespace prefix
        match = re.search(r'networkSecurityConfig=["\']@xml/([^"\']+)["\']', manifest_text)

    config_filename = f"{match.group(1)}.xml" if match else "network_security_config.xml"

    # Look for config file under res/xml directories
    xml_candidates = [
        decompiled_dir / "res" / "xml" / config_filename,
        decompiled_dir / "resources" / "res" / "xml" / config_filename,
    ]
    for p in xml_candidates:
        if p.is_file():
            return manifest_path, p

    # Fallback search for the specific xml file anywhere in tree
    matched_files = list(decompiled_dir.rglob(config_filename))
    if matched_files:
        return manifest_path, matched_files[0]

    # Search for any file named *network_security_config*.xml
    generic_matches = list(decompiled_dir.rglob("*network_security_config*.xml"))
    if generic_matches:
        return manifest_path, generic_matches[0]

    return manifest_path, None


def inspect_decompiled_dir(decompiled_dir: Path) -> Dict[str, Any]:
    """Inspect a decompiled directory (e.g. from JADX or apktool) for pinning."""
    manifest_path, config_path = find_network_security_config_file(decompiled_dir)

    if not config_path or not config_path.is_file():
        return {
            "pinned": False,
            "manifest_found": manifest_path is not None,
            "config_found": False,
        }

    try:
        xml_content = config_path.read_text(encoding="utf-8", errors="replace")
        has_pins = check_xml_content_for_pinning(xml_content)
        return {
            "pinned": has_pins,
            "manifest_found": manifest_path is not None,
            "config_found": True,
            "config_path": str(config_path),
            "mechanism": "network_security_config",
            "source": "static",
        }
    except Exception as exc:
        return {
            "pinned": False,
            "error": str(exc),
            "config_path": str(config_path),
        }


def inspect_apk_with_aapt(apk_path: Path) -> Optional[Dict[str, Any]]:
    """Inspect an APK file directly using aapt/aapt2 if installed."""
    aapt_bin = shutil.which("aapt") or shutil.which("aapt2")
    if not aapt_bin:
        return None

    try:
        # Check AndroidManifest.xml for networkSecurityConfig
        cmd = [aapt_bin, "dump", "xmltree", str(apk_path), "AndroidManifest.xml"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if res.returncode != 0 or "networkSecurityConfig" not in res.stdout:
            return {"pinned": False, "mechanism": "network_security_config", "source": "static"}

        # Extract config resource name (e.g. res/xml/network_security_config.xml)
        res_match = re.search(r'@0x[0-9a-fA-F]+\s*->\s*"res/xml/([^"]+)"', res.stdout)
        xml_res = f"res/xml/{res_match.group(1)}" if res_match else "res/xml/network_security_config.xml"

        # Dump XML tree of the network security config resource
        cmd_res = [aapt_bin, "dump", "xmltree", str(apk_path), xml_res]
        res_xml = subprocess.run(cmd_res, capture_output=True, text=True, timeout=10)
        if res_xml.returncode == 0:
            if "pin-set" in res_xml.stdout or "E: pin" in res_xml.stdout:
                return {
                    "pinned": True,
                    "mechanism": "network_security_config",
                    "source": "static",
                    "resource": xml_res,
                }
    except Exception:
        pass

    return None


def inspect_apk_with_jadx(apk_path: Path) -> Optional[Dict[str, Any]]:
    """Decompile APK resources using JADX and inspect network security config."""
    jadx_bin = shutil.which("jadx")
    if not jadx_bin:
        return None

    with tempfile.TemporaryDirectory(prefix="frida_suite_jadx_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        try:
            cmd = [jadx_bin, "--no-src", "-d", str(tmp_path), str(apk_path)]
            subprocess.run(cmd, capture_output=True, timeout=40)
            return inspect_decompiled_dir(tmp_path)
        except Exception:
            return None


def inspect_static_ssl_pinning(target: str | Path) -> Dict[str, Any]:
    """Inspect an APK file, decompiled folder, or XML file for SSL pinning."""
    target_path = Path(target)
    if not target_path.exists():
        return {"pinned": False, "error": f"Path not found: {target}"}

    # Case 1: Direct XML file passed
    if target_path.is_file() and target_path.suffix.lower() == ".xml":
        try:
            content = target_path.read_text(encoding="utf-8", errors="replace")
            is_pinned = check_xml_content_for_pinning(content)
            return {
                "pinned": is_pinned,
                "mechanism": "network_security_config",
                "source": "static",
                "config_path": str(target_path),
            }
        except Exception as exc:
            return {"pinned": False, "error": str(exc)}

    # Case 2: Directory (decompiled APK)
    if target_path.is_dir():
        return inspect_decompiled_dir(target_path)

    # Case 3: APK file
    if target_path.is_file() and target_path.suffix.lower() == ".apk":
        # First try fast AAPT inspect
        aapt_res = inspect_apk_with_aapt(target_path)
        if aapt_res and aapt_res.get("pinned"):
            return aapt_res

        # If AAPT didn't report pinned, try JADX resource export
        jadx_res = inspect_apk_with_jadx(target_path)
        if jadx_res:
            return jadx_res

        return aapt_res or {"pinned": False, "mechanism": "network_security_config", "source": "static"}

    return {"pinned": False, "error": f"Unsupported target format: {target}"}


def run_static_ssl_pinning_check(
    target: str | Path,
    session_id: str,
    logger: Any,
) -> Optional[Dict[str, Any]]:
    """Run static check and log tamper.ssl_pinning event if pinning is found."""
    result = inspect_static_ssl_pinning(target)
    if result.get("pinned"):
        event = {
            "schema_version": 1,
            "session_id": session_id,
            "hook": "tamper.ssl_pinning",
            "args": {
                "mechanism": "network_security_config",
                "source": "static",
            },
            "result_summary": "Network security config certificate pinning detected",
        }
        return logger.log_event(event)
    return None
