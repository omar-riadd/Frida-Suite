"""Render findings as console text, JSON, or SARIF 2.1.0."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

from core.version import __version__
from report.findings import Finding, severity_counts

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub code scanning orders alerts by this property (0.0-10.0).
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def to_text(findings: Sequence[Finding], max_evidence: int = 3) -> str:
    counts = severity_counts(findings)
    lines = [
        "Findings: " + ", ".join(f"{n} {sev}" for sev, n in counts.items() if n) if findings else "No findings.",
        "",
    ]
    for f in findings:
        lines.append(f"[{f.severity.upper():<8}] {f.rule_id}  {f.title}")
        tags = f"{f.masvs}" + (f", {f.cwe}" if f.cwe else "")
        lines.append(f"           {tags}; {f.occurrences} occurrence(s)")
        for ev in f.evidence[:max_evidence]:
            where = f"{Path(ev.session).name}:{ev.line}"
            lines.append(f"           - {where}  {ev.detail}")
            if ev.app_frame:
                lines.append(f"             at {ev.app_frame}")
        if f.occurrences > max_evidence:
            lines.append(f"           - ... {f.occurrences - max_evidence} more")
        lines.append(f"           Fix: {f.recommendation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def to_json(findings: Sequence[Finding]) -> str:
    return json.dumps(
        {
            "tool": {"name": "frida-suite", "version": __version__},
            "summary": severity_counts(findings),
            "findings": [f.to_dict() for f in findings],
        },
        indent=2,
    )


def to_sarif(findings: Sequence[Finding]) -> str:
    """SARIF 2.1.0: one rule per rule_id, one result per finding, locations point at JSONL lines."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in rules:
            tags = ["security", f.category, f.masvs] + ([f.cwe] if f.cwe else [])
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", ""),
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.recommendation},
                "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[f.severity]},
            }
        locations = []
        for ev in f.evidence[:20]:
            locations.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": Path(ev.session).as_posix()},
                    "region": {"startLine": ev.line},
                },
                "message": {"text": ev.detail + (f" (at {ev.app_frame})" if ev.app_frame else "")},
            })
        results.append({
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.description}"},
            "locations": locations[:1],
            "relatedLocations": [dict(loc, id=i) for i, loc in enumerate(locations[1:], start=1)],
            "properties": {"severity": f.severity, "occurrences": f.occurrences, "masvs": f.masvs},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "frida-suite",
                "version": __version__,
                "informationUri": "https://mas.owasp.org/MASVS/",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


FORMATTERS = {"text": to_text, "json": to_json, "sarif": to_sarif}
