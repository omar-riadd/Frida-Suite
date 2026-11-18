"""Report generator for parsing session logs and rendering Markdown summaries (T-011)."""

from collections import Counter
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
from jinja2 import Environment, FileSystemLoader, select_autoescape


class ReportError(Exception):
    """Raised when parsing or generating session reports fails."""
    pass


def get_templates_dir() -> Path:
    """Return path to report jinja2 templates directory."""
    return Path(__file__).resolve().parent / "templates"


def parse_session_log(filepath: str | Path) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Parse session .jsonl log file and extract session metadata and event list."""
    path = Path(filepath)
    if not path.is_file():
        raise ReportError(f"Session log file not found: {filepath}")

    metadata: Dict[str, Any] = {
        "package": "unknown",
        "session_id": "unknown",
        "mode": "unknown",
        "framework": "unknown",
        "device_id": "unknown",
        "tool_version": "unknown",
        "frida_version": "unknown",
        "start_time": None,
        "end_time": None,
        "end_reason": None,
        "events_written": None,
    }

    # Best-effort infer package from filename if matches <package>_<YYYYMMDD-HHMMSS>.jsonl
    match = re.match(r"^([a-zA-Z0-9._]+)_\d{8}-\d{6}\.jsonl$", path.name)
    if match:
        metadata["package"] = match.group(1)

    events: List[Dict[str, Any]] = []

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except Exception as exc:
        raise ReportError(f"Failed to read session log {filepath}: {exc}") from exc

    lines = [line.strip() for line in content.splitlines() if line.strip()]
    if not lines:
        raise ReportError(f"Session log {filepath} is empty.")

    for line_idx, line in enumerate(lines, start=1):
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            # Skip damaged or partial lines gracefully
            continue

        if not isinstance(record, dict):
            continue

        hook = record.get("hook", "")

        if hook == "session.start":
            args = record.get("args", {})
            metadata["package"] = args.get("package", metadata["package"])
            metadata["session_id"] = record.get("session_id", metadata["session_id"])
            metadata["mode"] = args.get("mode", metadata["mode"])
            metadata["framework"] = args.get("framework", metadata["framework"])
            metadata["device_id"] = args.get("device_id", metadata["device_id"])
            metadata["tool_version"] = args.get("tool_version", metadata["tool_version"])
            metadata["frida_version"] = args.get("frida_version", metadata["frida_version"])
            metadata["start_time"] = record.get("timestamp")

        elif hook == "session.end":
            args = record.get("args", {})
            metadata["end_reason"] = args.get("reason")
            metadata["events_written"] = args.get("events_written")
            metadata["end_time"] = record.get("timestamp")
            if metadata["session_id"] == "unknown":
                metadata["session_id"] = record.get("session_id", "unknown")

        events.append(record)

    return metadata, events


def generate_summary_stats(
    events: List[Dict[str, Any]],
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Generate structured summary statistics from parsed event list."""
    non_session_events = [e for e in events if not str(e.get("hook", "")).startswith("session.")]
    total_events = len(non_session_events)

    counts_by_category: Dict[str, int] = {}
    counts_by_hook: Dict[str, int] = {}
    crypto_hooks: Dict[str, int] = {}

    distinct_algos_set = set()
    tamper_check_counts: Counter[Tuple[str, str, str]] = Counter()
    capped_hooks: List[Dict[str, Any]] = []
    tool_notes: List[Dict[str, Any]] = []

    for event in events:
        hook = event.get("hook", "")
        args = event.get("args", {}) if isinstance(event.get("args"), dict) else {}

        if hook.startswith("session."):
            if hook == "session.suppressed":
                capped_hooks.append({
                    "hook": args.get("target_hook"),
                    "limit": args.get("limit"),
                })
            elif hook == "session.note":
                tool_notes.append({
                    "level": args.get("level", "info"),
                    "code": args.get("code", "notice"),
                    "message": args.get("message", ""),
                })
            continue

        # Derived category
        category = hook.split(".")[0] if "." in hook else "unknown"
        counts_by_category[category] = counts_by_category.get(category, 0) + 1
        counts_by_hook[hook] = counts_by_hook.get(hook, 0) + 1

        if category == "crypto":
            crypto_hooks[hook] = crypto_hooks.get(hook, 0) + 1
            # Distinct algorithm tracking: transformation else algorithm
            algo = args.get("transformation") or args.get("algorithm")
            if algo and isinstance(algo, str):
                distinct_algos_set.add(algo)

        elif category == "tamper":
            if hook in ("tamper.root_check", "tamper.debugger_check"):
                technique = str(args.get("technique", "check"))
                tamper_check_counts[(hook, "technique", technique)] += 1
            elif hook == "tamper.emulator_check":
                field = str(args.get("field", "property"))
                tamper_check_counts[(hook, "field", field)] += 1
            elif hook == "tamper.ssl_pinning":
                mechanism = str(args.get("mechanism", "custom"))
                tamper_check_counts[(hook, "mechanism", mechanism)] += 1
            else:
                tamper_check_counts[(hook, "type", "check")] += 1

    tamper_checks: List[Dict[str, Any]] = []
    for (hook_name, key, val), count in tamper_check_counts.items():
        tamper_checks.append({
            "hook": hook_name,
            key: val,
            "count": count,
        })

    distinct_algorithms = sorted(list(distinct_algos_set))
    capped_hooks_names = {c["hook"] for c in capped_hooks if c.get("hook")}

    return {
        "total_events": total_events,
        "counts_by_category": counts_by_category,
        "counts_by_hook": counts_by_hook,
        "crypto_hooks": crypto_hooks,
        "distinct_algorithms": distinct_algorithms,
        "tamper_checks": tamper_checks,
        "capped_hooks": capped_hooks,
        "capped_hooks_names": capped_hooks_names,
        "tool_notes": tool_notes,
    }


def render_report(
    summary: Dict[str, Any],
    metadata: Dict[str, Any],
    templates_dir: Optional[Path] = None,
) -> str:
    """Render markdown session report using Jinja2 template."""
    tmpl_dir = templates_dir or get_templates_dir()
    env = Environment(
        loader=FileSystemLoader(str(tmpl_dir)),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )

    try:
        template = env.get_template("session_report.md.j2")
    except Exception as exc:
        raise ReportError(f"Failed to load template session_report.md.j2 from {tmpl_dir}: {exc}") from exc

    return template.render(summary=summary, metadata=metadata)


def generate_report(
    input_jsonl: str | Path,
    output_md: Optional[str | Path] = None,
) -> str:
    """Read a session log, generate summary stats, and produce a Markdown report."""
    from report.findings import analyze_sessions, severity_counts

    metadata, events = parse_session_log(input_jsonl)
    summary = generate_summary_stats(events, metadata)
    findings = analyze_sessions([input_jsonl])
    summary["findings"] = findings
    summary["finding_counts"] = severity_counts(findings)
    report_content = render_report(summary, metadata)

    if output_md:
        out_path = Path(output_md)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(report_content, encoding="utf-8")
        except Exception as exc:
            raise ReportError(f"Failed to write report output to {output_md}: {exc}") from exc

    return report_content
