"""Self-contained HTML session report: findings, charts and activity in one offline file.

No JavaScript and no external resources: charts are inline SVG built here, styles are
inline, and a CSP meta tag blocks everything else. Session data is attacker-influenced
(hostnames, paths and class names come from the app), so the template is autoescaped.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.version import __version__
from report.findings import SEVERITIES, Finding, analyze_sessions, severity_counts
from report.generator import generate_summary_stats, get_templates_dir, parse_session_log

CATEGORY_COLORS = {"crypto": "#4cc2ff", "tamper": "#ffb547", "other": "#9aa4b2"}
SEVERITY_COLORS = {
    "critical": "#ff4d6d",
    "high": "#ff7a45",
    "medium": "#ffc53d",
    "low": "#5cdbd3",
    "info": "#8c9bab",
}


def _parse_ts(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def hook_bars(counts_by_hook: Dict[str, int], limit: int = 12) -> List[Dict[str, Any]]:
    """Top hooks as horizontal bar rows (width in percent of the busiest hook)."""
    top = sorted(counts_by_hook.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    peak = max((n for _, n in top), default=1)
    rows = []
    for hook, n in top:
        category = hook.split(".")[0] if hook.split(".")[0] in CATEGORY_COLORS else "other"
        rows.append({
            "hook": hook,
            "count": n,
            "pct": round(100 * n / peak, 1),
            "color": CATEGORY_COLORS[category],
        })
    return rows


def activity_timeline(events: Sequence[Dict[str, Any]], bins: int = 48) -> Optional[Dict[str, Any]]:
    """Events per time bucket, stacked by category, as ready-to-draw SVG rectangles."""
    points = []
    for event in events:
        hook = str(event.get("hook", ""))
        if hook.startswith("session."):
            continue
        ts = _parse_ts(event.get("timestamp"))
        if ts is not None:
            category = hook.split(".")[0] if hook.split(".")[0] in CATEGORY_COLORS else "other"
            points.append((ts, category))
    if len(points) < 2:
        return None

    start = min(p[0] for p in points)
    end = max(p[0] for p in points)
    span = max((end - start).total_seconds(), 1e-3)
    buckets: List[Counter] = [Counter() for _ in range(bins)]
    for ts, category in points:
        idx = min(int((ts - start).total_seconds() / span * bins), bins - 1)
        buckets[idx][category] += 1

    width, height, gap = 720.0, 120.0, 2.0
    bar_w = width / bins - gap
    peak = max(sum(b.values()) for b in buckets) or 1
    rects = []
    for i, bucket in enumerate(buckets):
        y = height
        for category in ("crypto", "tamper", "other"):
            n = bucket.get(category, 0)
            if not n:
                continue
            h = height * n / peak
            y -= h
            rects.append({
                "x": round(i * (bar_w + gap), 2),
                "y": round(y, 2),
                "w": round(bar_w, 2),
                "h": round(h, 2),
                "color": CATEGORY_COLORS[category],
                "title": f"{category}: {n}",
            })
    return {
        "rects": rects,
        "width": width,
        "height": height,
        "peak": peak,
        "duration_s": round(span, 1),
        "start": start.isoformat(timespec="seconds"),
    }


def severity_bar(findings: Sequence[Finding]) -> List[Dict[str, Any]]:
    counts = severity_counts(findings)
    total = sum(counts.values()) or 1
    return [
        {"severity": s, "count": counts[s], "pct": round(100 * counts[s] / total, 2), "color": SEVERITY_COLORS[s]}
        for s in SEVERITIES
        if counts[s]
    ]


def build_context(session_log: str | Path) -> Dict[str, Any]:
    metadata, events = parse_session_log(session_log)
    summary = generate_summary_stats(events, metadata)
    findings = analyze_sessions([session_log])
    counts = severity_counts(findings)
    worst = next((s for s in SEVERITIES if counts[s] and s != "info"), None)

    algorithms: Dict[str, int] = defaultdict(int)
    for event in events:
        args = event.get("args") if isinstance(event.get("args"), dict) else {}
        if str(event.get("hook", "")).startswith("crypto."):
            algo = args.get("transformation") or args.get("algorithm")
            if isinstance(algo, str) and algo:
                algorithms[algo] += 1

    return {
        "metadata": metadata,
        "summary": summary,
        "findings": findings,
        "counts": counts,
        "worst": worst,
        "severity_bar": severity_bar(findings),
        "severity_colors": SEVERITY_COLORS,
        "category_colors": CATEGORY_COLORS,
        "hook_bars": hook_bars(summary["counts_by_hook"]),
        "timeline": activity_timeline(events),
        "algorithms": sorted(algorithms.items(), key=lambda kv: (-kv[1], kv[0])),
        "source_name": Path(session_log).name,
        "tool_version": __version__,
        "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
    }


def render_html(session_log: str | Path, templates_dir: Optional[Path] = None) -> str:
    env = Environment(
        loader=FileSystemLoader(str(templates_dir or get_templates_dir())),
        autoescape=select_autoescape(["html", "j2"], default=True),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    return env.get_template("session_report.html.j2").render(**build_context(session_log))
