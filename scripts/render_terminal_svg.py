"""Render real `frida-suite analyze` output as a terminal-style SVG for the README.

    python scripts/render_terminal_svg.py sessions/com.android.insecurebankv2_*.jsonl

Writes docs/images/analyze-terminal.svg. The text is produced by the same formatter the
CLI uses, so the picture always matches what the tool prints.
"""

import glob
import sys
from html import escape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from report.findings import analyze_sessions  # noqa: E402
from report.formats import to_text  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "images" / "analyze-terminal.svg"

SEVERITY_COLORS = {
    "CRITICAL": "#ff4d6d", "HIGH": "#ff7a45", "MEDIUM": "#ffc53d", "LOW": "#5cdbd3", "INFO": "#8c9bab",
}
LINE_H = 21
CHAR_W = 8.45
PAD_X = 24
TOP = 64


def colorize(line: str) -> str:
    """Return SVG <tspan> markup for one output line."""
    text = escape(line)
    stripped = line.strip()
    if stripped.startswith("[") and "]" in stripped:
        tag = stripped[1:stripped.index("]")].strip()
        color = SEVERITY_COLORS.get(tag)
        if color:
            head, _, rest = text.partition("]")
            rule, _, title = rest.strip().partition("  ")
            return (f'<tspan fill="{color}" font-weight="700">{head}]</tspan> '
                    f'<tspan fill="#8b98a8">{rule}</tspan>  <tspan fill="#e6edf3" font-weight="600">{title}</tspan>')
    if stripped.startswith("at "):
        return f'<tspan fill="#4cc2ff">{text}</tspan>'
    if stripped.startswith("Fix:"):
        return f'<tspan fill="#7ee787">{text}</tspan>'
    if stripped.startswith("Findings:"):
        return f'<tspan fill="#e6edf3" font-weight="700">{text}</tspan>'
    return f'<tspan fill="#9fb0c3">{text}</tspan>'


def main() -> int:
    patterns = sys.argv[1:] or ["sessions/com.android.insecurebankv2_*.jsonl"]
    paths = sorted({p for pattern in patterns for p in glob.glob(str(ROOT / pattern) if not Path(pattern).is_absolute() else pattern)})
    if not paths:
        raise SystemExit("no session files matched")
    findings = analyze_sessions(paths)
    body = to_text(findings, max_evidence=1).rstrip("\n").splitlines()
    command = "$ frida-suite analyze " + " ".join(patterns)
    lines = [command, ""] + body

    width = int(PAD_X * 2 + CHAR_W * max(len(l) for l in lines)) + 8
    height = TOP + LINE_H * len(lines) + 24
    rows = []
    for i, line in enumerate(lines):
        y = TOP + i * LINE_H
        if i == 0:
            content = f'<tspan fill="#7ee787">$</tspan><tspan fill="#e6edf3"> {escape(line[2:])}</tspan>'
        else:
            content = colorize(line)
        rows.append(f'<text x="{PAD_X}" y="{y}" xml:space="preserve">{content}</text>')

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="frida-suite analyze output">
  <rect width="{width}" height="{height}" rx="12" fill="#0b0f14" stroke="#243041"/>
  <rect width="{width}" height="36" rx="12" fill="#121821"/>
  <rect y="24" width="{width}" height="12" fill="#121821"/>
  <circle cx="22" cy="18" r="6" fill="#ff5f57"/><circle cx="42" cy="18" r="6" fill="#febc2e"/><circle cx="62" cy="18" r="6" fill="#28c840"/>
  <text x="{width / 2}" y="23" text-anchor="middle" fill="#8b98a8" font-family="'Segoe UI', system-ui, sans-serif" font-size="13">frida-suite</text>
  <g font-family="ui-monospace, 'Cascadia Code', Consolas, Menlo, monospace" font-size="14">
    {chr(10).join('    ' + r for r in rows).strip()}
  </g>
</svg>
"""
    OUT.write_text(svg, encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(lines)} lines, {len(findings)} findings)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
