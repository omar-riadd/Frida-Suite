"""CLI entry point for frida-suite."""

import shutil
import sys
from typing import Callable, Optional

import click

from core.version import __version__


@click.group()
@click.version_option(version=__version__, prog_name="frida-suite")
def cli():
    """Frida Suite: Android Crypto & Anti-Tamper Detection Toolkit."""
    pass


AUTHORIZED_LAB_PACKAGES = {
    "com.android.insecurebankv2",
    "com.apphacking.fridafunc",
    "org.secuso.privacyfriendlydicer",
    "de.fgerbig.spacepeng",
    "owasp.sat.agoat",
    "com.seventhirtyeight.dvbf",
}


def normalize_package(package: str) -> str:
    """Accept `adb shell pm list packages` output verbatim ("package:com.foo")."""
    package = package.strip()
    if package.startswith("package:"):
        package = package[len("package:"):]
    return package


def verify_authorization(package: str, has_auth_flag: bool) -> None:
    """Ensure target package is an authorized lab target or explicitly confirmed (SCOPE.md)."""
    if has_auth_flag:
        return

    pkg_lower = package.lower()
    if pkg_lower in AUTHORIZED_LAB_PACKAGES:
        return

    if pkg_lower.startswith("com.example.") or pkg_lower.endswith(".test") or "insecurebank" in pkg_lower:
        return

    raise click.ClickException(
        f"Target package '{package}' is not in the recognized lab allow-list. "
        "If you have explicit authorization to test this target, pass '--i-have-authorization'. See SCOPE.md."
    )


def target_options(fn: Callable) -> Callable:
    """Options shared by `attach` and `spawn` (declared once so they cannot drift apart)."""
    decorators = [
        click.argument("package"),
        click.option("--config", "-c", type=click.Path(exists=True, dir_okay=False), help="Path to config YAML file."),
        click.option("--out", "-o", type=click.Path(dir_okay=False), help="Output path for session JSONL log."),
        click.option("--device", "-s", "device_id", help="Device ID to target (see 'frida-suite devices')."),
        click.option(
            "--apk", "apk_path", type=click.Path(exists=True),
            help="Path to APK or decompiled directory for static pinning checks.",
        ),
        click.option(
            "--duration", "-d", type=click.FloatRange(min=0, min_open=True), default=None,
            help="Stop automatically after N seconds (useful for scripted or CI runs).",
        ),
        click.option(
            "--i-have-authorization", is_flag=True, default=False,
            help="Explicit confirmation of authorization for non-lab targets (see SCOPE.md).",
        ),
    ]
    for decorator in reversed(decorators):
        fn = decorator(fn)
    return fn


def _run_session(
    mode: str,
    package: str,
    config: Optional[str],
    out: Optional[str],
    device_id: Optional[str],
    apk_path: Optional[str],
    duration: Optional[float],
    i_have_authorization: bool,
) -> None:
    package = normalize_package(package)
    verify_authorization(package, i_have_authorization)
    from core.config import ConfigError, load_config
    from core.session import Session, SessionError

    try:
        cfg = load_config(config)
        session = Session(
            package=package,
            mode=mode,
            config=cfg,
            output_path=out,
            device_id=device_id,
            apk_path=apk_path,
        )
        session.run(wait_seconds=duration)
    except (ConfigError, SessionError) as err:
        raise click.ClickException(str(err))


@cli.command("attach")
@target_options
def attach_cmd(**kwargs):
    """Attach and start hooking a running application."""
    _run_session("attach", **kwargs)


@cli.command("spawn")
@target_options
def spawn_cmd(**kwargs):
    """Spawn the application under Frida from the start."""
    _run_session("spawn", **kwargs)


@cli.command("report")
@click.argument("session_log", type=click.Path(exists=True, dir_okay=False))
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Write the report to this file.")
@click.option("--format", "-f", "fmt", type=click.Choice(["md", "html"]), default=None,
              help="Report format (default: html when --out ends in .html, else md).")
def report_cmd(session_log: str, out: Optional[str], fmt: Optional[str]):
    """Generate a Markdown or self-contained HTML report from a session log."""
    from pathlib import Path

    from report.generator import ReportError, generate_report

    if fmt is None:
        fmt = "html" if out and out.lower().endswith((".html", ".htm")) else "md"

    try:
        if fmt == "html":
            from report.html_report import render_html

            content = render_html(session_log)
            if out:
                Path(out).parent.mkdir(parents=True, exist_ok=True)
                Path(out).write_text(content, encoding="utf-8")
        else:
            content = generate_report(session_log, out)
    except ReportError as err:
        raise click.ClickException(str(err))
    except Exception as err:
        raise click.ClickException(f"Failed to generate report: {err}")

    if out:
        click.echo(f"Report written to: {out}")
    else:
        click.echo(content)


@cli.command("analyze")
@click.argument("session_logs", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--format", "-f", "fmt", type=click.Choice(["text", "json", "sarif"]), default="text",
              show_default=True, help="Output format. SARIF uploads to GitHub code scanning.")
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Write output to a file instead of stdout.")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info", "never"]),
              default="never", show_default=True,
              help="Exit with code 2 when a finding at or above this severity exists (CI gating).")
def analyze_cmd(session_logs, fmt: str, out: Optional[str], fail_on: str):
    """Rate session logs into MASVS/CWE-mapped findings.

    Pass several sessions of the same app (or a directory of them) to catch keys that
    survive app restarts.
    """
    from pathlib import Path

    from report.findings import analyze_sessions, meets_threshold
    from report.formats import FORMATTERS

    paths = []
    for item in session_logs:
        p = Path(item)
        paths.extend(sorted(p.glob("*.jsonl")) if p.is_dir() else [p])
    if not paths:
        raise click.ClickException("No .jsonl session logs found.")

    try:
        findings = analyze_sessions(paths)
    except OSError as err:
        raise click.ClickException(f"Failed to read session log: {err}")

    rendered = FORMATTERS[fmt](findings)
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(rendered, encoding="utf-8")
        click.echo(f"{len(findings)} finding(s) written to: {out}")
    else:
        click.echo(rendered, nl=False)

    if fail_on != "never" and meets_threshold(findings, fail_on):
        sys.exit(2)


@cli.command("list-hooks")
@click.option("--config", "-c", type=click.Path(dir_okay=False), help="Path to config YAML file.")
def list_hooks_cmd(config: Optional[str]):
    """Show available hooks and their config keys."""
    from core.config import load_config, ConfigError

    try:
        cfg = load_config(config)
    except ConfigError as err:
        raise click.ClickException(str(err))

    hooks = cfg.list_hooks()
    click.echo(f"{'HOOK KEY':<26} {'STATUS':<10} {'DESCRIPTION'}")
    click.echo("-" * 80)
    for h in hooks:
        status = "ENABLED" if h["enabled"] else "DISABLED"
        click.echo(f"{h['key']:<26} {status:<10} {h['description']}")


@cli.command("devices")
def devices_cmd():
    """List devices visible to Frida (use the ID with --device)."""
    from core.session import SessionError, list_devices

    try:
        devices = list_devices()
    except SessionError as err:
        raise click.ClickException(str(err))

    click.echo(f"{'ID':<28} {'TYPE':<8} NAME")
    click.echo("-" * 60)
    for dev in devices:
        click.echo(f"{dev.id:<28} {dev.type:<8} {dev.name}")


@cli.command("doctor")
@click.option("--device", "-s", "device_id", help="Device ID to probe (defaults to the single USB device).")
def doctor_cmd(device_id: Optional[str]):
    """Check the local toolchain and the device's frida-server before a session."""
    ok = True

    def report(passed: bool, label: str, detail: str = "", fatal: bool = True) -> None:
        nonlocal ok
        mark = "OK  " if passed else ("FAIL" if fatal else "WARN")
        click.echo(f"[{mark}] {label}" + (f": {detail}" if detail else ""))
        if not passed and fatal:
            ok = False

    report(sys.version_info >= (3, 11), "Python >= 3.11", sys.version.split()[0])

    try:
        import frida
        report(True, "frida Python bindings", frida.__version__)
    except Exception as exc:  # pragma: no cover - frida is a hard dependency
        report(False, "frida Python bindings", str(exc))
        sys.exit(1)

    from core.hook_loader import _get_java_bridge_code
    has_bridge = bool(_get_java_bridge_code())
    report(has_bridge, "Frida 17 Java bridge (frida-tools)",
           "found" if has_bridge else "missing: Java hooks will not load")

    adb = shutil.which("adb")
    report(adb is not None, "adb on PATH", adb or "not found (needed to push/start frida-server)", fatal=False)

    from core.session import SessionError, select_device
    try:
        device = select_device(device_id)
        report(True, "device selected", f"{device.id} ({device.name}, {device.type})")
    except SessionError as err:
        report(False, "device selected", str(err).splitlines()[0])
        sys.exit(1)

    try:
        params = device.query_system_parameters()
        os_info = params.get("os", {})
        detail = f"{os_info.get('name', '?')} {os_info.get('version', '?')}, arch {params.get('arch', '?')}"
        report(True, "frida-server reachable", detail)
    except Exception as exc:
        report(False, "frida-server reachable", f"{exc} (is frida-server running as root?)")

    try:
        procs = device.enumerate_processes()
        report(len(procs) > 0, "process enumeration", f"{len(procs)} processes visible")
    except Exception as exc:
        report(False, "process enumeration", str(exc))

    click.echo("\nAll checks passed." if ok else "\nSome checks failed; see docs/LAB_SETUP.md.")
    sys.exit(0 if ok else 1)


def main():
    cli()


if __name__ == "__main__":
    main()
