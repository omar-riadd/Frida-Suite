"""CLI entry point for frida-suite."""

from typing import Optional
import click


@click.group()
@click.version_option(package_name="frida-suite")
def cli():
    """Frida Suite: Android Crypto & Anti-Tamper Detection Toolkit."""
    pass


@cli.command("attach")
@click.argument("package")
@click.option("--config", "-c", type=click.Path(exists=True, dir_okay=False), help="Path to config YAML file.")
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Output path for session JSONL log.")
@click.option("--device", "-s", "device_id", help="Device ID to target.")
@click.option("--apk", "apk_path", type=click.Path(exists=True), help="Path to APK or decompiled directory for static pinning checks.")
def attach_cmd(package: str, config: Optional[str], out: Optional[str], device_id: Optional[str], apk_path: Optional[str]):
    """Attach and start hooking a running application."""
    from core.config import load_config, ConfigError
    from core.session import Session, SessionError

    try:
        cfg = load_config(config)
        session = Session(
            package=package,
            mode="attach",
            config=cfg,
            output_path=out,
            device_id=device_id,
            apk_path=apk_path,
        )
        session.run()
    except (ConfigError, SessionError) as err:
        raise click.ClickException(str(err))


@cli.command("spawn")
@click.argument("package")
@click.option("--config", "-c", type=click.Path(exists=True, dir_okay=False), help="Path to config YAML file.")
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Output path for session JSONL log.")
@click.option("--device", "-s", "device_id", help="Device ID to target.")
@click.option("--apk", "apk_path", type=click.Path(exists=True), help="Path to APK or decompiled directory for static pinning checks.")
def spawn_cmd(package: str, config: Optional[str], out: Optional[str], device_id: Optional[str], apk_path: Optional[str]):
    """Spawn the application under Frida from the start."""
    from core.config import load_config, ConfigError
    from core.session import Session, SessionError

    try:
        cfg = load_config(config)
        session = Session(
            package=package,
            mode="spawn",
            config=cfg,
            output_path=out,
            device_id=device_id,
            apk_path=apk_path,
        )
        session.run()
    except (ConfigError, SessionError) as err:
        raise click.ClickException(str(err))


@cli.command("report")
@click.argument("session_log", type=click.Path(exists=True, dir_okay=False))
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Output path for report markdown file.")
def report_cmd(session_log: str, out: Optional[str]):
    """Generate Markdown summary from a session JSONL log."""
    from report.generator import generate_report, ReportError

    try:
        report_md = generate_report(session_log, out)
        if out:
            click.echo(f"Report written to: {out}")
        else:
            click.echo(report_md)
    except ReportError as err:
        raise click.ClickException(str(err))
    except Exception as err:
        raise click.ClickException(f"Failed to generate report: {err}")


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


def main():
    cli()


if __name__ == "__main__":
    main()
