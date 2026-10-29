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
def attach_cmd(package: str, config: Optional[str], out: Optional[str], device_id: Optional[str]):
    """Attach and start hooking a running application."""
    click.echo(f"attach {package}: not implemented")


@cli.command("spawn")
@click.argument("package")
@click.option("--config", "-c", type=click.Path(exists=True, dir_okay=False), help="Path to config YAML file.")
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Output path for session JSONL log.")
@click.option("--device", "-s", "device_id", help="Device ID to target.")
def spawn_cmd(package: str, config: Optional[str], out: Optional[str], device_id: Optional[str]):
    """Spawn the application under Frida from the start."""
    click.echo(f"spawn {package}: not implemented")


@cli.command("report")
@click.argument("session_log", type=click.Path(exists=True, dir_okay=False))
@click.option("--out", "-o", type=click.Path(dir_okay=False), help="Output path for report markdown file.")
def report_cmd(session_log: str, out: Optional[str]):
    """Generate Markdown summary from a session JSONL log."""
    click.echo(f"report {session_log}: not implemented")


@cli.command("list-hooks")
def list_hooks_cmd():
    """Show available hooks and their config keys."""
    click.echo("list-hooks: not implemented")


def main():
    cli()


if __name__ == "__main__":
    main()
