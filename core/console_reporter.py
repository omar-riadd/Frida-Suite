"""Live console summary and progress reporter for frida-suite."""

from typing import Any, Dict, Optional
import click


class ConsoleReporter:
    """Formats live events to the console and generates session summaries."""

    def __init__(self, summary_interval: int = 20, enabled: bool = True):
        self.summary_interval = summary_interval
        self.enabled = enabled
        self.total_events: int = 0
        self.category_counts: Dict[str, int] = {}
        self.hook_counts: Dict[str, int] = {}

    def format_event_line(self, event: Dict[str, Any]) -> str:
        """Format an event dictionary into a clean, human-readable terminal line."""
        hook = event.get("hook", "unknown")
        category = hook.split(".")[0] if "." in hook else "other"
        args = event.get("args") or {}
        cls = event.get("class", "")
        method = event.get("method", "")

        cat_badge = f"[{category}]"

        details = ""
        if hook == "session.start":
            pkg = args.get("package", "unknown")
            dev = args.get("device_id", "unknown")
            mode = args.get("mode", "attach")
            details = f"Started ({mode}) on {pkg} @ {dev}"
        elif hook == "session.end":
            reason = args.get("reason", "normal")
            count = args.get("events_written", self.total_events)
            details = f"Ended ({reason}): {count} event(s) recorded"
        elif hook == "session.suppressed":
            target = args.get("target_hook", "unknown")
            limit = args.get("limit", 0)
            details = f"Capped {target} at {limit} events"
        elif hook == "session.note":
            lvl = args.get("level", "info").upper()
            msg = args.get("message", "")
            details = f"[{lvl}] {msg}"
        elif hook == "crypto.native_evp_update":
            func = args.get("function") or method or "EVP_Update"
            lib = args.get("library") or cls or "native"
            length = args.get("len", 0)
            details = f"Native {lib}:{func} ({length} bytes)"
        elif hook.startswith("crypto."):
            op = hook.split(".", 1)[1]
            trans = args.get("transformation") or args.get("algorithm") or ""
            opmode = args.get("opmode", "")
            out_len = args.get("output_len")
            in_len = args.get("input_len")

            parts = []
            if "cipher" in op:
                parts.append("Cipher")
            elif "mac" in op:
                parts.append("Mac")
            elif "digest" in op:
                parts.append("MessageDigest")
            elif "keygen" in op:
                parts.append("KeyGenerator")
            else:
                parts.append(op)

            if method:
                parts.append(method)
            elif "_" in op:
                parts.append(op.split("_", 1)[1])

            call_str = ".".join(parts)
            desc_parts = [call_str]
            if opmode:
                desc_parts.append(opmode)
            if trans:
                desc_parts.append(trans)
            if in_len is not None:
                desc_parts.append(f"({in_len} bytes in)")
            if out_len is not None:
                desc_parts.append(f"({out_len} bytes out)")
            details = " ".join(desc_parts)

        elif hook.startswith("tamper."):
            tech = args.get("technique") or args.get("mechanism") or ""
            target = args.get("path") or args.get("command") or args.get("hostname") or args.get("field") or ""
            if tech and target:
                details = f"{hook} ({tech}) {target}"
            elif tech:
                details = f"{hook} ({tech})"
            elif target:
                details = f"{hook} {target}"
            else:
                details = hook

        else:
            if cls and method:
                details = f"{cls}.{method}"
            else:
                details = hook
            if event.get("result_summary"):
                details += f" -> {event['result_summary']}"

        return f"{cat_badge:<10} {details}"

    def on_event(self, event: Dict[str, Any]) -> None:
        """Process event, emit live terminal line, and periodically emit tallies."""
        if not self.enabled:
            return

        hook = event.get("hook", "unknown")
        category = hook.split(".")[0] if "." in hook else "other"

        # Update tallies for non-session events
        if not hook.startswith("session."):
            self.total_events += 1
            self.category_counts[category] = self.category_counts.get(category, 0) + 1
            self.hook_counts[hook] = self.hook_counts.get(hook, 0) + 1

        line = self.format_event_line(event)
        click.echo(line)

        # Trigger periodic summary line every N non-session events
        if not hook.startswith("session.") and self.summary_interval > 0:
            if self.total_events % self.summary_interval == 0:
                self.print_periodic_summary()

    def print_periodic_summary(self) -> None:
        """Emit one-line summary tally across categories."""
        cat_summary = ", ".join(f"{cat}: {cnt}" for cat, cnt in sorted(self.category_counts.items()))
        click.echo(f"--- [Progress: {self.total_events} events] ({cat_summary}) ---")

    def print_final_summary(self, output_path: Optional[str] = None) -> None:
        """Emit formatted final session summary."""
        if not self.enabled:
            return

        click.echo("\n" + "=" * 60)
        click.echo("SESSION SUMMARY")
        click.echo("=" * 60)
        if output_path:
            click.echo(f"Log file: {output_path}")
        click.echo(f"Total events recorded: {self.total_events}")

        if not self.category_counts:
            click.echo("No application hook events observed.")
        else:
            for cat, count in sorted(self.category_counts.items()):
                click.echo(f"\n[{cat}] total: {count}")
                hooks_in_cat = {h: c for h, c in self.hook_counts.items() if h.startswith(f"{cat}.")}
                for h, c in sorted(hooks_in_cat.items()):
                    click.echo(f"  - {h}: {c}")

        click.echo("=" * 60 + "\n")
