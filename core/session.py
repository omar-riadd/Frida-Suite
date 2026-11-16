"""Session manager and Frida lifecycle orchestrator for frida-suite."""

import os
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import frida
from core.config import Config, load_config
from core.console_reporter import ConsoleReporter
from core.framework_detect import (
    detect_framework,
    detect_framework_from_modules,
    FRAMEWORK_DALVIK,
    FRAMEWORK_UNKNOWN,
)
from core.hook_loader import load_enabled_hook_scripts
from core.logger import JSONLLogger


class SessionError(Exception):
    """Raised when device selection or Frida session fails."""
    pass


def get_default_session_path(package: str) -> Path:
    """Generate default session log path in sessions/ directory."""
    timestamp_str = datetime.now().strftime("%Y%m%d-%H%M%S")
    return Path("sessions") / f"{package}_{timestamp_str}.jsonl"


def list_devices() -> List[Any]:
    """Wrap frida.enumerate_devices() returning available devices."""
    try:
        return frida.enumerate_devices()
    except Exception as exc:
        raise SessionError(f"Failed to enumerate devices: {exc}") from exc


def select_device(device_id: Optional[str] = None) -> Any:
    """Select target Frida device or prompt if ambiguous."""
    devices = list_devices()

    if device_id:
        # Search by exact ID or name
        for dev in devices:
            if dev.id == device_id or dev.name == device_id:
                return dev
        try:
            return frida.get_device(device_id)
        except Exception as exc:
            raise SessionError(f"Device '{device_id}' not found: {exc}") from exc

    # Filter candidates: prioritize USB devices (physical or emulator) over Frida internal stubs
    usb_devices = [d for d in devices if d.type == "usb"]
    if len(usb_devices) == 1:
        return usb_devices[0]
    elif len(usb_devices) > 1:
        candidates = usb_devices
    else:
        non_local = [d for d in devices if d.type in ("usb", "remote")]
        candidates = non_local if non_local else devices

    if not candidates:
        raise SessionError("No devices found. Ensure device is connected and frida-server is running.")

    if len(candidates) == 1:
        return candidates[0]

    # Multiple devices available without --device specified: do not guess
    device_lines = [f"  - {d.id} ({d.name}, type: {d.type})" for d in candidates]
    msg = (
        "Multiple devices connected. Please specify target with --device / -s <id>:\n"
        + "\n".join(device_lines)
    )
    raise SessionError(msg)


class Session:
    """Manages attachment/spawning, script loading, and logging for a target app."""

    def __init__(
        self,
        package: str,
        mode: str = "attach",
        config: Optional[Config] = None,
        output_path: Optional[str | Path] = None,
        device_id: Optional[str] = None,
        apk_path: Optional[str | Path] = None,
    ):
        self.package = package
        self.mode = mode.lower()
        if self.mode not in ("attach", "spawn"):
            raise SessionError(f"Invalid mode '{mode}'. Expected 'attach' or 'spawn'.")

        self.config = config or load_config()
        self.output_path = Path(output_path) if output_path else get_default_session_path(package)
        self.device_id = device_id
        self.apk_path = Path(apk_path) if apk_path else None
        self.logger = JSONLLogger(filepath=self.output_path, limits=self.config.limits)
        self.reporter = ConsoleReporter(summary_interval=20, enabled=True)
        self.device: Optional[Any] = None
        self.frida_session: Optional[Any] = None
        self.scripts: List[Any] = []
        self._interrupted: bool = False
        self._stop_event = threading.Event()
        self._original_sigint = None

    def on_message(self, message: Dict[str, Any], data: Any) -> None:
        """Handle messages dispatched from injected Frida JavaScript scripts."""
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, dict):
                logged = self.logger.log_event(payload)
                if logged:
                    self.reporter.on_event(logged)
            elif isinstance(payload, str):
                logged = self.logger.log_event({"hook": "script.message", "args": {"message": payload}})
                if logged:
                    self.reporter.on_event(logged)
        elif message.get("type") == "error":
            description = message.get("description", str(message))
            stack = message.get("stack")
            event: Dict[str, Any] = {
                "hook": "session.note",
                "args": {
                    "level": "warning",
                    "code": "script_error",
                    "message": description,
                },
            }
            if stack:
                event["stack_trace"] = stack.splitlines()
            logged = self.logger.log_event(event)
            if logged:
                self.reporter.on_event(logged)

    def _setup_signal_handler(self) -> None:
        """Register clean SIGINT handler for Ctrl+C."""
        def sigint_handler(signum, frame):
            self._interrupted = True
            print("\nInterrupt received (Ctrl+C). Terminating session...")
            self.stop(reason="interrupted")
            self._stop_event.set()

        try:
            self._original_sigint = signal.signal(signal.SIGINT, sigint_handler)
        except (ValueError, AttributeError):
            # When running outside main thread, signal registration may not be permitted
            pass

    def _restore_signal_handler(self) -> None:
        """Restore previous signal handler."""
        if self._original_sigint is not None:
            try:
                signal.signal(signal.SIGINT, self._original_sigint)
            except (ValueError, AttributeError):
                pass

    def start(self, framework: Optional[str] = None) -> None:
        """Connect to device, attach or spawn package, detect framework, and begin logging."""
        self.device = select_device(self.device_id)
        spawned_pid: Optional[int] = None

        try:
            if self.mode == "attach":
                try:
                    self.frida_session = self.device.attach(self.package)
                except frida.ProcessNotFoundError:
                    target_pid = None
                    try:
                        for app in self.device.enumerate_applications():
                            if getattr(app, "identifier", None) == self.package and getattr(app, "pid", 0) > 0:
                                target_pid = app.pid
                                break
                    except Exception:
                        pass
                    if target_pid is not None:
                        self.frida_session = self.device.attach(target_pid)
                    else:
                        raise
            elif self.mode == "spawn":
                spawned_pid = self.device.spawn([self.package])
                self.frida_session = self.device.attach(spawned_pid)
        except frida.ProcessNotFoundError as exc:
            self.logger.log_session_start(
                package=self.package,
                device_id=self.device.id,
                mode=self.mode,
                framework="unknown",
                tool_version="0.1.0",
                frida_version=getattr(frida, "__version__", "unknown"),
                log_raw_keys=self.config.security.log_raw_keys,
                enabled_hooks=self.config.get_enabled_hooks(),
            )
            self.logger.log_session_end(reason="target_exited")
            raise SessionError(
                f"Target package '{self.package}' is not running. Use 'frida-suite spawn {self.package}' to launch it."
            ) from exc
        except frida.ServerNotRunningError as exc:
            self.logger.log_session_start(
                package=self.package,
                device_id=self.device.id,
                mode=self.mode,
                framework="unknown",
                tool_version="0.1.0",
                frida_version=getattr(frida, "__version__", "unknown"),
                log_raw_keys=self.config.security.log_raw_keys,
                enabled_hooks=self.config.get_enabled_hooks(),
            )
            self.logger.log_session_end(reason="target_exited")
            raise SessionError(
                f"frida-server is not running on device '{self.device.id}'. Start frida-server with root privileges."
            ) from exc
        except Exception as exc:
            self.logger.log_session_start(
                package=self.package,
                device_id=self.device.id,
                mode=self.mode,
                framework="unknown",
                tool_version="0.1.0",
                frida_version=getattr(frida, "__version__", "unknown"),
                log_raw_keys=self.config.security.log_raw_keys,
                enabled_hooks=self.config.get_enabled_hooks(),
            )
            self.logger.log_session_end(reason="target_exited")
            raise SessionError(f"Failed to {self.mode} target '{self.package}': {exc}") from exc

        # Pre-flight framework detection (T-004a)
        detected_framework = framework or detect_framework(self.frida_session)
        if detected_framework == FRAMEWORK_UNKNOWN and not hasattr(self.frida_session, "enumerate_modules"):
            try:
                probe = self.frida_session.create_script(
                    "rpc.exports = { listModules: function () { return Process.enumerateModules().map(function (m) { return m.name; }); } };"
                )
                probe.load()
                mod_names = probe.exports_sync.list_modules()
                probe.unload()
                detected_framework = detect_framework_from_modules(mod_names)
            except Exception:
                pass

        # Log session.start event with detected framework as first record
        start_rec = self.logger.log_session_start(
            package=self.package,
            device_id=self.device.id,
            mode=self.mode,
            framework=detected_framework,
            tool_version="0.1.0",
            frida_version=getattr(frida, "__version__", "unknown"),
            log_raw_keys=self.config.security.log_raw_keys,
            enabled_hooks=self.config.get_enabled_hooks(),
        )
        self.reporter.on_event(start_rec)

        # Static SSL Pinning check if APK or decompiled target is provided (T-010)
        if self.apk_path and self.config.is_hook_enabled("antitamper", "ssl_pinning"):
            from core.static_analysis import run_static_ssl_pinning_check
            static_rec = run_static_ssl_pinning_check(
                target=self.apk_path,
                session_id=self.logger.session_id,
                logger=self.logger,
            )
            if static_rec:
                self.reporter.on_event(static_rec)

        # Non-Dalvik framework warning and tool notice (PCR-010)
        if detected_framework not in (FRAMEWORK_DALVIK, FRAMEWORK_UNKNOWN):
            warning_msg = (
                f"Non-Dalvik framework detected ({detected_framework}); Java-based hooks will not fire."
            )
            print(f"[!] Warning: {warning_msg}")
            note_rec = self.logger.log_event({
                "hook": "session.note",
                "args": {
                    "level": "warning",
                    "code": "non_dalvik_framework",
                    "message": warning_msg,
                },
            })
            if note_rec:
                self.reporter.on_event(note_rec)

        # Inject enabled hook scripts into target process (T-005)
        for script_name, source in load_enabled_hook_scripts(self.config):
            try:
                script = self.frida_session.create_script(source)
                script.on("message", self.on_message)
                script.load()
                self.scripts.append(script)
            except Exception as exc:
                self.logger.log_event({
                    "hook": "session.note",
                    "args": {
                        "level": "warning",
                        "code": "hook_load_error",
                        "message": f"Failed to inject {script_name}: {exc}",
                    },
                })

        # Resume spawned process after all scripts are loaded so startup hooks fire
        if spawned_pid is not None:
            try:
                self.device.resume(spawned_pid)
            except Exception as exc:
                raise SessionError(f"Failed to resume spawned target '{self.package}': {exc}") from exc

        self._setup_signal_handler()

    def run(self, wait_seconds: Optional[float] = None) -> None:
        """Start the session and block until interrupted or stopped."""
        self.start()
        print(f"Session active on {self.package} [{self.mode}]. Logging to: {self.output_path}")
        print("Press Ctrl+C to stop.")

        try:
            if wait_seconds:
                self._stop_event.wait(timeout=wait_seconds)
                self.stop(reason="normal")
            else:
                while not self._stop_event.is_set():
                    time.sleep(0.5)
        except KeyboardInterrupt:
            self.stop(reason="interrupted")
        finally:
            self._restore_signal_handler()

    def stop(self, reason: str = "normal") -> None:
        """Cleanly detach session, close scripts, and finalize log file."""
        for script in self.scripts:
            try:
                script.unload()
            except Exception:
                pass
        self.scripts.clear()

        if self.frida_session:
            try:
                self.frida_session.detach()
            except Exception:
                pass
            self.frida_session = None

        if not self.logger.is_closed:
            end_rec = self.logger.log_session_end(reason=reason)
            self.reporter.on_event(end_rec)
            self.reporter.print_final_summary(output_path=str(self.output_path))

        self._stop_event.set()
