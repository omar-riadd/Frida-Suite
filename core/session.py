"""Session manager and Frida lifecycle orchestrator for frida-suite."""

import logging
import re
import signal
import threading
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
from core.version import __version__

log = logging.getLogger(__name__)

# frida "detached" reasons that mean the target is gone (vs. us detaching on purpose).
_TARGET_GONE_REASONS = {
    "process-terminated",
    "process-replaced",
    "connection-terminated",
    "device-lost",
    "server-terminated",
}


class SessionError(Exception):
    """Raised when device selection or Frida session fails."""
    pass


_PSEUDO_DEVICE_IDS = {"local", "socket", "barebone"}

_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


def get_default_session_path(package: str) -> Path:
    """Generate default session log path in sessions/ directory.

    The package string is user input, so anything outside [A-Za-z0-9._-] is replaced.
    A value like "package:com.foo" once produced a file name that Windows cannot check out.
    """
    timestamp_str = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_name = _UNSAFE_FILENAME_CHARS.sub("_", package).strip("._") or "session"
    return Path("sessions") / f"{safe_name}_{timestamp_str}.jsonl"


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
        # Frida always exposes built-in pseudo-devices ("local", "socket", "barebone");
        # they are never picked automatically. Pass --device socket for an adb-forwarded
        # frida-server.
        candidates = [d for d in devices if d.type == "remote" and d.id not in _PSEUDO_DEVICE_IDS]

    if not candidates:
        raise SessionError(
            "No Android device found. Connect a device or start an emulator, make sure "
            "frida-server is running on it, then check with 'frida-suite devices'."
        )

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
        self._stop_lock = threading.Lock()
        self._stopped: bool = False
        self._end_reason: str = "normal"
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

    def _find_running_pid(self) -> Optional[int]:
        """Look up the PID of a running app by identifier (attach-by-name fails for some apps)."""
        try:
            for app in self.device.enumerate_applications():
                if getattr(app, "identifier", None) == self.package and getattr(app, "pid", 0) > 0:
                    return app.pid
        except Exception as exc:
            log.debug("enumerate_applications failed: %s", exc)
        return None

    def _log_session_start(self, framework: str) -> Dict[str, Any]:
        return self.logger.log_session_start(
            package=self.package,
            device_id=self.device.id if self.device is not None else None,
            mode=self.mode,
            framework=framework,
            tool_version=__version__,
            frida_version=getattr(frida, "__version__", "unknown"),
            log_raw_keys=self.config.security.log_raw_keys,
            enabled_hooks=self.config.get_enabled_hooks(),
        )

    def _log_failed_start(self) -> None:
        """Write a minimal start/end pair so a failed run still leaves a valid, parseable log."""
        self._log_session_start("unknown")
        self.logger.log_session_end(reason="target_exited")

    def _on_detached(self, reason: Any, *_crash: Any) -> None:
        """Frida callback (runs on a Frida thread) when the session is detached."""
        reason_str = str(reason)
        if reason_str in _TARGET_GONE_REASONS:
            self._end_reason = "target_exited"
            print(f"\n[!] Target detached ({reason_str}). Finalizing session...")
        self._stop_event.set()

    def _setup_signal_handler(self) -> None:
        """Register a Ctrl+C handler that only *requests* a stop.

        The actual teardown happens on the main loop in run(); doing Frida detach work
        inside a signal handler can re-enter stop() while it is already running.
        """
        def sigint_handler(signum, frame):
            if self._stop_event.is_set():
                return
            self._interrupted = True
            self._end_reason = "interrupted"
            print("\nInterrupt received (Ctrl+C). Terminating session...")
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
                    target_pid = self._find_running_pid()
                    if target_pid is None:
                        raise
                    self.frida_session = self.device.attach(target_pid)
            elif self.mode == "spawn":
                spawned_pid = self.device.spawn([self.package])
                self.frida_session = self.device.attach(spawned_pid)
        except Exception as exc:
            # A spawned process that we failed to attach to stays suspended forever; kill it.
            if spawned_pid is not None:
                try:
                    self.device.kill(spawned_pid)
                except Exception as kill_exc:
                    log.debug("could not kill suspended pid %s: %s", spawned_pid, kill_exc)
            self._log_failed_start()
            if isinstance(exc, frida.ProcessNotFoundError):
                raise SessionError(
                    f"Target package '{self.package}' is not running. "
                    f"Use 'frida-suite spawn {self.package}' to launch it."
                ) from exc
            if isinstance(exc, frida.ServerNotRunningError):
                raise SessionError(
                    f"frida-server is not running on device '{self.device.id}'. "
                    "Start frida-server with root privileges (see 'frida-suite doctor')."
                ) from exc
            raise SessionError(f"Failed to {self.mode} target '{self.package}': {exc}") from exc

        # End the session on its own when the target dies or the device goes away,
        # instead of waiting forever for a Ctrl+C that the user has no reason to press.
        try:
            self.frida_session.on("detached", self._on_detached)
        except Exception as exc:
            log.debug("could not register detached handler: %s", exc)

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
            except Exception as exc:
                log.debug("module probe for framework detection failed: %s", exc)

        # Log session.start event with detected framework as first record
        start_rec = self._log_session_start(detected_framework)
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
                note = self.logger.log_event({
                    "hook": "session.note",
                    "args": {
                        "level": "warning",
                        "code": "hook_load_error",
                        "message": f"Failed to inject {script_name}: {exc}",
                    },
                })
                if note:
                    self.reporter.on_event(note)

        # Resume spawned process after all scripts are loaded so startup hooks fire
        if spawned_pid is not None:
            try:
                self.device.resume(spawned_pid)
            except Exception as exc:
                raise SessionError(f"Failed to resume spawned target '{self.package}': {exc}") from exc

        self._setup_signal_handler()

    def run(self, wait_seconds: Optional[float] = None) -> None:
        """Start the session and block until interrupted, the target exits, or the timeout ends."""
        self.start()
        print(f"Session active on {self.package} [{self.mode}]. Logging to: {self.output_path}")
        print("Press Ctrl+C to stop.")

        try:
            # Short waits keep the main thread responsive to signals on every platform.
            remaining = wait_seconds or None
            while not self._stop_event.is_set():
                step = 0.25 if remaining is None else min(0.25, remaining)
                self._stop_event.wait(timeout=step)
                if remaining is not None:
                    remaining -= step
                    if remaining <= 0:
                        break
        except KeyboardInterrupt:
            self._end_reason = "interrupted"
        finally:
            self.stop(reason=self._end_reason)
            self._restore_signal_handler()

    def stop(self, reason: str = "normal") -> None:
        """Cleanly unload scripts, detach, and finalize the log. Safe to call more than once."""
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True

            for script in self.scripts:
                try:
                    script.unload()
                except Exception as exc:
                    log.debug("script unload failed (target may be gone): %s", exc)
            self.scripts.clear()

            if self.frida_session:
                try:
                    self.frida_session.detach()
                except Exception as exc:
                    log.debug("detach failed (target may be gone): %s", exc)
                self.frida_session = None

            if not self.logger.is_closed:
                end_rec = self.logger.log_session_end(reason=reason)
                self.reporter.on_event(end_rec)
                self.reporter.print_final_summary(output_path=str(self.output_path))

            self._stop_event.set()
