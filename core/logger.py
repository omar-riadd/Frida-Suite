"""JSONL Logger for frida-suite sessions."""

import json
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from core.config import LimitsConfig


def format_iso8601_now() -> str:
    """Return current UTC time in ISO 8601 format with millisecond precision and offset."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def normalize_timestamp(ts: Optional[str]) -> str:
    """Ensure timestamp conforms to ISO 8601 UTC with offset (PCR-006)."""
    if not ts:
        return format_iso8601_now()
    if ts.endswith("Z"):
        return ts[:-1] + "+00:00"
    return ts


# Flush to disk at least this often (seconds) or every N records, whichever comes first.
# Per-line flushing blocked Frida's message thread on hot hooks; this keeps the log
# near-real-time for `tail -f` while cutting syscalls by ~2 orders of magnitude.
FLUSH_INTERVAL_S = 0.5
FLUSH_EVERY_N = 64


class JSONLLogger:
    """Manages streaming structured JSONL events to disk.

    Thread-safe: Frida delivers script messages on its own thread while the main
    thread may be finalizing the session, so every write and the close share a lock.
    """

    def __init__(
        self,
        filepath: str | Path,
        session_id: Optional[str] = None,
        limits: Optional[LimitsConfig] = None,
    ):
        self.filepath = Path(filepath)
        self.filepath.parent.mkdir(parents=True, exist_ok=True)
        self.session_id = session_id or str(uuid.uuid4())
        self.limits = limits or LimitsConfig()
        self._file = None
        self._hook_counts: Dict[str, int] = {}
        self._suppressed_hooks: Set[str] = set()
        self.events_written: int = 0
        self.is_closed: bool = False
        self._lock = threading.RLock()
        self._pending: int = 0
        self._last_flush: float = time.monotonic()

    def truncate_value(self, path: str, val: Any, truncated_list: List[str]) -> Any:
        """Truncate strings/buffers exceeding limit and track field path."""
        max_bytes = self.limits.max_logged_bytes
        if isinstance(val, str):
            # For hex strings, max character length is max_bytes * 2
            max_len = max_bytes * 2 if path.endswith("_hex") else max_bytes
            if len(val) > max_len:
                truncated_list.append(path)
                return val[:max_len]
        return val

    def _process_dict(self, d: Dict[str, Any], prefix: str, truncated_list: List[str]) -> Dict[str, Any]:
        """Recursively process dictionary fields for limits."""
        result = {}
        for k, v in d.items():
            field_path = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict):
                result[k] = self._process_dict(v, field_path, truncated_list)
            else:
                result[k] = self.truncate_value(field_path, v, truncated_list)
        return result

    def log_event(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Append an event to the JSONL log, enforcing rate limits and truncation."""
        with self._lock:
            return self._log_event_locked(event)

    def _log_event_locked(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self.is_closed:
            return None

        hook = event.get("hook", "")

        # Enforce max_events_per_hook for non-session lifecycle events
        if not hook.startswith("session."):
            current_count = self._hook_counts.get(hook, 0)
            if current_count >= self.limits.max_events_per_hook:
                if hook not in self._suppressed_hooks:
                    self._suppressed_hooks.add(hook)
                    suppressed_event = {
                        "hook": "session.suppressed",
                        "args": {
                            "target_hook": hook,
                            "limit": self.limits.max_events_per_hook,
                        },
                    }
                    self._write_line(suppressed_event)
                return None
            self._hook_counts[hook] = current_count + 1

        return self._write_line(event)

    def _write_line(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """Write single formatted JSON line."""
        with self._lock:
            return self._write_line_locked(event)

    def _write_line_locked(self, event: Dict[str, Any]) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "schema_version": 1,
            "timestamp": normalize_timestamp(event.get("timestamp")),
            "session_id": self.session_id,
            "hook": event.get("hook", "unknown"),
        }

        truncated_list: List[str] = list(event.get("truncated", []))

        # Copy optional fields if present
        for field_name in ("class", "method", "result_summary", "stack_trace"):
            if field_name in event and event[field_name] is not None:
                record[field_name] = event[field_name]

        # Handle args and enforce field truncation
        raw_args = event.get("args", {})
        if isinstance(raw_args, dict):
            record["args"] = self._process_dict(raw_args, "args", truncated_list)
        else:
            record["args"] = raw_args

        if truncated_list:
            record["truncated"] = sorted(list(set(truncated_list)))

        line = json.dumps(record, ensure_ascii=False)
        if self._file is None:
            self.filepath.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(self.filepath, "a", encoding="utf-8")
        self._file.write(line + "\n")
        self._pending += 1
        now = time.monotonic()
        is_lifecycle = record["hook"].startswith("session.")
        if is_lifecycle or self._pending >= FLUSH_EVERY_N or now - self._last_flush >= FLUSH_INTERVAL_S:
            self._file.flush()
            self._pending = 0
            self._last_flush = now

        if not record["hook"].startswith("session."):
            self.events_written += 1

        return record

    def log_session_start(
        self,
        package: str,
        device_id: Optional[str],
        mode: str,
        framework: str = "unknown",
        tool_version: str = "0.1.0",
        frida_version: str = "unknown",
        log_raw_keys: bool = False,
        enabled_hooks: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Log the initial session.start event with complete environment metadata."""
        args = {
            "package": package,
            "device_id": device_id or "unknown",
            "mode": mode,
            "framework": framework,
            "tool_version": tool_version,
            "frida_version": frida_version,
            "limits": {
                "max_events_per_hook": self.limits.max_events_per_hook,
                "max_logged_bytes": self.limits.max_logged_bytes,
            },
            "log_raw_keys": log_raw_keys,
            "enabled_hooks": enabled_hooks or [],
        }
        return self._write_line({"hook": "session.start", "args": args})

    def log_session_end(self, reason: str = "normal") -> Dict[str, Any]:
        """Log the terminating session.end event and close the log file."""
        args = {
            "reason": reason,
            "events_written": self.events_written,
        }
        with self._lock:
            args["events_written"] = self.events_written
            record = self._write_line({"hook": "session.end", "args": args})
            self.close()
            return record

    def close(self) -> None:
        """Close log file safely."""
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        if not self.is_closed:
            try:
                if self._file is not None:
                    self._file.flush()
                    self._file.close()
            finally:
                self.is_closed = True
