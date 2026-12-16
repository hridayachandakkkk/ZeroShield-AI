import os
import queue
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


EXECUTABLE_EXTENSIONS = {
    ".bat", ".cmd", ".com", ".dll", ".exe", ".hta", ".js", ".msi",
    ".ps1", ".scr", ".sys", ".vbe", ".vbs",
}


def _event(device_id, hostname, event_type, payload):
    return {
        "eventId": uuid.uuid4().hex,
        "deviceId": device_id,
        "hostName": hostname,
        "category": "file",
        "eventType": event_type,
        "severity": "info",
        "occurredAt": datetime.now(timezone.utc).isoformat(),
        "source": "Windows file activity monitor",
        "payload": payload,
        "sourceKind": "LIVE",
    }


class _Handler(FileSystemEventHandler):
    def __init__(self, monitor):
        self.monitor = monitor

    def on_created(self, event):
        if not event.is_directory:
            self.monitor.record("file-created", event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.monitor.record("file-modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.monitor.record("file-deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.monitor.record("file-moved", event.dest_path, old_path=event.src_path)


class FileActivityMonitor:
    def __init__(
        self,
        directories,
        device_id,
        hostname,
        burst_threshold=20,
        burst_window_seconds=60,
        queue_limit=2048,
    ):
        self.directories = list(dict.fromkeys(
            os.path.abspath(path) for path in directories if isinstance(path, str) and path.strip()
        ))
        self.device_id = device_id
        self.hostname = hostname
        self.burst_threshold = max(2, int(burst_threshold))
        self.burst_window_seconds = max(1, int(burst_window_seconds))
        self._queue = queue.Queue(maxsize=max(1, int(queue_limit)))
        self._pending = deque()
        self._lock = threading.Lock()
        self._observer = None
        self._recent_paths = {}
        self._recent_changes = deque()
        self._burst_active = False
        self._overflow_count = 0
        self._overflow_reported = 0

    def start(self):
        observer = Observer()
        handler = _Handler(self)
        active = 0
        for directory in self.directories:
            if not os.path.isdir(directory):
                self._queue_event(_event(
                    self.device_id,
                    self.hostname,
                    "file-monitor-unavailable",
                    {"reason": "A configured directory is unavailable."},
                ))
                continue
            try:
                observer.schedule(handler, directory, recursive=True)
                active += 1
            except (OSError, RuntimeError):
                self._queue_event(_event(
                    self.device_id,
                    self.hostname,
                    "file-monitor-unavailable",
                    {"reason": "A configured directory could not be monitored."},
                ))
        if active:
            observer.start()
            self._observer = observer

    def stop(self):
        observer = self._observer
        if observer:
            observer.stop()
            observer.join(timeout=5)

    def _queue_event(self, item):
        try:
            self._queue.put_nowait(item)
        except queue.Full:
            with self._lock:
                self._overflow_count += 1

    def record(self, action, path, old_path=None):
        normalized_path = os.path.abspath(path)
        now = time.monotonic()
        dedupe_key = (action, os.path.normcase(normalized_path))
        with self._lock:
            previous = self._recent_paths.get(dedupe_key)
            if previous is not None and now - previous < 0.1:
                return
            self._recent_paths[dedupe_key] = now
            if len(self._recent_paths) > 2048:
                self._recent_paths = {
                    key: seen for key, seen in self._recent_paths.items()
                    if now - seen < 1
                }

            cutoff = now - self.burst_window_seconds
            while self._recent_changes and self._recent_changes[0] < cutoff:
                self._recent_changes.popleft()
            if action in ("file-created", "file-modified", "file-deleted", "file-moved"):
                self._recent_changes.append(now)
            burst_count = len(self._recent_changes)
            if burst_count < self.burst_threshold:
                self._burst_active = False

        executable = os.path.splitext(normalized_path)[1].lower() in EXECUTABLE_EXTENSIONS
        event_type = "executable-created" if action == "file-created" and executable else action
        payload = {
            "action": action.removeprefix("file-"),
            "path": normalized_path,
            "isExecutable": executable,
        }
        if old_path:
            payload["previousPath"] = os.path.abspath(old_path)
        self._queue_event(_event(self.device_id, self.hostname, event_type, payload))

        if burst_count >= self.burst_threshold:
            with self._lock:
                should_emit = not self._burst_active
                self._burst_active = True
            if should_emit:
                self._queue_event(_event(
                    self.device_id,
                    self.hostname,
                    "file-modification-burst",
                    {
                        "changeCount": burst_count,
                        "windowSeconds": self.burst_window_seconds,
                        "protectedDirectory": True,
                    },
                ))

    def pending(self, limit=100):
        with self._lock:
            while len(self._pending) < limit:
                try:
                    self._pending.append(self._queue.get_nowait())
                except queue.Empty:
                    break

            has_pending_overflow = any(
                item["eventType"] == "file-monitor-overflow"
                for item in self._pending
            )
            if (
                self._overflow_count > self._overflow_reported
                and len(self._pending) < limit
                and not has_pending_overflow
            ):
                self._pending.append(_event(
                    self.device_id,
                    self.hostname,
                    "file-monitor-overflow",
                    {
                        "droppedEventCount": self._overflow_count - self._overflow_reported,
                    },
                ))
        return list(self._pending)[:limit]

    def acknowledge(self, event_ids):
        ids = set(event_ids)
        with self._lock:
            retained = deque()
            for item in self._pending:
                if item["eventId"] in ids:
                    if item["eventType"] == "file-monitor-overflow":
                        reported = item["payload"]["droppedEventCount"]
                        self._overflow_reported = min(
                            self._overflow_count,
                            self._overflow_reported + reported,
                        )
                else:
                    retained.append(item)
            self._pending = retained
