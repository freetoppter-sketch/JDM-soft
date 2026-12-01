"""Runtime state, settings, history, event bus and logging helpers."""
from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from . import config

log = logging.getLogger("jdmsoft")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def local_now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _atomic_write(path: Path, data: dict | list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _read_json(path: Path, fallback):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return fallback


class EventBus:
    """Tiny pub/sub used by the SSE endpoint and dashboard feed."""

    def __init__(self, maxlen: int = 250) -> None:
        self._lock = threading.Lock()
        self._subs: set[queue.Queue] = set()
        self.recent: deque[dict] = deque(maxlen=maxlen)

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subs.discard(q)

    def publish(self, event_type: str, **payload) -> dict:
        event = {"time": utc_now(), "type": event_type, **payload}
        with self._lock:
            self.recent.append(event)
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass
        return event

    def snapshot(self, limit: int = 40) -> list[dict]:
        with self._lock:
            return list(self.recent)[-limit:][::-1]


class Store:
    def __init__(self) -> None:
        config.ensure_dirs()
        self.lock = threading.RLock()
        self.started_at = time.time()
        self.bus = EventBus()
        self.logs: deque[dict] = deque(maxlen=800)
        self.settings = self._load_settings()
        self.history: list[dict] = self._load_history()

    # ------------------------------------------------------------------ settings
    def _load_settings(self) -> dict:
        raw = _read_json(config.SETTINGS_PATH, {})
        settings = dict(config.DEFAULT_SETTINGS)
        if isinstance(raw, dict):
            for key in config.ALLOWED_SETTINGS:
                if key in raw:
                    settings[key] = raw[key]
        if not settings.get("watch_folders"):
            settings["watch_folders"] = config.default_watch_folders()
        # sanitise
        settings["max_file_size_mb"] = max(1, min(int(settings.get("max_file_size_mb", 64)), 512))
        settings["exclusions"] = [str(x) for x in settings.get("exclusions", []) if str(x).strip()]
        settings["watch_folders"] = [str(x) for x in settings.get("watch_folders", []) if str(x).strip()]
        if settings.get("monitor_mode") not in ("risky", "all"):
            settings["monitor_mode"] = "risky"
        if not settings.get("first_run_done"):
            settings["first_run_done"] = True
            _atomic_write(config.SETTINGS_PATH, settings)
        return settings

    def save_settings(self) -> None:
        with self.lock:
            _atomic_write(config.SETTINGS_PATH, self.settings)

    def update_settings(self, patch: dict) -> dict:
        with self.lock:
            for key, value in (patch or {}).items():
                if key not in config.ALLOWED_SETTINGS:
                    continue
                self.settings[key] = value
            # sanitise again
            try:
                self.settings["max_file_size_mb"] = max(
                    1, min(int(self.settings.get("max_file_size_mb", 64)), 512)
                )
            except (TypeError, ValueError):
                self.settings["max_file_size_mb"] = 64
            self.settings["exclusions"] = [
                str(x) for x in self.settings.get("exclusions", []) if str(x).strip()
            ]
            self.settings["watch_folders"] = [
                str(x) for x in self.settings.get("watch_folders", []) if str(x).strip()
            ]
            if self.settings.get("monitor_mode") not in ("risky", "all"):
                self.settings["monitor_mode"] = "risky"
            self.settings["realtime"] = bool(self.settings.get("realtime"))
            self.settings["auto_quarantine"] = bool(self.settings.get("auto_quarantine"))
            self.settings["scan_archives"] = bool(self.settings.get("scan_archives"))
            self.settings["verified_only"] = bool(self.settings.get("verified_only"))
            self.settings["verify_signatures"] = bool(self.settings.get("verify_signatures"))
            self.settings["notifications"] = bool(self.settings.get("notifications"))
            _atomic_write(config.SETTINGS_PATH, self.settings)
            return dict(self.settings)

    # ------------------------------------------------------------------ history
    def _load_history(self) -> list[dict]:
        raw = _read_json(config.HISTORY_PATH, [])
        return raw if isinstance(raw, list) else []

    def add_history(self, entry: dict) -> None:
        with self.lock:
            threats = entry.get("threats") or []
            entry["threats"] = threats[:500]
            entry["threats_truncated"] = len(threats) > 500
            self.history.append(entry)
            self.history = self.history[-120:]
            _atomic_write(config.HISTORY_PATH, self.history)

    def history_public(self, limit: int = 40) -> list[dict]:
        with self.lock:
            entries = []
            for item in self.history[-limit:][::-1]:
                copy = {k: v for k, v in item.items() if k != "threats"}
                copy["threats_count"] = len(item.get("threats") or [])
                entries.append(copy)
            return entries

    # ------------------------------------------------------------------ events/logs
    def add_log(self, level: str, message: str) -> dict:
        entry = {"time": utc_now(), "level": level, "message": str(message)}
        self.logs.append(entry)
        logger_level = "info" if level in ("info", "success") else "warning" if level in (
            "warn", "threat",
        ) else "error"
        getattr(log, logger_level)(message)
        return entry

    def logs_public(self, limit: int = 300) -> list[dict]:
        return list(self.logs)[-limit:][::-1]

    def uptime(self) -> int:
        return int(time.time() - self.started_at)
