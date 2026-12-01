"""Real-time folder monitoring built on a lightweight polling watcher."""
from __future__ import annotations

import os
import threading
import time
import uuid
from pathlib import Path

from . import config
from .engine import RISKY_EXT, SEVERITY_RANK, Engine, is_excluded
from .quarantine import Quarantine
from .store import Store, utc_now

try:
    import winsound
except ImportError:  # pragma: no cover - non-Windows fallback
    winsound = None  # type: ignore[assignment]


class Monitor:
    INTERVAL = 4.0
    MAX_FILES_PER_FOLDER = 25000
    MAX_SCAN_PER_CYCLE = 40
    STABLE_AGE = 1.2

    def __init__(self, store: Store, engine: Engine, quarantine: Quarantine) -> None:
        self.store = store
        self.engine = engine
        self.quarantine = quarantine
        self.lock = threading.RLock()
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()
        self.running = False
        self.scanned = 0
        self.threats_found = 0
        self.errors = 0
        self.detections: list[dict] = []
        self.started_at: str | None = None
        self.last_activity: str | None = None
        self.last_cycle_at: str | None = None
        self.snapshot: dict[str, tuple[int, int]] = {}

    # ------------------------------------------------------------------ control
    def start(self) -> dict:
        with self.lock:
            if self.running:
                return self.status()
            folders = [f for f in self.store.settings.get("watch_folders", []) if Path(f).is_dir()]
            if not folders:
                raise ValueError("Не выбрано ни одной существующей папки для мониторинга.")
            self.stop_event.clear()
            self.running = True
            self.started_at = utc_now()
            self.snapshot = {}
            self.thread = threading.Thread(target=self._loop, name="jdmsoft-monitor", daemon=True)
            self.thread.start()
        self.store.add_log("success", "Мониторинг в реальном времени запущен. Папок: %d." % len(folders))
        self.store.bus.publish("monitor_state", running=True)
        return self.status()

    def stop(self, quiet: bool = False) -> dict:
        with self.lock:
            if not self.running:
                return self.status()
            self.stop_event.set()
            thread = self.thread
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=3)
        with self.lock:
            self.running = False
            self.thread = None
        if not quiet:
            self.store.add_log("info", "Мониторинг в реальном времени остановлен.")
            self.store.bus.publish("monitor_state", running=False)
        return self.status()

    def status(self) -> dict:
        with self.lock:
            detections = list(self.detections[-50:])[::-1]
            return {
                "running": self.running,
                "started_at": self.started_at,
                "last_activity": self.last_activity,
                "last_cycle_at": self.last_cycle_at,
                "scanned": self.scanned,
                "threats_found": self.threats_found,
                "errors": self.errors,
                "folders": list(self.store.settings.get("watch_folders", [])),
                "interval": self.INTERVAL,
                "detections": detections,
            }

    # ------------------------------------------------------------------ loop
    def _loop(self) -> None:
        try:
            self._baseline()
            while not self.stop_event.is_set():
                settings = dict(self.store.settings)
                if not settings.get("realtime"):
                    break
                try:
                    self._cycle(settings)
                except Exception as exc:  # keep monitoring alive
                    with self.lock:
                        self.errors += 1
                    self.store.add_log("error", f"Ошибка мониторинга: {exc}")
                self.stop_event.wait(self.INTERVAL)
        finally:
            with self.lock:
                self.running = False
                self.thread = None
            self.store.bus.publish("monitor_state", running=False)

    def _baseline(self) -> None:
        self.store.add_log("info", "Мониторинг: построение исходного снимка папок…")
        settings = dict(self.store.settings)
        snapshot, _ = self._walk(settings)
        self.snapshot = snapshot
        self.store.add_log("info", f"Мониторинг готов. Отслеживается файлов: {len(snapshot)}.")

    def _walk(self, settings: dict, budget: float = 2.0) -> tuple[dict[str, tuple[int, int]], list[str]]:
        exclusions = [str(x) for x in settings.get("exclusions", []) if str(x).strip()]
        exclusions.extend([str(config.DATA_DIR), str(config.QUARANTINE_DIR)])
        skip_parts = set(config.SKIP_PATH_PARTS)
        folders = list(settings.get("watch_folders", []))
        snapshot: dict[str, tuple[int, int]] = {}
        warnings: list[str] = []

        for folder in folders:
            root = Path(folder)
            if not root.is_dir():
                continue
            deadline = time.monotonic() + budget
            count = 0
            for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False,
                                                        onerror=lambda _e: None):
                low_dir = dirpath.lower()
                if any(part in low_dir for part in skip_parts) or is_excluded(dirpath, exclusions):
                    dirnames[:] = []
                    continue
                keep = []
                for name in dirnames:
                    if name.lower() in config.SKIP_DIR_NAMES:
                        continue
                    child = os.path.join(dirpath, name)
                    try:
                        if os.path.islink(child) or os.path.isjunction(child):
                            continue
                    except (OSError, AttributeError):
                        pass
                    keep.append(name)
                dirnames[:] = keep
                for name in filenames:
                    if count >= self.MAX_FILES_PER_FOLDER or time.monotonic() > deadline:
                        warnings.append(f"Папка {folder}: достигнут лимит обхода, часть файлов не отслеживается.")
                        break
                    full = os.path.join(dirpath, name)
                    low = full.lower()
                    if is_excluded(full, exclusions):
                        continue
                    try:
                        if os.path.islink(full):
                            continue
                        st = os.stat(full)
                    except OSError:
                        continue
                    snapshot[low] = (st.st_size, st.st_mtime_ns)
                    count += 1
                if count >= self.MAX_FILES_PER_FOLDER or time.monotonic() > deadline:
                    break
        if warnings:
            self.store.add_log("warn", warnings[0])
        return snapshot, warnings

    def _cycle(self, settings: dict) -> None:
        current, _ = self._walk(settings)
        now = time.time()
        exclusions = [str(x) for x in settings.get("exclusions", [])]
        mode_all = settings.get("monitor_mode") == "all"
        candidates: list[str] = []
        deferred: set[str] = set()

        for path, signature in current.items():
            if self.snapshot.get(path) == signature:
                continue
            if is_excluded(path, exclusions):
                continue
            ext = Path(path).suffix.lower()
            if not mode_all and ext not in RISKY_EXT:
                continue
            try:
                age = now - (signature[1] / 1_000_000_000)
            except (TypeError, ValueError):
                age = 0
            if age < self.STABLE_AGE or signature[0] == 0:
                deferred.add(path)
                continue
            candidates.append(path)

        # Files still being written stay out of the snapshot so they are picked up later.
        self.snapshot = {k: v for k, v in current.items() if k not in deferred}
        self.last_cycle_at = utc_now()

        if not candidates:
            return
        candidates.sort(key=lambda p: Path(p).suffix.lower() not in RISKY_EXT)
        with self.lock:
            self.last_activity = utc_now()
        for path_str in candidates[: self.MAX_SCAN_PER_CYCLE]:
            if self.stop_event.is_set():
                break
            self._scan_candidate(Path(path_str), settings)

    def _scan_candidate(self, path: Path, settings: dict) -> None:
        if not path.exists() or path.is_dir():
            return
        result = self.engine.analyze_file(path, settings)
        with self.lock:
            self.scanned += 1
        if result.get("error") or not result.get("findings"):
            return
        min_rank = SEVERITY_RANK.get(settings.get("min_report_severity", "low"), 1)
        findings = [f for f in result["findings"] if SEVERITY_RANK.get(f["severity"], 0) >= min_rank]
        if not findings:
            return
        threats = []
        for finding in findings:
            threats.append(
                {
                    "id": uuid.uuid4().hex,
                    "path": result["path"],
                    "file_name": path.name,
                    "name": finding["name"],
                    "severity": finding["severity"],
                    "category": finding.get("category", "suspicious"),
                    "engine": finding.get("engine", "Эвристика"),
                    "description": finding.get("description", ""),
                    "signature_id": finding.get("signature_id"),
                    "sha256": result["sha256"],
                    "size": result["size"],
                    "mtime": result["mtime"],
                    "verdict": "infected" if SEVERITY_RANK.get(finding["severity"], 0) >= 3 else "suspicious",
                    "action": "detected",
                    "detected_at": utc_now(),
                    "source": "monitor",
                }
            )
        highest = max(threats, key=lambda t: SEVERITY_RANK.get(t["severity"], 0))
        if settings.get("auto_quarantine") and SEVERITY_RANK.get(highest["severity"], 0) >= 3:
            try:
                self.quarantine.add(highest)
                for threat in threats:
                    threat["action"] = "quarantined"
            except (OSError, FileNotFoundError) as exc:
                for threat in threats:
                    threat["action"] = "failed"
                    threat["error"] = str(exc)

        with self.lock:
            self.threats_found += 1
            self.detections.extend(threats)
            self.detections = self.detections[-200:]
            self.last_activity = utc_now()
        for threat in threats:
            self.store.bus.publish("threat", threat=threat, source="monitor")
        action_text = "перемещён в карантин" if highest["action"] == "quarantined" else "обнаружен"
        self.store.add_log(
            "threat" if highest["verdict"] == "infected" else "warn",
            f"Мониторинг: {highest['name']} — {path} ({action_text}).",
        )
        if settings.get("notifications") and winsound:
            try:
                winsound.MessageBeep(winsound.MB_ICONHAND)
            except Exception:
                pass
