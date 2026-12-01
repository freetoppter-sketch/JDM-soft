"""Scan orchestration: runs scans in a background thread, tracks progress and auto-quarantine."""
from __future__ import annotations

import os
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path

from . import config
from .engine import SEVERITY_RANK, Engine
from .quarantine import Quarantine
from .store import Store, utc_now


def fixed_drives() -> list[str]:
    if os.name != "nt":
        return [os.path.abspath(os.sep)]
    drives: list[str] = []
    try:
        import ctypes

        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for index, letter in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
            if mask & (1 << index):
                root = f"{letter}:\\"
                try:
                    if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                        drives.append(root)
                except Exception:
                    continue
    except Exception:
        return ["C:\\"]
    return drives or ["C:\\"]


def _idle_state() -> dict:
    return {
        "running": False,
        "status": "idle",
        "kind": None,
        "path": None,
        "phase": "idle",
        "started_at": None,
        "finished_at": None,
        "scanned": 0,
        "total": None,
        "threats": [],
        "infected": 0,
        "suspicious": 0,
        "errors": 0,
        "skipped": 0,
        "current": "",
        "speed": 0.0,
        "elapsed": 0.0,
        "cancel_requested": False,
        "scan_id": None,
        "result": None,
    }


class ScanManager:
    def __init__(self, store: Store, engine: Engine, quarantine: Quarantine) -> None:
        self.store = store
        self.engine = engine
        self.quarantine = quarantine
        self.lock = threading.RLock()
        self.state = _idle_state()
        self.cancel_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.last_update = 0.0

    # ------------------------------------------------------------------ helpers
    def status(self) -> dict:
        with self.lock:
            snapshot = dict(self.state)
            snapshot["threats"] = [dict(t) for t in self.state["threats"]]
            return snapshot

    def _targets_for(self, kind: str, path: str | None) -> list[str]:
        if kind == "quick":
            targets = config.default_quick_targets()
            if not targets:
                raise ValueError("Не найдено стандартных папок для быстрой проверки.")
            return targets
        if kind == "full":
            return fixed_drives()
        if kind == "custom":
            if not path:
                raise ValueError("Укажите папку или файл для проверки.")
            target = Path(path.strip().strip('"'))
            if not target.exists():
                raise ValueError("Указанный путь не существует.")
            return [str(target)]
        raise ValueError("Неизвестный тип проверки.")

    # ------------------------------------------------------------------ control
    def start(self, kind: str, path: str | None = None) -> dict:
        targets = self._targets_for(kind, path)
        with self.lock:
            if self.state["running"]:
                raise RuntimeError("Проверка уже выполняется.")
            self.cancel_event.clear()
            scan_id = uuid.uuid4().hex[:12]
            self.state = _idle_state()
            self.state.update(
                {
                    "running": True,
                    "status": "running",
                    "kind": kind,
                    "path": path,
                    "started_at": utc_now(),
                    "phase": "discovery",
                    "scan_id": scan_id,
                }
            )
            settings = dict(self.store.settings)
            self.thread = threading.Thread(
                target=self._run, args=(kind, path, targets, settings, scan_id),
                name="jdmsoft-scan", daemon=True,
            )
            self.thread.start()
        target_text = path if kind == "custom" else ("Все диски" if kind == "full" else "Быстрая проверка")
        self.store.add_log("info", f"Запущена проверка: {target_text}.")
        self.store.bus.publish("scan_started", scan_id=scan_id, kind=kind)
        return self.status()

    def cancel(self) -> dict:
        with self.lock:
            if not self.state["running"]:
                return self.status()
            self.state["cancel_requested"] = True
            self.cancel_event.set()
            self.state["phase"] = "cancelling"
        self.store.add_log("warn", "Запрошена остановка проверки.")
        return self.status()

    # ------------------------------------------------------------------ worker
    def _run(self, kind: str, path: str | None, targets: list[str], settings: dict, scan_id: str) -> None:
        started = time.monotonic()
        total: int | None = None
        try:
            if kind in ("quick", "custom"):
                total = self.engine_count(targets, settings)
                with self.lock:
                    self.state["total"] = total
                    self.state["phase"] = "scanning"
            with self.lock:
                self.state["phase"] = "scanning"

            def on_progress(scanned, total_count, current, threats_count, elapsed, seen):
                now = time.monotonic()
                if now - self.last_update < 0.12 and scanned % 50 != 0:
                    return
                self.last_update = now
                with self.lock:
                    self.state["scanned"] = scanned
                    self.state["current"] = current
                    self.state["elapsed"] = round(elapsed, 1)
                    self.state["speed"] = round(scanned / elapsed, 1) if elapsed > 0 else 0.0
                    if total_count:
                        self.state["total"] = total_count

            def on_threat(threat: dict):
                with self.lock:
                    self.state["threats"].append(threat)

            result = self.engine.scan(
                targets, settings, total=total, cancel=self.cancel_event,
                on_progress=on_progress, on_threat=on_threat,
            )
            cancelled = bool(result.get("cancelled") or self.cancel_event.is_set())

            if settings.get("auto_quarantine"):
                self._auto_quarantine(result["threats"])

            threats = result["threats"]
            public = [dict(t) for t in threats]
            finished_at = utc_now()
            history_entry = {
                "id": scan_id,
                "kind": kind,
                "path": path,
                "targets": targets[:20],
                "started_at": result["started_at"],
                "finished_at": finished_at,
                "duration": result["duration"],
                "scanned": result["scanned"],
                "errors": result["errors"],
                "skipped": result["skipped"],
                "cancelled": cancelled,
                "status": "cancelled" if cancelled else "completed",
                "threats_total": len(threats),
                "infected": result["infected_files"],
                "suspicious": result["suspicious_files"],
                "threats": public,
            }
            self.store.add_history(history_entry)

            with self.lock:
                self.state.update(
                    {
                        "running": False,
                        "status": "cancelled" if cancelled else "completed",
                        "phase": "idle",
                        "finished_at": finished_at,
                        "duration": result["duration"],
                        "scanned": result["scanned"],
                        "total": result.get("total") or self.state.get("total"),
                        "infected": result["infected_files"],
                        "suspicious": result["suspicious_files"],
                        "errors": result["errors"],
                        "skipped": result["skipped"],
                        "speed": round(result["scanned"] / max(0.01, result["duration"]), 1),
                        "elapsed": result["duration"],
                        "current": "",
                        "threats": public,
                        "result": {
                            "scanned": result["scanned"],
                            "threats_total": len(threats),
                            "infected": result["infected_files"],
                            "suspicious": result["suspicious_files"],
                            "duration": result["duration"],
                        },
                    }
                )
            level = "warn" if threats else "success"
            verdict = "остановлена" if cancelled else "завершена"
            self.store.add_log(
                level,
                f"Проверка {verdict}: файлов {result['scanned']}, угроз {len(threats)}, "
                f"за {result['duration']} с.",
            )
            self.store.bus.publish(
                "scan_finished", scan_id=scan_id, status="cancelled" if cancelled else "completed",
                scanned=result["scanned"], threats=len(threats),
                infected=result["infected_files"], suspicious=result["suspicious_files"],
            )
        except Exception as exc:
            with self.lock:
                self.state.update(
                    {
                        "running": False,
                        "status": "error",
                        "phase": "idle",
                        "finished_at": utc_now(),
                        "error": str(exc),
                    }
                )
            self.store.add_log("error", f"Ошибка проверки: {exc}")
            self.store.bus.publish("scan_finished", scan_id=scan_id, status="error", error=str(exc))

    def engine_count(self, targets: list[str], settings: dict) -> int | None:
        try:
            return self.engine_count_safe(targets, settings)
        except Exception:
            return None

    @staticmethod
    def engine_count_safe(targets: list[str], settings: dict) -> int | None:
        from .engine import count_files

        return count_files(targets, settings, time_budget=2.5)

    def _auto_quarantine(self, threats: list[dict]) -> None:
        groups: dict[str, list[dict]] = defaultdict(list)
        for threat in threats:
            groups[threat["path"]].append(threat)
        for path, group in groups.items():
            if any(t["action"] == "quarantined" for t in group):
                continue
            highest = max(group, key=lambda t: SEVERITY_RANK.get(t["severity"], 0))
            if SEVERITY_RANK.get(highest["severity"], 0) < 3:
                continue
            try:
                self.quarantine.add(highest)
                for threat in group:
                    threat["action"] = "quarantined"
                self.store.add_log("warn", f"Автоматически изолировано: {path} ({highest['name']}).")
            except (OSError, FileNotFoundError) as exc:
                for threat in group:
                    threat["action"] = "failed"
                    threat["error"] = str(exc)

    # ------------------------------------------------------------------ user actions
    def apply_action(self, threat_ids: list[str], action: str) -> dict:
        if action not in ("quarantine", "delete", "ignore"):
            raise ValueError("Неизвестное действие.")
        with self.lock:
            selected = [t for t in self.state["threats"] if t["id"] in set(threat_ids)]
            if not selected:
                return {"updated": 0, "failed": 0, "message": "Объекты не найдены в текущей проверке."}
            groups: dict[str, list[dict]] = defaultdict(list)
            for threat in selected:
                groups[threat["path"]].append(threat)
            updated = 0
            failed = 0
            messages: list[str] = []
            for path, group in groups.items():
                if action == "ignore":
                    for threat in group:
                        threat["action"] = "ignored"
                    updated += 1
                    continue
                if action == "quarantine":
                    if any(t["action"] == "quarantined" for t in group):
                        continue
                    representative = max(group, key=lambda t: SEVERITY_RANK.get(t["severity"], 0))
                    try:
                        self.quarantine.add(representative)
                    except (OSError, FileNotFoundError) as exc:
                        failed += 1
                        for threat in group:
                            threat["action"] = "failed"
                            threat["error"] = str(exc)
                        messages.append(f"{Path(path).name}: {exc}")
                        continue
                    for threat in group:
                        threat["action"] = "quarantined"
                        threat.pop("error", None)
                    updated += 1
                    self.store.add_log("info", f"Файл помещён в карантин: {path}.")
                    continue
                # permanent delete
                try:
                    Path(path).unlink()
                except FileNotFoundError:
                    failed += 1
                    messages.append(f"{Path(path).name}: файл не найден.")
                    continue
                except OSError as exc:
                    failed += 1
                    for threat in group:
                        threat["action"] = "failed"
                        threat["error"] = str(exc)
                    messages.append(f"{Path(path).name}: {exc}")
                    continue
                for threat in group:
                    threat["action"] = "deleted"
                    threat.pop("error", None)
                updated += 1
                self.store.add_log("warn", f"Файл удалён безвозвратно: {path}.")
        if updated:
            self.store.bus.publish("threats_updated", action=action, count=updated)
            self.store.bus.publish("quarantine_changed")
        return {"updated": updated, "failed": failed, "messages": messages[:5]}
