"""User-mode behavioural telemetry: process, network and exploit-chain signals.

This is deliberately observation-only. It does not inject into processes, install a
kernel driver or execute samples automatically.
"""
from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import threading
from collections import deque
from pathlib import Path

from . import config
from .store import Store, utc_now

LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
           "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "opera.exe", "brave.exe", "vivaldi.exe"}


class BehaviourMonitor:
    INTERVAL = 8.0
    MAX_EVENTS = 300

    def __init__(self, store: Store) -> None:
        self.store = store
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.running = False
        self.processes: dict[int, dict] = {}
        self.events: deque[dict] = deque(maxlen=self.MAX_EVENTS)
        self.connections: list[dict] = []
        self.last_error: str | None = None
        self.last_cycle: str | None = None
        self._load_events()

    def start(self) -> None:
        with self.lock:
            if self.running:
                return
            self.stop_event.clear()
            self.running = True
            self.thread = threading.Thread(target=self._loop, name="jdmsoft-behaviour", daemon=True)
            self.thread.start()

    def stop(self) -> None:
        self.stop_event.set()
        thread = self.thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=3)
        with self.lock:
            self.running = False
            self.thread = None

    def status(self) -> dict:
        with self.lock:
            return {"running": self.running, "last_cycle": self.last_cycle, "last_error": self.last_error,
                    "process_count": len(self.processes), "connections": list(self.connections[:80]),
                    "events": list(self.events)[::-1], "mode": "user-mode"}

    # ------------------------------------------------------------------ persistence
    def _load_events(self) -> None:
        try:
            payload = json.loads(Path(config.BEHAVIOUR_PATH).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(payload, list):
            for item in payload[-self.MAX_EVENTS:]:
                if isinstance(item, dict):
                    self.events.append(item)

    def _save_events(self) -> None:
        path = Path(config.BEHAVIOUR_PATH)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(list(self.events)[-self.MAX_EVENTS:], ensure_ascii=False, indent=2),
                           encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            pass

    # ------------------------------------------------------------------ loop
    def _loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                self._cycle()
            except Exception as exc:  # monitoring must not terminate the application
                with self.lock:
                    self.last_error = str(exc)
            self.stop_event.wait(self.INTERVAL)
        with self.lock:
            self.running = False

    def _cycle(self) -> None:
        current = self._process_snapshot()
        connections = self._network_snapshot()
        with self.lock:
            previous = self.processes
            self.processes = current
            self.connections = connections
            self.last_cycle = utc_now()
            self.last_error = None
        for pid, process in current.items():
            if pid not in previous:
                self._inspect_new(process, current)

    @staticmethod
    def _run(command: list[str]) -> str:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=6,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return completed.stdout if completed.returncode == 0 else ""

    def _process_snapshot(self) -> dict[int, dict]:
        if os.name != "nt":
            return {}
        # CSV avoids fragile parsing of localized PowerShell tables.
        script = ("Get-CimInstance Win32_Process | "
                  "Select-Object ProcessId,ParentProcessId,Name,CommandLine | ConvertTo-Csv -NoTypeInformation")
        raw = self._run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])
        result: dict[int, dict] = {}
        for row in csv.DictReader(io.StringIO(raw)):
            try:
                pid = int(row.get("ProcessId") or 0)
                if pid:
                    result[pid] = {"pid": pid, "parent_pid": int(row.get("ParentProcessId") or 0),
                                   "name": row.get("Name") or "", "command": (row.get("CommandLine") or "")[:1000]}
            except ValueError:
                continue
        return result

    def _network_snapshot(self) -> list[dict]:
        if os.name != "nt":
            return []
        raw = self._run(["netstat", "-ano", "-p", "tcp"])
        items = []
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "ESTABLISHED":
                continue
            try:
                items.append({"local": parts[1], "remote": parts[2], "state": parts[3], "pid": int(parts[4])})
            except ValueError:
                continue
        return items

    # ------------------------------------------------------------------ rules
    def _classify(self, name: str, parent_name: str, command: str) -> tuple[str, str] | None:
        if parent_name in OFFICE and name in LOLBINS:
            return "high", "Офисное приложение запустило системный интерпретатор"
        if parent_name in BROWSERS and name in {"cmd.exe", "powershell.exe", "mshta.exe", "wscript.exe"}:
            return "high", "Браузер запустил интерпретатор команд"
        if name in {"powershell.exe", "pwsh.exe"} and ("-enc" in command or "encodedcommand" in command):
            return "high", "PowerShell запущен с закодированной командой"
        if name == "mshta.exe" and ("http://" in command or "https://" in command or "javascript:" in command):
            return "high", "mshta запущен с удалённым или javascript-сценарием"
        if name == "rundll32.exe" and ("javascript:" in command or "http://" in command or "https://" in command):
            return "high", "rundll32 запущен с подозрительным сценарием"
        if name == "certutil.exe" and ("-urlcache" in command or "-decode" in command):
            return "medium", "certutil используется для загрузки или декодирования"
        if name == "bitsadmin.exe" and "/transfer" in command:
            return "medium", "bitsadmin используется для фоновой загрузки"
        if name == "wmic.exe" and "process call create" in command:
            return "medium", "WMIC запускает процесс через командную оболочку"
        if name in {"mshta.exe", "regsvr32.exe"}:
            return "medium", "Запущен системный инструмент, часто используемый для обхода защиты"
        return None

    def _inspect_new(self, process: dict, current: dict[int, dict]) -> None:
        name = process["name"].lower()
        parent = current.get(process["parent_pid"], {})
        parent_name = parent.get("name", "").lower()
        command = process["command"].lower()
        verdict = self._classify(name, parent_name, command)
        if not verdict:
            return
        severity, reason = verdict
        event = {"time": utc_now(), "severity": severity, "rule": "Behaviour.ExploitChain",
                 "process": process["name"], "pid": process["pid"],
                 "parent": parent.get("name") or "неизвестно",
                 "command": process["command"], "description": reason, "action": "review"}
        with self.lock:
            self.events.append(event)
            self._save_events()
        self.store.bus.publish("behaviour_alert", alert=event)
        self.store.add_log("warn", f"Поведенческий анализ: {reason} ({process['name']}, PID {process['pid']}).")
