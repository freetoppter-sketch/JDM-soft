"""JDM Soft — global configuration, paths and defaults."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

APP_NAME = "JDM Soft"
APP_VERSION = "1.0.0"
APP_ID = "jdmsoft-antivirus"
APP_VENDOR = "JDM Soft Labs"
APP_TAGLINE = "Локальный антивирусный сканер"

FROZEN = bool(getattr(sys, "frozen", False))


def resource_path(rel: str) -> Path:
    """Return a bundled resource path (works both from source and PyInstaller)."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base / rel


def _data_dir() -> Path:
    override = os.environ.get("JDM_DATA_DIR")
    if override:
        return Path(override)
    local = os.environ.get("LOCALAPPDATA")
    if local:
        return Path(local) / "JDMSoft"
    return Path.home() / "AppData" / "Local" / "JDMSoft"


DATA_DIR = _data_dir()
SETTINGS_PATH = DATA_DIR / "settings.json"
HISTORY_PATH = DATA_DIR / "history.json"
EVENTS_PATH = DATA_DIR / "events.json"
BEHAVIOUR_PATH = DATA_DIR / "behaviour_events.json"
CUSTOM_SIGS_PATH = DATA_DIR / "custom_signatures.json"
QUARANTINE_DIR = DATA_DIR / "quarantine"
QUARANTINE_DB = DATA_DIR / "quarantine.json"
LOG_DIR = DATA_DIR / "logs"
LOG_FILE = LOG_DIR / "jdmsoft.log"
UI_DIR = resource_path("jdmsoft/ui")
BASE_SIGNATURES = resource_path("jdmsoft/signatures/signatures.json")
ICON_PATH = resource_path("jdmsoft/ui/favicon.ico")

DEFAULT_PORT = 8765
MAX_PORT_TRIES = 20

# Directories that are never worth scanning byte-by-byte.
SKIP_DIR_NAMES = {
    "$recycle.bin",
    "system volume information",
    "winsxs",
    "driverstore",
    "node_modules",
    "__pycache__",
    ".git",
    "recovery",
    "windows.old",
}

SKIP_FILE_NAMES = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
}

SKIP_PATH_PARTS = {
    "\\windows\\winsxs",
    "\\windows\\system32\\driverstore",
    "\\windows\\assembly",
    "\\windows\\servicing",
    "\\windows\\installer",
    "\\windows\\softwaredistribution\\download",
    "\\$recycle.bin",
    "\\system volume information",
    "\\appdata\\local\\packages",
    "\\appdata\\local\\microsoft\\edge",
    "\\appdata\\local\\google\\chrome",
    "\\appdata\\local\\mozilla",
    "\\appdata\\local\\temp\\jdmsoft",
}


def startup_folder() -> Path:
    appdata = os.environ.get("APPDATA", "")
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def default_watch_folders() -> list[str]:
    home = Path.home()
    candidates = [
        home / "Downloads",
        home / "Desktop",
        Path(tempfile.gettempdir()),
        startup_folder(),
    ]
    seen: set[str] = set()
    result: list[str] = []
    for p in candidates:
        try:
            key = str(p).lower()
            if key not in seen and p.is_dir():
                seen.add(key)
                result.append(str(p))
        except OSError:
            continue
    return result


def default_quick_targets() -> list[str]:
    home = Path.home()
    candidates = [
        home / "Downloads",
        home / "Desktop",
        home / "Documents",
        startup_folder(),
        Path(tempfile.gettempdir()),
    ]
    seen: set[str] = set()
    result: list[str] = []
    for p in candidates:
        key = str(p).lower()
        if key not in seen and p.exists():
            seen.add(key)
            result.append(str(p))
    return result


DEFAULT_SETTINGS: dict = {
    "realtime": True,
    "auto_quarantine": True,
    "monitor_mode": "risky",  # risky | all
    "watch_folders": [],  # filled by default on first run
    "exclusions": [],
    "max_file_size_mb": 64,
    "scan_archives": True,
    "verified_only": True,
    "verify_signatures": True,
    "notifications": True,
    "min_report_severity": "low",
    "first_run_done": False,
}

ALLOWED_SETTINGS = set(DEFAULT_SETTINGS.keys())


def ensure_dirs() -> None:
    for path in (DATA_DIR, QUARANTINE_DIR, LOG_DIR):
        path.mkdir(parents=True, exist_ok=True)
