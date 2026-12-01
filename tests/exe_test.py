"""Smoke-test the packaged JDM Soft executable.

Build first with:
    .venv\\Scripts\\pyinstaller.exe --noconfirm --clean --onefile --windowed ^
        --name "JDM Soft" --icon "jdmsoft\\ui\\favicon.ico" ^
        --add-data "jdmsoft\\ui;jdmsoft\\ui" ^
        --add-data "jdmsoft\\signatures;jdmsoft\\signatures" run_jdmsoft.py

Then run:
    .venv\\Scripts\\python.exe tests\\exe_test.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "dist" / "JDM Soft.exe"
TEMP_ROOT = Path(os.environ.get("TEMP") or tempfile.gettempdir()) / "jdm-exe-test"
if TEMP_ROOT.exists():
    shutil.rmtree(TEMP_ROOT, ignore_errors=True)
TEMP_ROOT.mkdir(parents=True, exist_ok=True)
FIXTURES = TEMP_ROOT / "fixtures"
DATA_DIR = TEMP_ROOT / "data"

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from fixtures import build_fixtures  # noqa: E402

PASSED = 0
FAILED = 0
BASE = ""
TOKEN = ""


def check(name: str, condition, detail: str = "") -> None:
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print(f"  [OK]   {name}")
    else:
        FAILED += 1
        print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http(path: str, method: str = "GET", body=None, token: str | None = None,
         timeout: float = 30.0):
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    request = urllib.request.Request(BASE + path, data=data, method=method)
    if body is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("X-JDM-Token", token)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as error:
        return error.code, error.read(), dict(error.headers)


def json_http(path: str, method: str = "GET", body=None, token: str | None = None,
              timeout: float = 30.0):
    status, raw, headers = http(path, method, body, token, timeout)
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        payload = None
    return status, payload, headers


def wait_for(description: str, predicate, timeout: float, interval: float = 0.25):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as error:  # noqa: BLE001 - polling helper
            last = error
        time.sleep(interval)
    return last


def main() -> int:
    global BASE, TOKEN
    if not EXE.exists():
        print(f"Executable not found: {EXE}")
        print("Build it with build.bat or the PyInstaller command in tests/exe_test.py.")
        return 1

    build_fixtures(FIXTURES)
    port = free_port()
    BASE = f"http://127.0.0.1:{port}"
    print("JDM Soft packaged executable test")
    print(f"EXE:         {EXE} ({EXE.stat().st_size // (1024 * 1024)} MB)")
    print(f"Base URL:    {BASE}")
    print(f"Data dir:    {DATA_DIR}")
    print(f"Fixtures:    {FIXTURES}")
    print()

    env = os.environ.copy()
    env["JDM_DATA_DIR"] = str(DATA_DIR)
    process = subprocess.Popen([str(EXE), "--no-browser", "--port", str(port)], env=env)
    try:
        print("Startup")
        ready = wait_for("server", lambda: http("/api/ping", timeout=1)[0] == 200, timeout=60)
        check("packaged app starts and answers /api/ping", bool(ready))
        if not ready:
            print("Process exit code:", process.poll())
            return 1

        status, raw, headers = http("/")
        index_html = raw.decode("utf-8", "replace")
        match = re.search(r'name="jdm-token" content="([^"]+)"', index_html)
        TOKEN = match.group(1) if match else ""
        check("bundled index.html is served", status == 200 and "JDM Soft" in index_html)
        check("bundled token is injected", bool(TOKEN) and TOKEN != "__JDM_TOKEN__")
        check("analytics tab is bundled", 'data-page="behaviour"' in index_html)

        for path in ("/style.css", "/app.js", "/favicon.ico", "/logo.svg"):
            status, raw, headers = http(path)
            check(f"bundled asset {path} served", status == 200 and len(raw) > 0, f"status={status}")

        status, bootstrap, _ = json_http("/api/bootstrap", token=TOKEN)
        check("bootstrap works in the packaged app", status == 200 and (bootstrap or {}).get("ok"))
        signatures = (bootstrap or {}).get("signatures", {})
        check("signature database is bundled", signatures.get("count", 0) >= 25, str(signatures))
        status, payload, _ = json_http("/api/behaviour/status", token=TOKEN)
        behaviour = (payload or {}).get("behaviour", {})
        check("behaviour monitor API works", status == 200 and behaviour.get("mode") == "user-mode", str(payload)[:200])
        print()

        print("Scan inside the packaged app")
        status, payload, _ = json_http("/api/settings", method="POST", token=TOKEN, body={
            "auto_quarantine": False,
            "realtime": False,
            "scan_archives": True,
            "max_file_size_mb": 64,
            "notifications": False,
        })
        check("settings saved", status == 200 and (payload or {}).get("ok"))
        status, payload, _ = json_http("/api/scan/start", method="POST", token=TOKEN,
                                       body={"kind": "custom", "path": str(FIXTURES)})
        check("scan starts", status == 200 and (payload or {}).get("scan", {}).get("running"))

        def scan_done():
            _status, data, _headers = json_http("/api/scan/status", token=TOKEN)
            return data.get("scan") if data and not data.get("scan", {}).get("running") else None

        scan = wait_for("scan", scan_done, timeout=90)
        check("scan completes", bool(scan), str(scan)[:200])
        if scan:
            check("scan detects fixtures", len(scan.get("threats", [])) >= 7,
                  f"{len(scan.get('threats', []))} threats")
        print()

        print("Shutdown")
        status, payload, _ = json_http("/api/shutdown", method="POST", token=TOKEN, body={})
        check("shutdown accepted", status == 200 and (payload or {}).get("ok"))
        try:
            code = process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            code = None
        check("packaged process exits cleanly", code == 0, f"return code={code}")
    finally:
        if process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        print()
        print(f"Result: {PASSED} passed, {FAILED} failed")
        if FAILED:
            print(f"Artifacts kept for debugging: {TEMP_ROOT}")
        else:
            shutil.rmtree(TEMP_ROOT, ignore_errors=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    raise SystemExit(main())
