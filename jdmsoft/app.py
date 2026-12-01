"""Application entry point: wires components, starts the local server and the browser UI."""
from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import secrets
import sys
import threading
import time
import urllib.request
import webbrowser
from logging.handlers import RotatingFileHandler

from . import config
from .audit import SystemAudit
from .behavior import BehaviourMonitor
from .engine import Engine
from .monitor import Monitor
from .quarantine import Quarantine
from .scanner import ScanManager
from .server import AppContext, build_server
from .signatures import SignatureDB
from .store import Store

log = logging.getLogger("jdmsoft")


def setup_logging() -> None:
    config.ensure_dirs()
    root = logging.getLogger("jdmsoft")
    root.setLevel(logging.INFO)
    if root.handlers:
        return
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    file_handler = RotatingFileHandler(config.LOG_FILE, maxBytes=2 * 1024 * 1024,
                                       backupCount=3, encoding="utf-8")
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)
    if sys.stderr is not None:
        console = logging.StreamHandler(sys.stderr)
        console.setFormatter(formatter)
        root.addHandler(console)


def _ping(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=0.7) as response:
            payload = json.loads(response.read().decode("utf-8"))
        return payload.get("app") == config.APP_ID
    except Exception:
        return False


def _fatal(message: str) -> None:
    log.error(message)
    try:
        ctypes.windll.user32.MessageBoxW(None, message, config.APP_NAME, 0x10)
    except Exception:
        pass


def _enable_dpi_awareness() -> None:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="JDM Soft", description="JDM Soft antivirus")
    parser.add_argument("--no-browser", action="store_true", help="не открывать браузер автоматически")
    parser.add_argument("--port", type=int, default=config.DEFAULT_PORT, help="локальный порт UI")
    parser.add_argument("--version", action="store_true", help="показать версию")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.version:
        if sys.stdout is not None:
            print(f"{config.APP_NAME} {config.APP_VERSION}")
        return 0

    setup_logging()
    _enable_dpi_awareness()
    log.info("Запуск %s %s", config.APP_NAME, config.APP_VERSION)
    try:
        store = Store()
        db = SignatureDB()
        engine = Engine(db)
        quarantine = Quarantine()
        scanner = ScanManager(store, engine, quarantine)
        monitor = Monitor(store, engine, quarantine)
        behaviour = BehaviourMonitor(store)
        audit = SystemAudit(store)
        ctx = AppContext(store, db, engine, quarantine, scanner, monitor, behaviour, audit,
                         token=secrets.token_urlsafe(24), port=args.port)
    except Exception as exc:
        _fatal(f"Не удалось инициализировать JDM Soft:\n{exc}")
        return 1

    base_port = args.port
    httpd = None
    for offset in range(config.MAX_PORT_TRIES):
        port = base_port + offset
        if _ping(port):
            url = f"http://127.0.0.1:{port}/"
            log.info("JDM Soft уже запущен, открываю %s", url)
            if not args.no_browser:
                webbrowser.open(url)
            return 0
        ctx.port = port
        try:
            httpd = build_server(ctx, port)
            break
        except OSError:
            continue
    if httpd is None:
        _fatal("Все локальные порты заняты. Закройте другие приложения и попробуйте снова.")
        return 1

    server_thread = threading.Thread(target=httpd.serve_forever, name="jdmsoft-http", daemon=True)
    server_thread.start()
    url = f"http://127.0.0.1:{ctx.port}/"
    store.add_log("success", f"{config.APP_NAME} {config.APP_VERSION} запущен. Интерфейс: {url}")
    log.info("Сервер запущен на %s", url)

    if not args.no_browser:
        threading.Timer(0.3, lambda: webbrowser.open(url)).start()

    # Background posture audit so the dashboard already has Defender/firewall data.
    threading.Timer(1.5, audit.run_async).start()

    if store.settings.get("realtime"):
        try:
            monitor.start()
        except Exception as exc:
            log.warning("Мониторинг не запущен: %s", exc)
            store.add_log("warn", f"Мониторинг не запущен: {exc}")
    behaviour.start()

    try:
        while not ctx.stop_event.wait(0.5):
            pass
    except KeyboardInterrupt:
        log.info("Получен Ctrl+C, завершение работы.")
    finally:
        try:
            monitor.stop(quiet=True)
        except Exception:
            pass
        behaviour.stop()
        try:
            httpd.shutdown()
        except Exception:
            pass
        try:
            httpd.server_close()
        except Exception:
            pass
        log.info("JDM Soft остановлен.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
