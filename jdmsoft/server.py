"""Local HTTP server, JSON API, SSE events and static UI."""
from __future__ import annotations

import csv
import getpass
import hmac
import html
import io
import json
import os
import platform
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from . import config
from .audit import SystemAudit
from .engine import Engine
from .quarantine import Quarantine
from .scanner import ScanManager
from .signatures import SignatureDB
from .store import Store, utc_now

MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".json": "application/json; charset=utf-8",
}

ROUTES = {
    ("GET", "/api/bootstrap"): "api_bootstrap",
    ("GET", "/api/scan/status"): "api_scan_status",
    ("POST", "/api/scan/start"): "api_scan_start",
    ("POST", "/api/scan/cancel"): "api_scan_cancel",
    ("POST", "/api/threats/action"): "api_threats_action",
    ("GET", "/api/quarantine"): "api_quarantine_list",
    ("POST", "/api/quarantine/restore"): "api_quarantine_restore",
    ("POST", "/api/quarantine/delete"): "api_quarantine_delete",
    ("GET", "/api/settings"): "api_settings_get",
    ("POST", "/api/settings"): "api_settings_set",
    ("POST", "/api/monitor/toggle"): "api_monitor_toggle",
    ("GET", "/api/monitor/status"): "api_monitor_status",
    ("GET", "/api/behaviour/status"): "api_behaviour_status",
    ("GET", "/api/signatures"): "api_signatures",
    ("POST", "/api/signatures/custom"): "api_signatures_custom",
    ("POST", "/api/signatures/test"): "api_signatures_test",
    ("POST", "/api/signatures/import"): "api_signatures_import",
    ("GET", "/api/signatures/export"): "api_signatures_export",
    ("GET", "/api/audit"): "api_audit_get",
    ("POST", "/api/audit/run"): "api_audit_run",
    ("GET", "/api/history"): "api_history",
    ("GET", "/api/logs"): "api_logs",
    ("GET", "/api/logs/export"): "api_logs_export",
    ("GET", "/api/report"): "api_report",
    ("POST", "/api/browse"): "api_browse",
    ("POST", "/api/open-data"): "api_open_data",
    ("POST", "/api/sandbox/launch"): "api_sandbox_launch",
    ("POST", "/api/shutdown"): "api_shutdown",
}


class AppContext:
    def __init__(self, store: Store, db: SignatureDB, engine: Engine, quarantine: Quarantine,
                 scanner: ScanManager, monitor, behaviour, audit: SystemAudit, token: str, port: int) -> None:
        self.store = store
        self.db = db
        self.engine = engine
        self.quarantine = quarantine
        self.scanner = scanner
        self.monitor = monitor
        self.behaviour = behaviour
        self.audit = audit
        self.token = token
        self.port = port
        self.stop_event = threading.Event()

    def bootstrap(self) -> dict:
        audit_status = self.audit.status()
        audit_result = audit_status.get("result") or {}
        audit_summary = None
        if audit_status.get("running"):
            audit_summary = {"running": True}
        elif audit_result:
            defender = next(
                (check for check in audit_result.get("checks", []) if check.get("id") == "defender"),
                None,
            )
            audit_summary = {
                "running": False,
                "score": audit_result.get("score"),
                "issues": audit_result.get("issues"),
                "checked_at": audit_result.get("checked_at"),
                "defender": defender.get("status") if defender else None,
            }
        return {
            "ok": True,
            "app": {
                "name": config.APP_NAME,
                "version": config.APP_VERSION,
                "tagline": config.APP_TAGLINE,
                "vendor": config.APP_VENDOR,
                "port": self.port,
                "uptime": self.store.uptime(),
                "data_dir": str(config.DATA_DIR),
                "hostname": socket.gethostname(),
                "user": getpass.getuser(),
                "os": platform.platform(),
                "frozen": config.FROZEN,
                "sandbox_available": _sandbox_exe() is not None,
            },
            "settings": dict(self.store.settings),
            "scan": self.scanner.status(),
            "monitor": self.monitor.status(),
            "behaviour": self.behaviour.status(),
            "quarantine": self.quarantine.stats(),
            "signatures": self.db.info(),
            "history": self.store.history_public(15),
            "events": self.store.bus.snapshot(40),
            "audit": audit_summary,
            "server_time": utc_now(),
        }


class Handler(BaseHTTPRequestHandler):
    ctx: AppContext
    server_version = "JDMSoft/1.0"
    protocol_version = "HTTP/1.1"

    # ------------------------------------------------------------------ plumbing
    def log_message(self, fmt, *args):  # noqa: A003 - quiet logs
        return

    def _send(self, status: int, body: bytes, content_type: str, extra_headers: dict | None = None,
              cache: bool = False) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if not cache:
            self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json({"ok": False, "error": message}, status)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        if length > 2 * 1024 * 1024:
            raise ValueError("Слишком большой запрос.")
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ValueError("Некорректный JSON.")
        if not isinstance(payload, dict):
            raise ValueError("Ожидался JSON-объект.")
        return payload

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        return host in {
            f"127.0.0.1:{self.ctx.port}", f"localhost:{self.ctx.port}",
            f"[::1]:{self.ctx.port}", "127.0.0.1", "localhost",
        }

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        try:
            parsed = urlparse(origin)
        except ValueError:
            return False
        host = (parsed.hostname or "").lower()
        return host in ("127.0.0.1", "localhost", "::1") and parsed.port == self.ctx.port

    def _token_ok(self, parsed) -> bool:
        token = self.headers.get("X-JDM-Token")
        if not token:
            values = parse_qs(parsed.query).get("token")
            token = values[0] if values else ""
        return bool(token) and hmac.compare_digest(str(token), self.ctx.token)

    # ------------------------------------------------------------------ routing
    def do_GET(self):  # noqa: N802
        self._dispatch("GET")

    def do_POST(self):  # noqa: N802
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._host_ok():
            self._error(403, "Недопустимый Host.")
            return
        if path in ("/", "/index.html"):
            self._serve_index()
            return
        if path == "/favicon.ico":
            self._serve_static("favicon.ico")
            return
        if path in ("/app.js", "/style.css", "/logo.svg"):
            self._serve_static(path.lstrip("/"))
            return
        if path == "/api/ping":
            self._json({"ok": True, "app": config.APP_ID, "version": config.APP_VERSION})
            return
        if not path.startswith("/api/"):
            self._error(404, "Не найдено.")
            return
        if not self._token_ok(parsed):
            self._error(403, "Нет доступа. Перезапустите JDM Soft.")
            return
        if method == "POST" and not self._origin_ok():
            self._error(403, "Запрос с чужого origin отклонён.")
            return
        if path == "/api/events":
            self._sse()
            return
        name = ROUTES.get((method, path))
        if not name:
            self._error(404, "Неизвестный метод API.")
            return
        try:
            getattr(self, name)(parsed)
        except ValueError as exc:
            self._error(400, str(exc))
        except FileNotFoundError as exc:
            self._error(404, str(exc))
        except RuntimeError as exc:
            self._error(409, str(exc))
        except Exception as exc:  # pragma: no cover - defensive
            self.ctx.store.add_log("error", f"Ошибка API {path}: {exc}")
            self._error(500, f"Внутренняя ошибка: {exc}")

    # ------------------------------------------------------------------ static
    def _serve_index(self) -> None:
        try:
            raw = (config.UI_DIR / "index.html").read_text(encoding="utf-8")
        except OSError as exc:
            self._error(500, f"Интерфейс не найден: {exc}")
            return
        raw = raw.replace("__JDM_TOKEN__", self.ctx.token).replace("__JDM_VERSION__", config.APP_VERSION)
        headers = {
            "Content-Security-Policy": (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; "
                "form-action 'none'; frame-ancestors 'none'"
            ),
            "X-Frame-Options": "DENY",
        }
        self._send(200, raw.encode("utf-8"), "text/html; charset=utf-8", headers)

    def _serve_static(self, name: str) -> None:
        if name not in ("app.js", "style.css", "favicon.ico", "logo.svg"):
            self._error(404, "Не найдено.")
            return
        path = config.UI_DIR / name
        try:
            body = path.read_bytes()
        except OSError:
            self._error(404, "Файл не найден.")
            return
        content_type = MIME.get(path.suffix.lower(), "application/octet-stream")
        self._send(200, body, content_type, cache=True)

    # ------------------------------------------------------------------ api: core
    def api_bootstrap(self, parsed) -> None:
        self._json(self.ctx.bootstrap())

    def api_scan_status(self, parsed) -> None:
        self._json({"ok": True, "scan": self.ctx.scanner.status()})

    def api_behaviour_status(self, parsed) -> None:
        self._json({"ok": True, "behaviour": self.ctx.behaviour.status()})

    def api_scan_start(self, parsed) -> None:
        body = self._body()
        kind = str(body.get("kind") or "quick")
        path = body.get("path")
        scan = self.ctx.scanner.start(kind, str(path) if path else None)
        self._json({"ok": True, "scan": scan})

    def api_scan_cancel(self, parsed) -> None:
        self._json({"ok": True, "scan": self.ctx.scanner.cancel()})

    def api_threats_action(self, parsed) -> None:
        body = self._body()
        ids = body.get("ids")
        action = str(body.get("action") or "")
        if not isinstance(ids, list) or not ids:
            raise ValueError("Не выбрано ни одного объекта.")
        result = self.ctx.scanner.apply_action([str(x) for x in ids], action)
        self._json({"ok": True, **result})

    # ------------------------------------------------------------------ api: quarantine
    def api_quarantine_list(self, parsed) -> None:
        self._json({
            "ok": True,
            "items": self.ctx.quarantine.list(),
            "stats": self.ctx.quarantine.stats(),
        })

    def api_quarantine_restore(self, parsed) -> None:
        body = self._body()
        record_id = str(body.get("id") or "")
        if not record_id:
            raise ValueError("Не указан идентификатор.")
        restored = self.ctx.quarantine.restore(record_id, bool(body.get("as_copy")))
        self.ctx.store.add_log("success", f"Файл восстановлен: {restored['restored_to']}.")
        self.ctx.store.bus.publish("quarantine_changed")
        self._json({"ok": True, **restored})

    def api_quarantine_delete(self, parsed) -> None:
        body = self._body()
        record_id = str(body.get("id") or "")
        if not record_id:
            raise ValueError("Не указан идентификатор.")
        if not self.ctx.quarantine.delete(record_id):
            raise FileNotFoundError("Запись не найдена.")
        self.ctx.store.add_log("info", "Файл удалён из карантина безвозвратно.")
        self.ctx.store.bus.publish("quarantine_changed")
        self._json({"ok": True})

    # ------------------------------------------------------------------ api: settings/monitor
    def api_settings_get(self, parsed) -> None:
        self._json({"ok": True, "settings": self.ctx.store.settings, "monitor": self.ctx.monitor.status()})

    def api_settings_set(self, parsed) -> None:
        body = self._body()
        previous = dict(self.ctx.store.settings)
        settings = self.ctx.store.update_settings(body)
        monitor_error = None
        try:
            if settings.get("realtime"):
                if not self.ctx.monitor.running:
                    self.ctx.monitor.start()
            else:
                self.ctx.monitor.stop()
        except Exception as exc:
            monitor_error = str(exc)
            self.ctx.store.add_log("warn", f"Мониторинг не запущен: {exc}")
        if settings.get("watch_folders") != previous.get("watch_folders") and self.ctx.monitor.running:
            try:
                self.ctx.monitor.stop(quiet=True)
                self.ctx.monitor.start()
            except Exception as exc:
                monitor_error = str(exc)
        self.ctx.store.add_log("info", "Настройки защиты сохранены.")
        self._json({"ok": True, "settings": settings, "monitor": self.ctx.monitor.status(),
                    "monitor_error": monitor_error})

    def api_monitor_toggle(self, parsed) -> None:
        body = self._body()
        enabled = bool(body.get("enabled"))
        self.ctx.store.settings["realtime"] = enabled
        self.ctx.store.save_settings()
        try:
            if enabled:
                self.ctx.monitor.start()
            else:
                self.ctx.monitor.stop()
        except Exception as exc:
            raise RuntimeError(str(exc))
        self._json({"ok": True, "monitor": self.ctx.monitor.status(), "settings": self.ctx.store.settings})

    def api_monitor_status(self, parsed) -> None:
        self._json({"ok": True, "monitor": self.ctx.monitor.status()})

    # ------------------------------------------------------------------ api: signatures
    def api_signatures(self, parsed) -> None:
        self._json({
            "ok": True,
            "info": self.ctx.db.info(),
            "custom": self.ctx.db.custom_signatures(),
        })

    def api_signatures_custom(self, parsed) -> None:
        body = self._body()
        action = str(body.get("action") or "add")
        if action == "remove":
            if not self.ctx.db.remove_custom(str(body.get("id") or "")):
                raise FileNotFoundError("Правило не найдено.")
            self._json({"ok": True, "info": self.ctx.db.info(), "custom": self.ctx.db.custom_signatures()})
            return
        sig = self.ctx.db.add_custom(body)
        self.ctx.store.add_log("success", f"Добавлено правило: {sig['name']}.")
        self._json({"ok": True, "signature": sig, "info": self.ctx.db.info(),
                    "custom": self.ctx.db.custom_signatures()})

    def api_signatures_test(self, parsed) -> None:
        body = self._body()
        sample = str(body.get("sample") or "")
        if not sample:
            raise ValueError("Введите образец для проверки.")
        hits = self.ctx.db.test_sample(sample[:20000])
        self._json({"ok": True, "hits": hits})

    def api_signatures_import(self, parsed) -> None:
        body = self._body()
        payload = body.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("Ожидался объект базы правил.")
        added = self.ctx.db.import_custom(payload)
        self.ctx.store.add_log("info", f"Импортировано пользовательских правил: {added}.")
        self._json({"ok": True, "added": added, "info": self.ctx.db.info(),
                    "custom": self.ctx.db.custom_signatures()})

    def api_signatures_export(self, parsed) -> None:
        payload = self.ctx.db.export_custom()
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self._send(200, body, "application/json; charset=utf-8", {
            "Content-Disposition": 'attachment; filename="jdmsoft-custom-signatures.json"',
        })

    # ------------------------------------------------------------------ api: audit
    def api_audit_get(self, parsed) -> None:
        self._json({"ok": True, **self.ctx.audit.status()})

    def api_audit_run(self, parsed) -> None:
        status = self.ctx.audit.run_async()
        self._json({"ok": True, **status})

    # ------------------------------------------------------------------ api: logs/history
    def api_history(self, parsed) -> None:
        self._json({"ok": True, "items": self.ctx.store.history_public(60)})

    def api_logs(self, parsed) -> None:
        self._json({
            "ok": True,
            "items": self.ctx.store.logs_public(300),
            "history": self.ctx.store.history_public(30),
        })

    def api_logs_export(self, parsed) -> None:
        buffer = io.StringIO()
        writer = csv.writer(buffer, delimiter=";")
        writer.writerow(["Время (UTC)", "Уровень", "Событие"])
        for item in reversed(self.ctx.store.logs_public(2000)):
            writer.writerow([item["time"], item["level"], item["message"]])
        data = "\ufeff" + buffer.getvalue()
        self._send(200, data.encode("utf-8"), "text/csv; charset=utf-8", {
            "Content-Disposition": 'attachment; filename="jdmsoft-log.csv"',
        })

    # ------------------------------------------------------------------ api: report
    def api_report(self, parsed) -> None:
        scan_id = (parse_qs(parsed.query).get("scan") or [""])[0]
        entry = next((h for h in self.ctx.store.history if h.get("id") == scan_id), None)
        if not entry:
            self._error(404, "Отчёт не найден.")
            return
        body = self._render_report(entry, token=(parse_qs(parsed.query).get("token") or [""])[0])
        self._send(200, body.encode("utf-8"), "text/html; charset=utf-8",
                   {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"})

    @staticmethod
    def _render_report(entry: dict, token: str) -> str:
        def esc(value) -> str:
            return html.escape(str(value if value is not None else ""))

        kind_names = {"quick": "Быстрая", "full": "Полная", "custom": "Выборочная"}
        rows = []
        for threat in entry.get("threats", [])[:500]:
            rows.append(
                "<tr>"
                f"<td>{esc(threat.get('severity'))}</td>"
                f"<td><b>{esc(threat.get('name'))}</b><br><span class=muted>{esc(threat.get('description'))}</span></td>"
                f"<td class=mono>{esc(threat.get('file_name'))}</td>"
                f"<td class=mono>{esc(threat.get('path'))}</td>"
                f"<td>{esc(threat.get('action'))}</td>"
                "</tr>"
            )
        severity_colors = {"critical": "#ff4d6d", "high": "#ff7a45", "medium": "#ffb020",
                           "low": "#7dd3fc", "test": "#c4b5fd"}
        rows_html = "".join(rows) or '<tr><td colspan="5" class="muted">Угроз не обнаружено</td></tr>'
        date = esc(entry.get("finished_at", ""))[:19].replace("T", " ")
        return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><title>JDM Soft — отчёт о проверке</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#0b1118;color:#e6eef8;margin:0;padding:40px}}
.wrap{{max-width:1040px;margin:0 auto}}
h1{{margin:0 0 6px;font-size:28px}} .accent{{color:#b6ff3b}}
.muted{{color:#8899a8}} .mono{{font-family:Consolas,monospace;font-size:12px;word-break:break-all}}
.cards{{display:flex;gap:14px;margin:24px 0;flex-wrap:wrap}}
.card{{background:#121b26;border:1px solid #223141;border-radius:14px;padding:16px 20px;min-width:140px}}
.card b{{display:block;font-size:24px;margin-top:6px}}
table{{width:100%;border-collapse:collapse;background:#121b26;border-radius:14px;overflow:hidden}}
th,td{{padding:10px 14px;border-bottom:1px solid #1d2a38;text-align:left;vertical-align:top;font-size:13px}}
th{{background:#0e1620;color:#9fb0c0;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.4px}}
.sev-critical{{color:#ff4d6d}} .sev-high{{color:#ff7a45}} .sev-medium{{color:#ffb020}}
.footer{{margin-top:24px;font-size:12px;color:#6b7c8c}}
@media print{{body{{background:#fff;color:#000}}}} 
</style></head><body><div class="wrap">
<div class="muted">JDM SOFT • ОТЧЁТ О ПРОВЕРКЕ</div>
<h1>Проверка <span class="accent">{esc(kind_names.get(entry.get('kind'), entry.get('kind')))}</span></h1>
<div class="muted">{date} • {esc(entry.get('path') or 'стандартные области')}</div>
<div class="cards">
<div class="card">Проверено файлов<b>{esc(entry.get('scanned'))}</b></div>
<div class="card">Угроз<b>{esc(entry.get('threats_total'))}</b></div>
<div class="card">Заражено<b>{esc(entry.get('infected'))}</b></div>
<div class="card">Подозрительных<b>{esc(entry.get('suspicious'))}</b></div>
<div class="card">Длительность<b>{esc(entry.get('duration'))} c</b></div>
</div>
<table><thead><tr><th>Уровень</th><th>Обнаружение</th><th>Файл</th><th>Путь</th><th>Действие</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<div class="footer">Сформировано JDM Soft {esc(config.APP_VERSION)} • {esc(entry.get('finished_at'))} • Статус: {esc(entry.get('status'))}</div>
</div></body></html>"""

    # ------------------------------------------------------------------ api: dialogs/system
    def api_browse(self, parsed) -> None:
        body = self._body()
        path = _pick_path(str(body.get("kind") or "folder"))
        self._json({"ok": True, "path": path})

    def api_open_data(self, parsed) -> None:
        try:
            os.startfile(str(config.DATA_DIR))  # type: ignore[attr-defined]
        except Exception as exc:
            raise RuntimeError(f"Не удалось открыть папку: {exc}")
        self._json({"ok": True})

    def api_sandbox_launch(self, parsed) -> None:
        body = self._body()
        raw = str(body.get("path") or "").strip().strip('"')
        if not raw:
            raise ValueError("Выберите файл для изолированной проверки.")
        target = Path(raw)
        if not target.is_file():
            raise FileNotFoundError("Выбранный файл не найден.")
        sandbox = _sandbox_exe()
        if sandbox is None:
            raise RuntimeError(
                "Windows Sandbox не установлен. Включите компонент «Песочница Windows» "
                "в «Компоненты Windows» (требуются права администратора и перезагрузка)."
            )
        config.ensure_dirs()
        folder = target.parent.resolve()
        wsb = config.DATA_DIR / "sample-sandbox.wsb"
        xml = (
            "<Configuration>\n"
            "  <MappedFolders>\n"
            "    <MappedFolder>\n"
            f"      <HostFolder>{html.escape(str(folder), quote=True)}</HostFolder>\n"
            "      <SandboxFolder>C:\\JDM-Sample</SandboxFolder>\n"
            "      <ReadOnly>true</ReadOnly>\n"
            "    </MappedFolder>\n"
            "  </MappedFolders>\n"
            "  <LogonCommand>\n"
            "    <Command>explorer.exe C:\\JDM-Sample</Command>\n"
            "  </LogonCommand>\n"
            "</Configuration>\n"
        )
        wsb.write_text(xml, encoding="utf-8")
        subprocess.Popen([str(sandbox), str(wsb)])
        self.ctx.store.add_log(
            "info", f"Открыта Windows Sandbox с папкой образца (только чтение): {folder}."
        )
        self._json({
            "ok": True,
            "folder": str(folder),
            "sandbox_file": str(wsb),
            "note": "Файл не запускается автоматически. Откройте его вручную внутри песочницы.",
        })

    def api_shutdown(self, parsed) -> None:
        self.ctx.store.add_log("info", "JDM Soft завершает работу по команде пользователя.")
        self._json({"ok": True})
        threading.Timer(0.5, self.ctx.stop_event.set).start()

    # ------------------------------------------------------------------ sse
    def _sse(self) -> None:
        q = self.ctx.store.bus.subscribe()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            self.wfile.write(b": connected to JDM Soft\n\n")
            self.wfile.flush()
            while not self.ctx.stop_event.is_set():
                try:
                    event = q.get(timeout=15)
                    data = json.dumps(event, ensure_ascii=False)
                    self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                except Exception:
                    self.wfile.write(b": ping\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.ctx.store.bus.unsubscribe(q)


def _sandbox_exe() -> Path | None:
    if os.name != "nt":
        return None
    candidate = Path(os.environ.get("WINDIR", r"C:\Windows")) / "System32" / "WindowsSandbox.exe"
    return candidate if candidate.is_file() else None


def _pick_path(kind: str) -> str:
    lock = getattr(_pick_path, "_lock", None)
    if lock is None:
        lock = threading.Lock()
        _pick_path._lock = lock  # type: ignore[attr-defined]
    if not lock.acquire(blocking=False):
        raise RuntimeError("Диалог выбора уже открыт.")
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        try:
            if kind == "file":
                path = filedialog.askopenfilename(title="Выберите файл для проверки")
            else:
                path = filedialog.askdirectory(title="Выберите папку для проверки")
        finally:
            root.destroy()
        return str(path or "")
    except Exception as exc:
        raise RuntimeError(f"Не удалось открыть диалог: {exc}")
    finally:
        lock.release()


def build_server(ctx: AppContext, port: int) -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"ctx": ctx})
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    httpd.daemon_threads = True
    return httpd


def report_url(ctx: AppContext, scan_id: str) -> str:
    return f"http://127.0.0.1:{ctx.port}/api/report?scan={quote(scan_id)}&token={quote(ctx.token)}"


__all__ = ["AppContext", "build_server", "report_url"]
