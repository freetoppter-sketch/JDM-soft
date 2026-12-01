"""Windows system posture audit (Defender, firewall, autoruns, tasks, hosts, UAC)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import winreg
from pathlib import Path

from . import config
from .store import utc_now

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

SUSPICIOUS_ACTION = re.compile(
    r"(?i)("
    r"powershell(\.exe)?[^|]{0,120}(-enc|-encodedcommand|hidden)|"
    r"mshta(\.exe)?\s+(https?://|javascript:|vbscript:)|"
    r"(wscript|cscript)(\.exe)?[^|]{0,120}(\\temp\\|\\appdata\\|https?://)|"
    r"cmd(\.exe)?\s+/c[^|]{0,160}(https?://|powershell|bitsadmin)|"
    r"(rundll32|regsvr32)(\.exe)?[^|]{0,120}(https?://|\\temp\\)|"
    r"[a-z]:\\(users|windows\\temp|programdata)[^|]{0,160}\.(exe|scr|bat|cmd|vbs|js|ps1)"
    r")"
)
RUN_KEYS = [
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]
AV_DOMAINS = ("microsoft.com", "windowsupdate.com", "defender", "windows.com")


def _powershell(script: str, timeout: int = 25) -> str:
    command = (
        "$ProgressPreference='SilentlyContinue';"
        "$OutputEncoding=[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
        "$ErrorActionPreference='SilentlyContinue';" + script
    )
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", command],
        capture_output=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )
    return proc.stdout.decode("utf-8", "replace").strip()


def _powershell_json(script: str, timeout: int = 25):
    output = _powershell(script, timeout=timeout)
    if not output:
        return None
    # Strip possible CLIXML noise before/after the JSON payload.
    start = min([idx for idx in (output.find("{"), output.find("[")) if idx >= 0], default=-1)
    if start > 0:
        output = output[start:]
    try:
        return json.loads(output)
    except ValueError:
        return None


def _status(ok: bool | None, warn: bool = False) -> str:
    if ok is None:
        return "unknown"
    if warn:
        return "warn"
    return "ok" if ok else "risk"


class SystemAudit:
    def __init__(self, store) -> None:
        self.store = store
        self.lock = threading.RLock()
        self.result: dict | None = None
        self.running = False
        self.error: str | None = None

    # ------------------------------------------------------------------ cache/api
    def status(self) -> dict:
        with self.lock:
            result = dict(self.result) if self.result else None
        return {
            "running": self.running,
            "error": self.error,
            "result": result,
        }

    def run_async(self) -> dict:
        with self.lock:
            if self.running:
                return self.status()
            self.running = True
            self.error = None
        thread = threading.Thread(target=self._run, name="jdmsoft-audit", daemon=True)
        thread.start()
        return self.status()

    # ------------------------------------------------------------------ checks
    def _run(self) -> None:
        started = time.monotonic()
        checks: list[dict] = []
        findings: list[dict] = []
        try:
            try:
                checks.append(self._check_defender(findings))
            except Exception as exc:
                checks.append(self._unknown("defender", "Microsoft Defender", str(exc)))
            try:
                checks.append(self._check_firewall(findings))
            except Exception as exc:
                checks.append(self._unknown("firewall", "Брандмауэр Windows", str(exc)))
            try:
                checks.append(self._check_uac(findings))
            except Exception as exc:
                checks.append(self._unknown("uac", "Контроль учётных записей (UAC)", str(exc)))
            try:
                checks.append(self._check_autoruns(findings))
            except Exception as exc:
                checks.append(self._unknown("autorun", "Автозагрузка", str(exc)))
            try:
                checks.append(self._check_tasks(findings))
            except Exception as exc:
                checks.append(self._unknown("tasks", "Планировщик заданий", str(exc)))
            try:
                checks.append(self._check_hosts(findings))
            except Exception as exc:
                checks.append(self._unknown("hosts", "Файл hosts", str(exc)))
        finally:
            score = 100
            issues = 0
            for check in checks:
                if check["status"] == "risk":
                    score -= 18
                    issues += 1
                elif check["status"] == "warn":
                    score -= 7
                    issues += 1
            score = max(5, min(100, score))
            result = {
                "checked_at": utc_now(),
                "score": score,
                "issues": issues,
                "duration": round(time.monotonic() - started, 2),
                "checks": checks,
                "findings": findings[:100],
            }
            with self.lock:
                self.result = result
                self.running = False
            self.store.add_log("info", f"Проверка системы завершена: оценка {score}/100, замечаний {issues}.")
            self.store.bus.publish("audit_done", score=score, issues=issues)

    @staticmethod
    def _unknown(check_id: str, title: str, error: str) -> dict:
        return {
            "id": check_id,
            "title": title,
            "status": "unknown",
            "value": "Не удалось проверить",
            "details": [error[:300]],
            "recommendation": "",
        }

    def _check_defender(self, findings: list[dict]) -> dict:
        data = _powershell_json(
            "$s=Get-MpComputerStatus;"
            "if($s){[pscustomobject]@{AMServiceEnabled=$s.AMServiceEnabled;"
            "AntivirusEnabled=$s.AntivirusEnabled;RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled;"
            "SignatureVersion=$s.AntivirusSignatureVersion;"
            "SignatureUpdated=if($s.AntivirusSignatureLastUpdated){$s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm')}else{$null};"
            "Exclusions=@((Get-MpPreference).ExclusionPath)} | ConvertTo-Json -Compress}"
        )
        if not isinstance(data, dict):
            return {
                "id": "defender",
                "title": "Microsoft Defender",
                "status": "unknown",
                "value": "Статус недоступен",
                "details": ["Не удалось получить данные от Get-MpComputerStatus."],
                "recommendation": "Проверьте, что служба Windows Security работает.",
            }
        enabled = bool(data.get("AntivirusEnabled"))
        rtp = bool(data.get("RealTimeProtectionEnabled"))
        exclusions = [str(x) for x in (data.get("Exclusions") or []) if str(x).strip()]
        details = [
            f"Антивирус: {'включён' if enabled else 'выключен'}",
            f"Защита в реальном времени: {'включена' if rtp else 'выключена'}",
            f"Версия сигнатур: {data.get('SignatureVersion') or '—'}",
            f"Обновлены: {data.get('SignatureUpdated') or '—'}",
        ]
        risk = not enabled or not rtp
        warn = len(exclusions) > 3
        if exclusions:
            details.append(f"Исключений в Defender: {len(exclusions)}")
            if warn:
                findings.append({
                    "title": "Подозрительно много исключений Defender",
                    "severity": "medium",
                    "description": "Злоумышленники добавляют папки в исключения, чтобы скрыть вредоносные файлы: "
                                   + "; ".join(exclusions[:5]),
                })
        if risk:
            findings.append({
                "title": "Защита Microsoft Defender ослаблена",
                "severity": "high",
                "description": "Антивирус или защита в реальном времени отключены. Включите их в Параметрах Windows.",
            })
        return {
            "id": "defender",
            "title": "Microsoft Defender",
            "status": "risk" if risk else ("warn" if warn else "ok"),
            "value": ("Отключён" if not enabled else "Защита ослаблена" if not rtp else "Активен"),
            "details": details,
            "recommendation": "Включите защиту в реальном времени и обновите сигнатуры Defender." if (risk or warn) else "Защита работает штатно.",
        }

    def _check_firewall(self, findings: list[dict]) -> dict:
        data = _powershell_json("Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress")
        profiles = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        if not profiles:
            return self._unknown("firewall", "Брандмауэр Windows", "Get-NetFirewallProfile не вернул данные.")
        names = {"Domain": "Домен", "Private": "Частный", "Public": "Общий"}
        disabled = [names.get(p.get("Name"), p.get("Name")) for p in profiles if not p.get("Enabled")]
        details = [f"{names.get(p.get('Name'), p.get('Name'))}: {'включён' if p.get('Enabled') else 'выключен'}" for p in profiles]
        if disabled:
            findings.append({
                "title": "Брандмауэр отключён",
                "severity": "high",
                "description": "Отключены профили: " + ", ".join(str(x) for x in disabled),
            })
        return {
            "id": "firewall",
            "title": "Брандмауэр Windows",
            "status": "risk" if disabled else "ok",
            "value": "Отключён" if disabled else "Активен",
            "details": details,
            "recommendation": "Включите брандмауэр для всех профилей сети." if disabled else "Все профили защищены.",
        }

    def _check_uac(self, findings: list[dict]) -> dict:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as key:
                enable_lua = int(winreg.QueryValueEx(key, "EnableLUA")[0])
                consent = int(winreg.QueryValueEx(key, "ConsentPromptBehaviorAdmin")[0])
        except OSError:
            return self._unknown("uac", "Контроль учётных записей (UAC)", "Не удалось прочитать параметры UAC.")
        risk = enable_lua == 0
        warn = consent == 0
        if risk:
            findings.append({
                "title": "UAC отключён",
                "severity": "high",
                "description": "Контроль учётных записей отключён — программы получают права администратора без запроса.",
            })
        return {
            "id": "uac",
            "title": "Контроль учётных записей (UAC)",
            "status": "risk" if risk else ("warn" if warn else "ok"),
            "value": "Отключён" if risk else ("Без запроса для админов" if warn else "Включён"),
            "details": [f"EnableLUA = {enable_lua}", f"ConsentPromptBehaviorAdmin = {consent}"],
            "recommendation": "Не отключайте UAC: он мешает вредоносным программам повышать права." if risk else "",
        }

    def _check_autoruns(self, findings: list[dict]) -> dict:
        entries: list[dict] = []
        for hive, path in RUN_KEYS:
            try:
                with winreg.OpenKey(hive, path) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        entries.append({"name": name, "value": str(value), "source": path})
                        index += 1
            except OSError:
                continue
        startup = config.startup_folder()
        startup_files: list[str] = []
        if startup.is_dir():
            for item in startup.iterdir():
                if item.is_file() and item.suffix.lower() in (".lnk", ".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr"):
                    startup_files.append(item.name)
                    entries.append({"name": item.name, "value": str(item), "source": "Startup"})
        suspicious = [e for e in entries if SUSPICIOUS_ACTION.search(e["value"])]
        details = [f"{e['name']}: {e['value'][:180]}" for e in entries[:12]]
        if suspicious:
            details.extend(f"⚠ {e['name']}: {e['value'][:180]}" for e in suspicious[:8])
            findings.append({
                "title": "Подозрительная автозагрузка",
                "severity": "high",
                "description": "В автозапуске найдены команды, характерные для вредоносных программ: "
                               + "; ".join(f"{e['name']} → {e['value'][:80]}" for e in suspicious[:4]),
            })
        elif len(entries) > 18:
            findings.append({
                "title": "Много записей автозагрузки",
                "severity": "low",
                "description": f"Найдено {len(entries)} элементов автозагрузки. Проверьте незнакомые вручную.",
            })
        return {
            "id": "autorun",
            "title": "Автозагрузка",
            "status": "risk" if suspicious else "ok",
            "value": f"{len(entries)} элементов" + (f", подозрительных: {len(suspicious)}" if suspicious else ""),
            "details": details or ["Записей автозагрузки не найдено."],
            "recommendation": "Удалите незнакомые записи автозагрузки через Диспетчер задач → Автозагрузка." if suspicious else "",
            "count": len(entries),
        }

    def _check_tasks(self, findings: list[dict]) -> dict:
        data = _powershell_json(
            "$tasks=Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*'};"
            "$out=foreach($t in $tasks){$a=($t.Actions | ForEach-Object {\"$($_.Execute) $($_.Arguments)\"}) -join ' | ';"
            "[pscustomobject]@{name=$t.TaskName;path=$t.TaskPath;action=$a}};"
            "$out | ConvertTo-Json -Compress -Depth 3",
            timeout=35,
        )
        tasks = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
        if not tasks:
            return {
                "id": "tasks",
                "title": "Планировщик заданий",
                "status": "unknown",
                "value": "Нет данных",
                "details": ["Задания не найдены или не удалось получить список."],
                "recommendation": "",
            }
        suspicious = [t for t in tasks if t.get("action") and SUSPICIOUS_ACTION.search(str(t.get("action")))]
        details = [
            f"{t.get('name', '?')}: {str(t.get('action', ''))[:160]}" for t in tasks[:10]
        ]
        if suspicious:
            details.extend(f"⚠ {t.get('name')}: {str(t.get('action'))[:160]}" for t in suspicious[:8])
            findings.append({
                "title": "Подозрительные задания в планировщике",
                "severity": "high",
                "description": "Задания запускают скрипты или файлы из подозрительных мест: "
                               + "; ".join(str(t.get("name")) for t in suspicious[:5]),
            })
        return {
            "id": "tasks",
            "title": "Планировщик заданий",
            "status": "risk" if suspicious else "ok",
            "value": f"{len(tasks)} активных" + (f", подозрительных: {len(suspicious)}" if suspicious else ""),
            "details": details,
            "recommendation": "Проверьте незнакомые задания в Планировщике заданий Windows." if suspicious else "",
            "count": len(tasks),
        }

    def _check_hosts(self, findings: list[dict]) -> dict:
        hosts = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
        try:
            lines = hosts.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return self._unknown("hosts", "Файл hosts", "Не удалось прочитать файл hosts.")
        entries: list[str] = []
        blocked_av = False
        for line in lines:
            clean = line.split("#", 1)[0].strip()
            if not clean:
                continue
            parts = clean.split()
            if len(parts) >= 2:
                entries.append(clean)
                joined = " ".join(parts[1:]).lower()
                if any(domain in joined for domain in AV_DOMAINS) and not parts[0].startswith("127."):
                    blocked_av = True
        risk = blocked_av
        if risk:
            findings.append({
                "title": "Файл hosts блокирует обновления защиты",
                "severity": "high",
                "description": "Обнаружены перенаправления доменов Microsoft/обновлений. Это может мешать обновлению антивируса.",
            })
        elif entries:
            findings.append({
                "title": "Пользовательские записи в файле hosts",
                "severity": "low",
                "description": f"В файле hosts найдено активных записей: {len(entries)}. "
                               "Незнакомые записи могут перенаправлять трафик — проверьте их вручную.",
            })
        return {
            "id": "hosts",
            "title": "Файл hosts",
            "status": "risk" if risk else ("warn" if entries else "ok"),
            "value": "Подмена доменов" if risk else (f"{len(entries)} записей" if entries else "Чисто"),
            "details": entries[:10] or ["Пользовательских записей нет."],
            "recommendation": "Проверьте файл hosts: незнакомые записи могут перенаправлять трафик." if (entries or risk) else "",
        }
