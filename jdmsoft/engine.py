"""Local scanning engine with signatures, conservative heuristics and path exclusions."""
from __future__ import annotations

import hashlib
import math
import os
import re
import subprocess
import time
import uuid
import zipfile
from collections import Counter
from pathlib import Path
from threading import Event
import threading

from . import config
from .signatures import SignatureDB
from .store import utc_now

SEVERITY_RANK = {"test": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
RISKY_EXT = {".exe", ".dll", ".sys", ".msi", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".jar", ".lnk", ".docm", ".xlsm", ".zip"}
ARCHIVE_EXT = {".zip", ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}
TEXT_EXT = {".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".txt", ".py", ".psm1"}


def _normal(path: Path | str) -> str:
    return os.path.normcase(os.path.abspath(os.fspath(path)))


def is_excluded(path: Path | str, exclusions: list[str]) -> bool:
    """Match whole files or directory boundaries, never a loose substring."""
    candidate = _normal(path)
    for raw in exclusions:
        if not str(raw).strip():
            continue
        excluded = _normal(str(raw).strip().strip('"'))
        if candidate == excluded or candidate.startswith(excluded + os.sep):
            return True
    return False


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    size = len(data)
    return -sum((n / size) * math.log2(n / size) for n in counts.values())


class Engine:
    """File analysis that keeps heuristic signals advisory unless corroborated."""

    READ_LIMIT = 10 * 1024 * 1024

    def __init__(self, signatures: SignatureDB) -> None:
        self.signatures = signatures
        self._trust_cache: dict[tuple[str, int, int], bool] = {}
        self._trust_lock = threading.Lock()

    def analyze_file(self, path: Path, settings: dict | None = None) -> dict:
        settings = settings or {}
        result = {"path": str(path), "findings": [], "sha256": "", "size": 0, "mtime": 0.0}
        try:
            if not path.is_file() or path.is_symlink():
                return result
            if is_excluded(path, list(settings.get("exclusions", []))):
                result["skipped"] = "excluded"
                return result
            stat = path.stat()
            result.update({"size": stat.st_size, "mtime": stat.st_mtime})
            max_size = max(1, min(int(settings.get("max_file_size_mb", 64)), 512)) * 1024 * 1024
            if stat.st_size > max_size:
                result["skipped"] = "too_large"
                return result
            with path.open("rb") as source:
                data = source.read(min(self.READ_LIMIT, stat.st_size))
            digest = hashlib.sha256(data).hexdigest() if stat.st_size <= self.READ_LIMIT else self._hash_file(path)
            result["sha256"] = digest
            ext = path.suffix.lower().lstrip(".")
            findings = []
            known = self.signatures.match_hash(digest)
            if known:
                known["confidence"] = "confirmed"
                findings.append(known)
            text = data.decode("utf-8", "ignore") if path.suffix.lower() in TEXT_EXT else None
            signature_hits = self.signatures.match_bytes(data, ext, text)
            for hit in signature_hits:
                hit["confidence"] = "confirmed"
            findings.extend(signature_hits)
            trusted = bool(settings.get("verify_signatures", True) and self._has_valid_signature(path, stat))
            result["trusted_publisher"] = trusted
            if not trusted:
                heuristic_hits = self._heuristics(path, data, text)
                for hit in heuristic_hits:
                    hit["confidence"] = "review"
                findings.extend(heuristic_hits)
            if settings.get("scan_archives") and path.suffix.lower() in ARCHIVE_EXT:
                archive_hits = self._archive_findings(path)
                for hit in archive_hits:
                    hit["confidence"] = "confirmed" if hit.get("engine") == "Сигнатура" else "review"
                findings.extend(archive_hits)
            if settings.get("verified_only", True):
                findings = [item for item in findings if item.get("confidence") == "confirmed"]
            result["findings"] = self._dedupe(findings)
        except (OSError, ValueError, zipfile.BadZipFile) as exc:
            result["error"] = str(exc)
        return result

    def _has_valid_signature(self, path: Path, stat) -> bool:
        """Verify Windows Authenticode once per file revision with a short timeout."""
        if os.name != "nt" or path.suffix.lower() not in {".exe", ".dll", ".sys", ".msi"}:
            return False
        key = (_normal(path), stat.st_size, stat.st_mtime_ns)
        with self._trust_lock:
            cached = self._trust_cache.get(key)
        if cached is not None:
            return cached
        command = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "(Get-AuthenticodeSignature -LiteralPath $args[0]).Status", str(path)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=5,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            trusted = completed.returncode == 0 and completed.stdout.strip().lower() == "valid"
        except (OSError, subprocess.TimeoutExpired):
            trusted = False
        with self._trust_lock:
            if len(self._trust_cache) > 3000:
                self._trust_cache.clear()
            self._trust_cache[key] = trusted
        return trusted

    @staticmethod
    def _dedupe(findings: list[dict]) -> list[dict]:
        unique: dict[tuple[str, str], dict] = {}
        for item in findings:
            key = (str(item.get("name")), str(item.get("signature_id", "")))
            unique[key] = item
        return list(unique.values())

    @staticmethod
    def _hash_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _heuristics(self, path: Path, data: bytes, text: str | None) -> list[dict]:
        """Only report meaningful script behaviour; packed files alone are not malware."""
        findings: list[dict] = []
        suffix = path.suffix.lower()
        if text is not None:
            low = text.lower()
            signals = [
                "-enc" in low or "encodedcommand" in low,
                "frombase64string" in low,
                "invoke-expression" in low or "iex " in low,
                "downloadstring(" in low or "downloadfile(" in low,
                "wscript.shell" in low and "run(" in low,
            ]
            # A single administrative command is common. Escalate only a combination.
            if sum(signals) >= 2:
                findings.append({
                    "name": "Suspicious.Script.Obfuscated",
                    "severity": "medium",
                    "category": "heuristic",
                    "engine": "Эвристика",
                    "description": "Скрипт сочетает обфускацию и выполнение/загрузку команд. Проверьте источник перед запуском.",
                    "signature_id": "HEUR.SCRIPT.OBFUSCATED",
                })
        # Entropy is intentionally informational: many legitimate network tools are packed.
        if suffix in {".exe", ".dll", ".sys"} and len(data) >= 64 * 1024 and _entropy(data[:256 * 1024]) > 7.85:
            findings.append({
                "name": "Packed.Binary.Review",
                "severity": "low",
                "category": "packed",
                "engine": "Эвристика",
                "description": "Файл сжат или упакован. Это не является вирусом само по себе; требуется проверка происхождения.",
                "signature_id": "HEUR.PACKED.REVIEW",
            })
        return findings

    def _archive_findings(self, path: Path) -> list[dict]:
        findings: list[dict] = []
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > 1500:
                return [{"name": "Archive.TooManyFiles", "severity": "low", "category": "archive", "engine": "Архив", "description": "Архив содержит слишком много объектов; содержимое не анализировалось полностью.", "signature_id": "ARCHIVE.MANY.FILES"}]
            for entry in entries[:300]:
                if entry.is_dir() or entry.file_size > 10 * 1024 * 1024:
                    continue
                sample = archive.read(entry)[:self.READ_LIMIT]
                hits = self.signatures.match_bytes(sample, Path(entry.filename).suffix.lower().lstrip("."))
                for hit in hits:
                    hit = dict(hit)
                    hit["description"] = f"В архиве {entry.filename}: {hit.get('description', '')}".strip()
                    findings.append(hit)
        return findings

    def scan(self, targets: list[str], settings: dict, total: int | None = None, cancel: Event | None = None,
             on_progress=None, on_threat=None) -> dict:
        started = time.monotonic()
        threats: list[dict] = []
        scanned = errors = skipped = infected = suspicious = 0
        for path in self._iter_files(targets, settings, cancel):
            if cancel and cancel.is_set():
                break
            outcome = self.analyze_file(path, settings)
            if outcome.get("skipped"):
                skipped += 1
                continue
            if outcome.get("error"):
                errors += 1
                continue
            scanned += 1
            for finding in outcome["findings"]:
                severity = finding.get("severity", "medium")
                threat = {"id": uuid.uuid4().hex, "path": outcome["path"], "file_name": path.name,
                          "name": finding["name"], "severity": severity, "category": finding.get("category", "suspicious"),
                          "engine": finding.get("engine", "Эвристика"), "description": finding.get("description", ""),
                          "signature_id": finding.get("signature_id"), "sha256": outcome["sha256"], "size": outcome["size"],
                          "mtime": outcome["mtime"], "verdict": "infected" if SEVERITY_RANK.get(severity, 0) >= 3 else "suspicious",
                          "action": "detected", "detected_at": utc_now(), "source": "scan"}
                threats.append(threat)
                if threat["verdict"] == "infected": infected += 1
                else: suspicious += 1
                if on_threat:
                    on_threat(threat)
            if on_progress:
                on_progress(scanned, total, str(path), len(threats), time.monotonic() - started, scanned + skipped + errors)
        return {"started_at": utc_now(), "duration": round(time.monotonic() - started, 2), "scanned": scanned,
                "errors": errors, "skipped": skipped, "threats": threats, "infected_files": infected,
                "suspicious_files": suspicious, "total": total, "cancelled": bool(cancel and cancel.is_set())}

    def _iter_files(self, targets: list[str], settings: dict, cancel: Event | None):
        exclusions = list(settings.get("exclusions", [])) + [str(config.DATA_DIR), str(config.QUARANTINE_DIR)]
        for target in targets:
            root = Path(target)
            if root.is_file():
                if not is_excluded(root, exclusions):
                    yield root
                continue
            for base, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=lambda _e: None):
                if cancel and cancel.is_set(): return
                dirs[:] = [d for d in dirs if d.lower() not in config.SKIP_DIR_NAMES and not is_excluded(Path(base) / d, exclusions)]
                for name in files:
                    candidate = Path(base) / name
                    if name.lower() not in config.SKIP_FILE_NAMES and not is_excluded(candidate, exclusions):
                        yield candidate


def count_files(targets: list[str], settings: dict, time_budget: float = 2.5) -> int | None:
    engine = Engine(SignatureDB())
    started = time.monotonic()
    count = 0
    for _ in engine._iter_files(targets, settings, None):
        count += 1
        if time.monotonic() - started > time_budget:
            return None
    return count
