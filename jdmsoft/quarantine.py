"""Quarantine vault: files are XOR-obfuscated so they cannot be executed accidentally."""
from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path

from . import config
from .store import utc_now


def _atomic_write(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _xor(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    key_len = len(key)
    out = bytearray(len(data))
    for index in range(len(data)):
        out[index] = data[index] ^ key[index % key_len]
    return bytes(out)


class Quarantine:
    def __init__(self) -> None:
        config.ensure_dirs()
        self.lock = threading.RLock()
        self.dir = Path(config.QUARANTINE_DIR)
        self.db_path = Path(config.QUARANTINE_DB)
        self.records: list[dict] = self._load()

    def _load(self) -> list[dict]:
        try:
            with open(self.db_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, list) else []
        except (OSError, ValueError):
            return []

    def _save(self) -> None:
        _atomic_write(self.db_path, self.records)

    # ------------------------------------------------------------------ public
    def list(self) -> list[dict]:
        with self.lock:
            public = []
            for record in sorted(self.records, key=lambda r: r.get("quarantined_at", ""), reverse=True):
                item = {k: v for k, v in record.items() if k != "key"}
                public.append(item)
            return public

    def stats(self) -> dict:
        with self.lock:
            return {
                "count": len(self.records),
                "size": sum(int(r.get("size", 0)) for r in self.records),
            }

    def add(self, threat: dict) -> dict:
        source = Path(threat["path"])
        if not source.exists():
            raise FileNotFoundError("Файл уже перемещён или удалён.")
        with self.lock:
            payload = source.read_bytes()
            key = os.urandom(32)
            record_id = uuid.uuid4().hex
            qtn_path = self.dir / f"{record_id}.qtn"
            qtn_path.write_bytes(_xor(payload, key))
            record = {
                "id": record_id,
                "original_path": str(source),
                "file_name": source.name,
                "size": len(payload),
                "sha256": threat.get("sha256", ""),
                "threat_name": threat.get("name", "Обнаружение JDM Soft"),
                "severity": threat.get("severity", "medium"),
                "category": threat.get("category", "suspicious"),
                "engine": threat.get("engine", "Эвристика"),
                "description": threat.get("description", ""),
                "key": key.hex(),
                "mtime": threat.get("mtime", 0),
                "quarantined_at": utc_now(),
            }
            self.records.append(record)
            self._save()
            try:
                try:
                    os.chmod(source, 0o666)
                except OSError:
                    pass
                source.unlink()
            except OSError as exc:
                # Roll back the vault entry so we do not lose track of the file.
                self.records = [r for r in self.records if r["id"] != record_id]
                self._save()
                try:
                    qtn_path.unlink()
                except OSError:
                    pass
                raise OSError(f"Не удалось переместить файл в карантин: {exc}") from exc
            return {k: v for k, v in record.items() if k != "key"}

    def restore(self, record_id: str, as_copy: bool = False) -> dict:
        with self.lock:
            record = next((r for r in self.records if r["id"] == record_id), None)
            if not record:
                raise FileNotFoundError("Запись карантина не найдена.")
            qtn_path = self.dir / f"{record_id}.qtn"
            if not qtn_path.exists():
                raise FileNotFoundError("Файл карантина повреждён или отсутствует.")
            key = bytes.fromhex(record.get("key", ""))
            payload = _xor(qtn_path.read_bytes(), key)
            original = Path(record["original_path"])
            target = original
            if target.exists() or as_copy:
                suffix = target.suffix
                stem = target.stem
                index = 1
                while True:
                    candidate = target.with_name(f"{stem} (восстановлен{'' if index == 1 else ' ' + str(index)}){suffix}")
                    if not candidate.exists():
                        target = candidate
                        break
                    index += 1
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            if record.get("mtime"):
                try:
                    os.utime(target, (record["mtime"], record["mtime"]))
                except OSError:
                    pass
            try:
                qtn_path.unlink()
            except OSError:
                pass
            self.records = [r for r in self.records if r["id"] != record_id]
            self._save()
            return {"restored_to": str(target), "record": {k: v for k, v in record.items() if k != "key"}}

    def delete(self, record_id: str) -> bool:
        with self.lock:
            record = next((r for r in self.records if r["id"] == record_id), None)
            if not record:
                return False
            qtn_path = self.dir / f"{record_id}.qtn"
            try:
                qtn_path.unlink(missing_ok=True)
            except OSError:
                pass
            self.records = [r for r in self.records if r["id"] != record_id]
            self._save()
            return True
