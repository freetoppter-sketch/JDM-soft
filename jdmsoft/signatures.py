"""Signature database: built-in + user-defined rules."""
from __future__ import annotations

import json
import re
import threading
import uuid
from pathlib import Path

from . import config

SEVERITIES = ("low", "medium", "high", "critical", "test")
KINDS = ("text", "regex", "hex")


def _read(path: Path, fallback: dict) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else fallback
    except (OSError, ValueError):
        return fallback


class SignatureDB:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.base_path = Path(config.BASE_SIGNATURES)
        self.custom_path = Path(config.CUSTOM_SIGS_PATH)
        self.base: dict = _read(self.base_path, {"signatures": [], "hashes": []})
        self.custom: dict = _read(self.custom_path, {"signatures": [], "hashes": []})
        self._compiled: list[dict] = []
        self._hashes: dict[str, dict] = {}
        self.reload()

    # ------------------------------------------------------------------ loading
    def reload(self) -> None:
        with self.lock:
            compiled: list[dict] = []
            hashes: dict[str, dict] = {}
            for source, payload in (("base", self.base), ("custom", self.custom)):
                for raw in payload.get("signatures", []) or []:
                    item = self._compile_sig(raw, source)
                    if item:
                        compiled.append(item)
                for raw in payload.get("hashes", []) or []:
                    digest = str(raw.get("sha256", "")).strip().lower()
                    if re.fullmatch(r"[0-9a-f]{64}", digest):
                        hashes[digest] = {
                            "sha256": digest,
                            "name": raw.get("name") or "Известный вредоносный файл",
                            "severity": raw.get("severity", "high"),
                            "category": raw.get("category", "signature"),
                            "description": raw.get("description", ""),
                            "source": source,
                        }
            self._compiled = compiled
            self._hashes = hashes

    def _compile_sig(self, raw: dict, source: str) -> dict | None:
        try:
            kind = str(raw.get("kind", "text")).lower()
            if kind not in KINDS:
                return None
            pattern = raw.get("pattern")
            if raw.get("parts"):
                pattern = "".join(str(p) for p in raw["parts"])
            if not pattern:
                return None
            item = {
                "id": str(raw.get("id") or f"CUSTOM.{uuid.uuid4().hex[:10]}"),
                "name": str(raw.get("name") or "Обнаружение"),
                "severity": str(raw.get("severity", "medium")).lower(),
                "category": str(raw.get("category", "suspicious")),
                "description": str(raw.get("description", "")),
                "kind": kind,
                "targets": [str(t).lower().lstrip(".") for t in raw.get("targets", ["*"])]
                or ["*"],
                "source": source,
                "raw": {k: v for k, v in raw.items() if k != "parts"},
            }
            if item["severity"] not in SEVERITIES:
                item["severity"] = "medium"
            if kind == "regex":
                item["regex"] = re.compile(str(pattern))
            elif kind == "hex":
                clean = re.sub(r"[^0-9a-fA-F]", "", str(pattern))
                if not clean or len(clean) % 2:
                    return None
                item["bytes"] = bytes.fromhex(clean)
            else:
                text = str(pattern)
                item["ascii"] = text.encode("utf-8", "ignore")
                item["utf16"] = text.encode("utf-16-le", "ignore")
            return item
        except (re.error, ValueError, TypeError):
            return None

    # ------------------------------------------------------------------ info
    def info(self) -> dict:
        with self.lock:
            categories: dict[str, int] = {}
            custom_count = 0
            for sig in self._compiled:
                categories[sig["category"]] = categories.get(sig["category"], 0) + 1
                if sig["source"] == "custom":
                    custom_count += 1
            return {
                "version": self.base.get("version", "—"),
                "released": self.base.get("released"),
                "publisher": self.base.get("publisher", "JDM Soft Labs"),
                "count": len(self._compiled),
                "hashes": len(self._hashes),
                "custom": custom_count,
                "categories": categories,
                "notes": self.base.get("notes", ""),
            }

    def signatures(self) -> list[dict]:
        with self.lock:
            result = []
            for sig in self._compiled:
                raw = sig.get("raw") or {}
                result.append(
                    {
                        "id": sig["id"],
                        "name": sig["name"],
                        "severity": sig["severity"],
                        "category": sig["category"],
                        "kind": sig["kind"],
                        "description": sig["description"],
                        "targets": sig["targets"],
                        "source": sig["source"],
                        "pattern": raw.get("pattern", "…") if sig["source"] == "custom" else "…",
                    }
                )
            return result

    def custom_signatures(self) -> list[dict]:
        with self.lock:
            return [s for s in self.signatures() if s["source"] == "custom"]

    # ------------------------------------------------------------------ matching
    @staticmethod
    def _applies(sig: dict, ext: str) -> bool:
        targets = sig.get("targets") or ["*"]
        return "*" in targets or ext in targets

    def match_bytes(self, data: bytes, ext: str, text: str | None = None) -> list[dict]:
        hits: list[dict] = []
        seen: set[str] = set()
        ext = (ext or "").lower().lstrip(".")
        with self.lock:
            sigs = list(self._compiled)
        for sig in sigs:
            if not self._applies(sig, ext):
                continue
            found = False
            if sig["kind"] == "hex":
                found = sig["bytes"] in data
            elif sig["kind"] == "text":
                if sig.get("ascii") and sig["ascii"] in data:
                    found = True
                elif sig.get("utf16") and sig["utf16"] in data:
                    found = True
            elif sig["kind"] == "regex":
                if text is not None:
                    found = bool(sig["regex"].search(text))
            if not found or sig["name"] in seen:
                continue
            seen.add(sig["name"])
            hits.append(
                {
                    "name": sig["name"],
                    "severity": sig["severity"],
                    "category": sig["category"],
                    "engine": "Сигнатура",
                    "description": sig["description"],
                    "signature_id": sig["id"],
                }
            )
        return hits

    def match_hash(self, sha256: str) -> dict | None:
        with self.lock:
            item = self._hashes.get((sha256 or "").lower())
            if not item:
                return None
            return {
                "name": item["name"],
                "severity": item["severity"],
                "category": item["category"],
                "engine": "Хэш",
                "description": item["description"],
                "signature_id": "HASH." + sha256[:16],
            }

    # ------------------------------------------------------------------ custom rules
    def add_custom(self, raw: dict) -> dict:
        name = str(raw.get("name", "")).strip()
        kind = str(raw.get("kind", "text")).strip().lower()
        pattern = str(raw.get("pattern", ""))
        severity = str(raw.get("severity", "medium")).lower()
        if not name:
            raise ValueError("Укажите название правила.")
        if kind not in KINDS:
            raise ValueError("Неизвестный тип правила.")
        if not pattern.strip():
            raise ValueError("Пустой шаблон.")
        if severity not in SEVERITIES:
            severity = "medium"
        sig = {
            "id": f"CUSTOM.{uuid.uuid4().hex[:10]}",
            "name": name[:120],
            "kind": kind,
            "pattern": pattern,
            "severity": severity,
            "category": "custom",
            "description": str(raw.get("description", ""))[:500] or "Пользовательское правило JDM Soft.",
            "targets": raw.get("targets") or ["*"],
        }
        self._compile_sig(sig, "custom")  # validate
        with self.lock:
            custom_sigs = self.custom.setdefault("signatures", [])
            custom_sigs.append(sig)
            self._save_custom()
            self.reload()
        return sig

    def remove_custom(self, sig_id: str) -> bool:
        with self.lock:
            before = len(self.custom.get("signatures", []))
            self.custom["signatures"] = [
                s for s in self.custom.get("signatures", []) if s.get("id") != sig_id
            ]
            changed = len(self.custom["signatures"]) != before
            if changed:
                self._save_custom()
                self.reload()
            return changed

    def import_custom(self, payload: dict) -> int:
        added = 0
        for raw in payload.get("signatures", []) or []:
            try:
                sig = dict(raw)
                sig.pop("id", None)
                sig.pop("source", None)
                self.add_custom(sig)
                added += 1
            except (ValueError, TypeError, re.error):
                continue
        return added

    def export_custom(self) -> dict:
        return {"signatures": list(self.custom.get("signatures", [])), "hashes": []}

    def _save_custom(self) -> None:
        self.custom_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.custom_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.custom, fh, ensure_ascii=False, indent=2)
        tmp.replace(self.custom_path)

    def test_sample(self, sample: str) -> list[dict]:
        data = sample.encode("utf-8", "ignore")
        return self.match_bytes(data, "txt", sample)
