"""ScanHistoryStore in a JSON file: {"version": 1, "scans": [snapshot, ...]}, oldest first.

Keeps the last `keep` scans. Writes go to a temporary file that replaces the old one, so an
interrupted write never leaves a half-written history. An unreadable file raises
HistoryUnavailable instead of starting over (which would hide what is new).
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

from dbaudit.domain.history import InstanceSnapshot, ScanSnapshot
from dbaudit.domain.ports import HistoryUnavailable

FORMAT_VERSION = 1


class JsonFileHistory:
    def __init__(self, path: str | Path, *, keep: int = 100):
        self.path = Path(path)
        self.keep = keep

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            body = json.loads(self.path.read_text(encoding="utf-8"))
            if body.get("version") != FORMAT_VERSION or not isinstance(body.get("scans"), list):
                raise ValueError(f"unexpected format (version {body.get('version')!r})")
            return body["scans"]
        except (OSError, ValueError, AttributeError) as e:
            raise HistoryUnavailable(f"cannot read {self.path}: {e}") from e

    def latest(self) -> ScanSnapshot | None:
        scans = self._load()
        return _snapshot(scans[-1]) if scans else None

    def save(self, snapshot: ScanSnapshot) -> None:
        scans = (self._load() + [asdict(snapshot)])[-self.keep:]
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps({"version": FORMAT_VERSION, "scans": scans}, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as e:
            raise HistoryUnavailable(f"cannot write {self.path}: {e}") from e


def _snapshot(data: dict[str, Any]) -> ScanSnapshot:
    try:
        return ScanSnapshot(data["scanned_at"], {
            iid: InstanceSnapshot(advisories=i["advisories"], advisories_checked_at=i["advisories_checked_at"],
                                  findings=tuple(i["findings"]), unverified=tuple(i["unverified"]))
            for iid, i in data["instances"].items()})
    except (KeyError, TypeError) as e:
        raise HistoryUnavailable(f"malformed scan in history: {e!r}") from e
