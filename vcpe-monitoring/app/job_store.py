from __future__ import annotations

import json
import logging
import os
import threading
from pathlib import Path
from typing import Any

LOG = logging.getLogger(__name__)


class JobStore:
    """Persists the desired monitoring jobs (the requests posted by the Agent).

    Without persistence a restart of vcpe-monitoring silently stops every
    measurement: the Agent then sees only stale metrics and marks all candidates
    down until it re-posts its jobs.
    """

    FILE_NAME = "jobs.json"

    def __init__(self, directory: str | Path | None) -> None:
        self.path = Path(directory) / self.FILE_NAME if directory else None
        self._lock = threading.Lock()
        self._records: dict[str, dict[str, Any]] = {}
        self.enabled = self.path is not None
        if self.path is not None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                LOG.warning("Job persistence disabled: cannot create %s: %s", self.path.parent, exc)
                self.enabled = False

    def load(self) -> dict[str, dict[str, Any]]:
        if not self.enabled or self.path is None or not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            LOG.error("Ignoring unreadable job store %s: %s", self.path, exc)
            return {}
        jobs = data.get("jobs", {}) if isinstance(data, dict) else {}
        with self._lock:
            self._records = {
                key: record
                for key, record in jobs.items()
                if isinstance(record, dict) and record.get("job_type") in {"flow", "tunnel"}
                and isinstance(record.get("request"), dict)
            }
            return dict(self._records)

    def save(self, key: str, job_type: str, request: dict[str, Any]) -> None:
        with self._lock:
            self._records[key] = {"job_type": job_type, "request": request}
            self._flush_locked()

    def delete(self, key: str) -> None:
        with self._lock:
            if self._records.pop(key, None) is not None:
                self._flush_locked()

    def _flush_locked(self) -> None:
        if not self.enabled or self.path is None:
            return
        tmp = self.path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps({"version": 1, "jobs": self._records}, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            LOG.error("Failed to persist monitoring jobs to %s: %s", self.path, exc)
