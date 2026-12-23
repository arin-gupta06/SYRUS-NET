"""Persistent job-replay cache so restarting an agent does not reopen its replay window."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path


class ReplayStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._seen: dict[str, float] = {}
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return
        if isinstance(raw, dict):
            now = time.time()
            self._seen = {str(k): float(v) for k, v in raw.items()
                          if isinstance(v, (int, float)) and float(v) > now}

    def _flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._seen, sort_keys=True))
        os.replace(tmp, self.path)

    def check_and_add(self, job_id: str, expires_at: float, now: float | None = None) -> bool:
        """Atomically record a job before execution. False means a replay or storage failure."""
        now = time.time() if now is None else now
        self._seen = {j: exp for j, exp in self._seen.items() if exp > now}
        if job_id in self._seen:
            return False
        self._seen[job_id] = expires_at
        try:
            self._flush()
        except OSError:
            self._seen.pop(job_id, None)
            return False
        return True
