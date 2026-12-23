"""Persistent job-replay cache and outcome journal for the device agent.

The store answers two questions, both across agent restarts:

* "Have I seen this job before?" - jobs are rejected as replays while they are on record.
* "What happened to this job?" - after a control-plane crash the server asks, and the
  agent reports a signed outcome instead of the server guessing.

Records are kept for ``RECORD_RETENTION_S`` (well beyond the job TTL) so a job that
already ran can never be reported as "not received" and run a second time.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from ..common import crypto

RECORD_RETENTION_S = 24 * 3600
MAX_RECORDS = 5000
MAX_STORED_RESULTS = 16
MAX_STORED_RESULT_BYTES = 64 * 1024

ACCEPTED = "accepted"
DONE = "done"
TOMBSTONE = "tombstone"


class ReplayStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._seen: dict[str, float] = {}
        self._jobs: dict[str, dict[str, Any]] = {}
        # When records were last evicted early because of MAX_RECORDS. Until a full
        # retention period has passed since then, the store cannot prove a job was
        # never received, so it refuses to say so.
        self._count_pruned_at: float | None = None
        self._load()

    # ------------------------------------------------------------ persistence
    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict):
            return
        now = time.time()
        if raw.get("version") == 2:
            seen = raw.get("seen") if isinstance(raw.get("seen"), dict) else {}
            jobs = raw.get("jobs") if isinstance(raw.get("jobs"), dict) else {}
        else:  # version 1: a flat {job_id: expires_at} map
            seen, jobs = raw, {}
        self._seen = {str(k): float(v) for k, v in seen.items()
                      if isinstance(v, (int, float)) and float(v) > now}
        self._jobs = {str(k): v for k, v in jobs.items()
                      if isinstance(v, dict) and v.get("state") in (ACCEPTED, DONE, TOMBSTONE)
                      and isinstance(v.get("keep_until"), (int, float)) and v["keep_until"] > now}
        pruned = raw.get("count_pruned_at") if raw.get("version") == 2 else None
        self._count_pruned_at = float(pruned) if isinstance(pruned, (int, float)) else None

    def _flush(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"version": 2, "seen": self._seen, "jobs": self._jobs,
                                   "count_pruned_at": self._count_pruned_at}, sort_keys=True))
        os.replace(tmp, self.path)

    def _prune(self, now: float) -> None:
        self._seen = {j: exp for j, exp in self._seen.items() if exp > now}
        self._jobs = {j: r for j, r in self._jobs.items() if r["keep_until"] > now}
        if len(self._jobs) > MAX_RECORDS:
            oldest = sorted(self._jobs, key=lambda j: self._jobs[j]["recorded_at"])
            for job_id in oldest[:len(self._jobs) - MAX_RECORDS]:
                del self._jobs[job_id]
            self._count_pruned_at = now
        stored = sorted((j for j, r in self._jobs.items() if r.get("result") is not None),
                        key=lambda j: self._jobs[j]["recorded_at"], reverse=True)
        for job_id in stored[MAX_STORED_RESULTS:]:
            self._drop_output(self._jobs[job_id])

    @staticmethod
    def _drop_output(record: dict[str, Any]) -> None:
        body = record.pop("result", None) or {}
        record.pop("sig", None)
        record["ok"] = bool(body.get("ok"))
        record["error"] = body.get("error")
        record["output_dropped"] = True

    def _commit(self, rollback: dict[str, Any]) -> bool:
        try:
            self._flush()
            return True
        except OSError:
            self._seen, self._jobs = rollback["seen"], rollback["jobs"]
            return False

    def _snapshot(self) -> dict[str, Any]:
        return {"seen": dict(self._seen), "jobs": {k: dict(v) for k, v in self._jobs.items()}}

    # ---------------------------------------------------------------- replay
    def check_and_add(self, job_id: str, expires_at: float, now: float | None = None) -> bool:
        """Atomically record a job before execution. False means a replay or storage failure."""
        now = time.time() if now is None else now
        self._prune(now)
        if job_id in self._seen or job_id in self._jobs:
            return False
        before = self._snapshot()
        self._seen[job_id] = expires_at
        self._jobs[job_id] = {"state": ACCEPTED, "recorded_at": now,
                              "keep_until": max(expires_at, now + RECORD_RETENTION_S)}
        return self._commit(before)

    # --------------------------------------------------------------- journal
    def record_result(self, job_id: str, body: dict[str, Any], sig: str) -> bool:
        """Persist the signed outcome of an accepted job."""
        record = self._jobs.get(job_id)
        if record is None or record["state"] != ACCEPTED:
            return False
        before = self._snapshot()
        record.update(state=DONE, recorded_at=time.time(), result=body, sig=sig)
        try:
            too_big = len(crypto.canonical(body)) > MAX_STORED_RESULT_BYTES
        except (TypeError, ValueError):
            too_big = True
        if too_big:
            self._drop_output(record)
        self._prune(time.time())
        return self._commit(before)

    def lookup(self, job_id: str) -> dict[str, Any] | None:
        record = self._jobs.get(job_id)
        return dict(record) if record else None

    def tombstone(self, job_id: str, now: float | None = None) -> bool:
        """Mark a never-received job so it can never run later. False if it is already known."""
        now = time.time() if now is None else now
        self._prune(now)
        if job_id in self._jobs or job_id in self._seen:
            return False
        if self._count_pruned_at is not None and now - self._count_pruned_at < RECORD_RETENTION_S:
            return False  # history is incomplete; the job may have run and been evicted
        before = self._snapshot()
        self._jobs[job_id] = {"state": TOMBSTONE, "recorded_at": now,
                              "keep_until": now + RECORD_RETENTION_S}
        return self._commit(before)
