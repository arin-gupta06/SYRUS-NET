"""SQLite persistence: devices, enrollment tokens, tasks, approvals and a hash-chained audit log."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..common.crypto import canonical, sha256_hex
from ..common.redaction import redact_value

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, os TEXT, public_key TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]', capabilities TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active', enrolled_at REAL NOT NULL, last_seen REAL,
  telemetry TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS enrollment_tokens(
  token_hash TEXT PRIMARY KEY, tags TEXT NOT NULL DEFAULT '[]', expires_at REAL NOT NULL, used_at REAL);
CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, intent TEXT, status TEXT NOT NULL,
  data TEXT NOT NULL, created_at REAL NOT NULL, finished_at REAL);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, step_id TEXT NOT NULL, device_id TEXT NOT NULL,
  capability TEXT NOT NULL, args TEXT NOT NULL, risk TEXT NOT NULL, reason TEXT,
  status TEXT NOT NULL DEFAULT 'pending', created_at REAL NOT NULL, decided_at REAL);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
  data TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_state(
  id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, hash TEXT NOT NULL,
  signature TEXT, signed_at REAL);
CREATE TABLE IF NOT EXISTS agents(
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, host_device_id TEXT NOT NULL,
  public_key TEXT NOT NULL, capabilities TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'active', created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS agent_tokens(
  token_hash TEXT PRIMARY KEY, name TEXT NOT NULL, host_device_id TEXT NOT NULL,
  capabilities TEXT NOT NULL DEFAULT '[]', expires_at REAL NOT NULL, used_at REAL);
CREATE TABLE IF NOT EXISTS attempts(
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL, step_id TEXT NOT NULL, attempt_no INTEGER NOT NULL,
  target_type TEXT NOT NULL, target_id TEXT NOT NULL, idempotency_key TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL, request TEXT NOT NULL, result TEXT,
  created_at REAL NOT NULL, started_at REAL, finished_at REAL);
CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id, step_id);
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
CREATE TABLE IF NOT EXISTS consent_grants(
  id TEXT PRIMARY KEY, subject_type TEXT NOT NULL, subject_id TEXT NOT NULL,
  capability TEXT NOT NULL, constraints TEXT NOT NULL DEFAULT '{}',
  purpose TEXT NOT NULL, created_by TEXT NOT NULL, created_at REAL NOT NULL,
  expires_at REAL NOT NULL, revoked_at REAL, max_uses INTEGER, uses INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_grants_subject ON consent_grants(subject_type, subject_id, capability);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE NOT NULL, ts REAL NOT NULL,
  type TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL,
  source TEXT NOT NULL, sensitivity TEXT NOT NULL, expires_at REAL);
CREATE INDEX IF NOT EXISTS idx_events_subject_ts ON events(subject, ts);
CREATE INDEX IF NOT EXISTS idx_events_type_ts ON events(type, ts);
CREATE TABLE IF NOT EXISTS world_facts(
  id TEXT PRIMARY KEY, subject TEXT NOT NULL, predicate TEXT NOT NULL,
  value TEXT NOT NULL, source TEXT NOT NULL, confidence REAL NOT NULL,
  observed_at REAL NOT NULL, expires_at REAL NOT NULL,
  sensitivity TEXT NOT NULL, provenance TEXT NOT NULL,
  UNIQUE(subject, predicate, source));
CREATE INDEX IF NOT EXISTS idx_world_subject ON world_facts(subject, predicate);
CREATE INDEX IF NOT EXISTS idx_world_expiry ON world_facts(expires_at);
CREATE TABLE IF NOT EXISTS goals(
  id TEXT PRIMARY KEY, objective TEXT NOT NULL, status TEXT NOT NULL,
  data TEXT NOT NULL, created_at REAL NOT NULL, updated_at REAL NOT NULL,
  finished_at REAL);
CREATE INDEX IF NOT EXISTS idx_goals_status ON goals(status);
CREATE TABLE IF NOT EXISTS jobs(
  job_id TEXT PRIMARY KEY, idempotency_key TEXT, task_id TEXT, step_id TEXT,
  target_type TEXT NOT NULL, target_id TEXT NOT NULL, capability TEXT NOT NULL,
  job TEXT NOT NULL, job_hash TEXT NOT NULL, signature TEXT NOT NULL,
  status TEXT NOT NULL, result TEXT,
  issued_at REAL NOT NULL, expires_at REAL NOT NULL, finished_at REAL);
CREATE INDEX IF NOT EXISTS idx_jobs_idem ON jobs(idempotency_key);
CREATE TABLE IF NOT EXISTS overlay_peers(
  device_id TEXT PRIMARY KEY, public_key TEXT UNIQUE NOT NULL, address TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', created_at REAL NOT NULL, revoked_at REAL);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
CREATE TABLE IF NOT EXISTS proactive_triggers(
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, event_type TEXT NOT NULL,
  subject_pattern TEXT NOT NULL DEFAULT '*', intent_template TEXT NOT NULL,
  cooldown_s INTEGER NOT NULL DEFAULT 60, max_fires INTEGER,
  fires INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
  last_fired_at REAL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS consumer_offsets(
  consumer TEXT PRIMARY KEY, last_seq INTEGER NOT NULL DEFAULT 0, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS trigger_firings(
  trigger_id TEXT NOT NULL, event_id TEXT NOT NULL, task_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'reserved', created_at REAL NOT NULL, finished_at REAL,
  PRIMARY KEY(trigger_id,event_id), UNIQUE(task_id));
CREATE INDEX IF NOT EXISTS idx_trigger_firings_status ON trigger_firings(status,created_at);
CREATE TABLE IF NOT EXISTS schedules(
  id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, objective TEXT NOT NULL,
  kind TEXT NOT NULL, spec TEXT NOT NULL, timezone TEXT,
  next_run_at REAL, end_at REAL, max_runs INTEGER, runs INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active', catch_up_s INTEGER NOT NULL DEFAULT 3600,
  breaker_threshold INTEGER NOT NULL DEFAULT 3, consecutive_failures INTEGER NOT NULL DEFAULT 0,
  last_error TEXT, goal_options TEXT NOT NULL DEFAULT '{}',
  created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(status,next_run_at);
CREATE TABLE IF NOT EXISTS schedule_firings(
  schedule_id TEXT NOT NULL, due_at REAL NOT NULL, event_id TEXT UNIQUE NOT NULL,
  goal_id TEXT UNIQUE NOT NULL, status TEXT NOT NULL DEFAULT 'reserved',
  error TEXT, created_at REAL NOT NULL, published_at REAL, submitted_at REAL, finished_at REAL,
  PRIMARY KEY(schedule_id,due_at));
CREATE INDEX IF NOT EXISTS idx_schedule_firings_status ON schedule_firings(status,created_at);
CREATE TABLE IF NOT EXISTS control_state(
  id INTEGER PRIMARY KEY CHECK(id=1), dispatch_enabled INTEGER NOT NULL DEFAULT 1,
  stop_generation INTEGER NOT NULL DEFAULT 0, stopped_at REAL, stopped_by TEXT, reason TEXT,
  updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS task_leases(
  task_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, lease_until REAL NOT NULL,
  generation INTEGER NOT NULL DEFAULT 1, updated_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_task_leases_expiry ON task_leases(lease_until);
CREATE TABLE IF NOT EXISTS memories(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, subject TEXT NOT NULL, data TEXT NOT NULL,
  source TEXT NOT NULL, trust TEXT NOT NULL, sensitivity TEXT NOT NULL,
  created_at REAL NOT NULL, expires_at REAL, provenance TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_memories_subject_time ON memories(subject,created_at);
CREATE INDEX IF NOT EXISTS idx_memories_kind_time ON memories(kind,created_at);
"""

GENESIS = "0" * 64
AuditSigner = Callable[[dict[str, Any]], str]
AuditVerifier = Callable[[dict[str, Any], str], bool]


class Database:
    def __init__(self, path: Path | str, audit_signer: AuditSigner | None = None):
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._audit_signer = audit_signer
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)
            self._ensure_column("audit_state", "signature", "TEXT")
            self._ensure_column("audit_state", "signed_at", "REAL")
            self._conn.execute("PRAGMA user_version=2")
            if self._conn.execute("SELECT 1 FROM audit_state WHERE id=1").fetchone() is None:
                last = self._conn.execute("SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
                self._conn.execute("INSERT INTO audit_state(id,seq,hash) VALUES(1,?,?)",
                                   (last["seq"] if last else 0, last["hash"] if last else GENESIS))
            self._conn.execute(
                "INSERT OR IGNORE INTO control_state(id,dispatch_enabled,stop_generation,updated_at) "
                "VALUES(1,1,0,?)", (time.time(),))
            self._sign_audit_head()

    def _ensure_column(self, table: str, column: str, decl: str) -> None:
        columns = {r["name"] for r in self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in columns:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")

    def _sign_audit_head(self) -> None:
        if self._audit_signer is None:
            return
        row = self._conn.execute(
            "SELECT seq,hash,signature FROM audit_state WHERE id=1").fetchone()
        if row is None or row["signature"]:
            return
        now = time.time()
        payload = {"purpose": "syrus-audit-head", "seq": row["seq"], "hash": row["hash"],
                   "signed_at": now}
        signature = self._audit_signer(payload)
        self._conn.execute("UPDATE audit_state SET signature=?, signed_at=? WHERE id=1",
                           (signature, now))

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _all(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def _one(self, sql: str, params: tuple = ()) -> dict[str, Any] | None:
        rows = self._all(sql, params)
        return rows[0] if rows else None

    def _exec(self, sql: str, params: tuple = ()) -> int:
        with self._lock:
            return self._conn.execute(sql, params).rowcount

    # ------------------------------------------------------------- audit
    def audit(self, actor: str, event: str, data: dict[str, Any] | None = None) -> None:
        data = redact_value(data or {})
        with self._lock:
            # Serialise append + chain-head update so two writers cannot fork the chain.
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
                prev = row["hash"] if row else GENESIS
                ts = round(time.time(), 6)
                h = sha256_hex(canonical({"ts": ts, "actor": actor, "event": event, "data": data, "prev": prev}))
                cur = self._conn.execute(
                    "INSERT INTO audit(ts,actor,event,data,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                    (ts, actor, event, json.dumps(data, sort_keys=True), prev, h),
                )
                seq = cur.lastrowid
                signed_at = time.time()
                payload = {"purpose": "syrus-audit-head", "seq": seq, "hash": h,
                           "signed_at": signed_at}
                signature = self._audit_signer(payload) if self._audit_signer else None
                self._conn.execute(
                    "UPDATE audit_state SET seq=?, hash=?, signature=?, signed_at=? WHERE id=1",
                    (seq, h, signature, signed_at))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def audit_list(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (limit,))
        for r in rows:
            r["data"] = json.loads(r["data"])
        return rows

    def audit_verify(self, verifier: AuditVerifier | None = None) -> dict[str, Any]:
        prev = GENESIS
        count = 0
        last_seq = 0
        for r in self._all("SELECT * FROM audit ORDER BY seq ASC"):
            expect = sha256_hex(canonical({
                "ts": r["ts"], "actor": r["actor"], "event": r["event"],
                "data": json.loads(r["data"]), "prev": prev}))
            if r["prev_hash"] != prev or r["hash"] != expect:
                return {"ok": False, "broken_at": r["seq"], "checked": count,
                        "signature_ok": False}
            prev = r["hash"]
            last_seq = r["seq"]
            count += 1
        anchor = self._one("SELECT seq,hash,signature,signed_at FROM audit_state WHERE id=1")
        if anchor and (anchor["seq"] != last_seq or anchor["hash"] != prev):
            return {"ok": False, "broken_at": last_seq + 1, "checked": count,
                    "reason": "audit tail is missing or does not match the recorded head",
                    "signature_ok": False}
        signature_ok: bool | None = None
        if verifier is not None:
            if not anchor or not anchor["signature"]:
                return {"ok": False, "broken_at": last_seq, "checked": count,
                        "reason": "audit head has no signature", "signature_ok": False}
            payload = {"purpose": "syrus-audit-head", "seq": anchor["seq"], "hash": anchor["hash"],
                       "signed_at": anchor["signed_at"]}
            signature_ok = verifier(payload, anchor["signature"])
            if not signature_ok:
                return {"ok": False, "broken_at": last_seq, "checked": count,
                        "reason": "audit head signature is invalid", "signature_ok": False}
        return {"ok": True, "checked": count, "head_seq": last_seq, "head_hash": prev,
                "signature_ok": signature_ok}

    # ------------------------------------------------------ enrollment tokens
    def add_token(self, token_hash: str, tags: list[str], expires_at: float) -> None:
        self._exec("INSERT INTO enrollment_tokens(token_hash,tags,expires_at) VALUES(?,?,?)",
                   (token_hash, json.dumps(tags), expires_at))

    def consume_token(self, token_hash: str) -> list[str] | None:
        """Atomically consume a token; safe against concurrent processes."""
        with self._lock:
            now = time.time()
            changed = self._exec(
                "UPDATE enrollment_tokens SET used_at=? "
                "WHERE token_hash=? AND used_at IS NULL AND expires_at>=?",
                (now, token_hash, now))
            if changed != 1:
                return None
            row = self._one("SELECT tags FROM enrollment_tokens WHERE token_hash=?", (token_hash,))
            return json.loads(row["tags"]) if row else None

    # ----------------------------------------------------------------- devices
    @staticmethod
    def _device(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        for k in ("tags", "capabilities", "telemetry"):
            row[k] = json.loads(row[k])
        return row

    def add_device(self, name: str, os_name: str, public_key: str, tags: list[str],
                   capabilities: list[dict[str, Any]]) -> dict[str, Any]:
        did = "dev_" + uuid.uuid4().hex[:12]
        self._exec(
            "INSERT INTO devices(id,name,os,public_key,tags,capabilities,enrolled_at) VALUES(?,?,?,?,?,?,?)",
            (did, name, os_name, public_key, json.dumps(tags), json.dumps(capabilities), time.time()))
        return self.get_device(did)  # type: ignore[return-value]

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        return self._device(self._one("SELECT * FROM devices WHERE id=?", (device_id,)))

    def find_device(self, ref: str) -> dict[str, Any] | None:
        """Look up by id or (case-insensitive) name."""
        return self._device(self._one(
            "SELECT * FROM devices WHERE id=? OR lower(name)=lower(?)", (ref, ref)))

    def list_devices(self) -> list[dict[str, Any]]:
        return [self._device(r) for r in self._all("SELECT * FROM devices ORDER BY name")]  # type: ignore[misc]

    def update_device_capabilities(self, device_id: str, capabilities: list[dict[str, Any]]) -> None:
        self._exec("UPDATE devices SET capabilities=? WHERE id=?", (json.dumps(capabilities), device_id))

    def touch_device(self, device_id: str, telemetry: dict[str, Any] | None = None) -> None:
        if telemetry is None:
            self._exec("UPDATE devices SET last_seen=? WHERE id=?", (time.time(), device_id))
        else:
            self._exec("UPDATE devices SET last_seen=?, telemetry=? WHERE id=?",
                       (time.time(), json.dumps(telemetry), device_id))

    def revoke_device(self, device_id: str) -> bool:
        return self._exec("UPDATE devices SET status='revoked' WHERE id=? AND status='active'", (device_id,)) > 0

    # ------------------------------------------------------------------- tasks
    def save_task(self, task: dict[str, Any]) -> None:
        safe_task = redact_value(task)
        with self._lock:
            self._exec(
                "INSERT INTO tasks(id,kind,intent,status,data,created_at,finished_at) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET status=excluded.status,data=excluded.data,finished_at=excluded.finished_at",
                (safe_task["id"], safe_task["kind"], safe_task.get("intent"), safe_task["status"],
                 json.dumps(safe_task, default=str), safe_task["created_at"], safe_task.get("finished_at")))

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT data FROM tasks WHERE id=?", (task_id,))
        return json.loads(row["data"]) if row else None

    def list_tasks(self, limit: int = 50) -> list[dict[str, Any]]:
        return [json.loads(r["data"]) for r in self._all(
            "SELECT data FROM tasks ORDER BY created_at DESC LIMIT ?", (limit,))]

    def list_active_tasks(self) -> list[dict[str, Any]]:
        return [json.loads(r["data"]) for r in self._all(
            "SELECT data FROM tasks WHERE status IN ('planning','running','awaiting_approval') "
            "ORDER BY created_at")]

    def interrupt_running_tasks(self) -> int:
        """Legacy fallback: mark all unfinished tasks interrupted (used by old tooling)."""
        n = 0
        for t in self.list_active_tasks():
            t["status"] = "interrupted"
            t["finished_at"] = time.time()
            for s in t.get("steps", []):
                if s["status"] in ("pending", "running", "awaiting_approval"):
                    s["status"] = "interrupted"
            self.save_task(t)
            n += 1
        return n

    # -------------------------------------------------------------- task leases
    def claim_task(self, task_id: str, owner_id: str, ttl_s: float = 45.0,
                   now: float | None = None) -> bool:
        """Claim an unowned/expired task. Serialized across processes by SQLite."""
        now = time.time() if now is None else now
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT owner_id,lease_until,generation FROM task_leases WHERE task_id=?",
                    (task_id,)).fetchone()
                if row is not None and row["owner_id"] != owner_id and row["lease_until"] > now:
                    self._conn.execute("COMMIT")
                    return False
                generation = int(row["generation"] if row else 0)
                if row is None or row["owner_id"] != owner_id:
                    generation += 1
                self._conn.execute(
                    "INSERT INTO task_leases(task_id,owner_id,lease_until,generation,updated_at) "
                    "VALUES(?,?,?,?,?) ON CONFLICT(task_id) DO UPDATE SET owner_id=excluded.owner_id,"
                    "lease_until=excluded.lease_until,generation=excluded.generation,updated_at=excluded.updated_at",
                    (task_id, owner_id, now + ttl_s, generation, now))
                self._conn.execute("COMMIT")
                return True
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def renew_task_lease(self, task_id: str, owner_id: str, ttl_s: float = 45.0) -> bool:
        now = time.time()
        return self._exec(
            "UPDATE task_leases SET lease_until=?,updated_at=? WHERE task_id=? AND owner_id=?",
            (now + ttl_s, now, task_id, owner_id)) == 1

    def release_task_lease(self, task_id: str, owner_id: str) -> bool:
        return self._exec("DELETE FROM task_leases WHERE task_id=? AND owner_id=?",
                          (task_id, owner_id)) == 1

    def clear_task_leases(self) -> int:
        return self._exec("DELETE FROM task_leases")

    def get_task_lease(self, task_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM task_leases WHERE task_id=?", (task_id,))

    # --------------------------------------------------------------- memory
    def save_memory(self, memory: dict[str, Any]) -> None:
        safe = redact_value(memory)
        self._exec(
            "INSERT INTO memories(id,kind,subject,data,source,trust,sensitivity,created_at,expires_at,provenance) "
            "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data,"
            "trust=excluded.trust,sensitivity=excluded.sensitivity,expires_at=excluded.expires_at,"
            "provenance=excluded.provenance",
            (safe["id"], safe["kind"], safe["subject"], json.dumps(safe["data"], sort_keys=True),
             safe["source"], safe["trust"], safe["sensitivity"], safe["created_at"],
             safe.get("expires_at"), json.dumps(safe["provenance"], sort_keys=True)))

    @staticmethod
    def _memory(row: dict[str, Any]) -> dict[str, Any]:
        row["data"] = json.loads(row["data"])
        row["provenance"] = json.loads(row["provenance"])
        return row

    def get_memory(self, memory_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM memories WHERE id=?", (memory_id,))
        return self._memory(row) if row else None

    def list_memories(self, subject: str | None = None, kind: str | None = None,
                      trusted_only: bool = False, limit: int = 100) -> list[dict[str, Any]]:
        clauses = ["(expires_at IS NULL OR expires_at>?)"]
        params: list[Any] = [time.time()]
        if subject:
            clauses.append("subject=?"); params.append(subject)
        if kind:
            clauses.append("kind=?"); params.append(kind)
        if trusted_only:
            clauses.append("trust IN ('verified','owner')")
        params.append(limit)
        rows = self._all("SELECT * FROM memories WHERE " + " AND ".join(clauses) +
                         " ORDER BY created_at DESC LIMIT ?", tuple(params))
        return [self._memory(r) for r in rows]

    def delete_memory(self, memory_id: str) -> bool:
        return self._exec("DELETE FROM memories WHERE id=?", (memory_id,)) > 0

    # --------------------------------------------------------------- approvals
    def add_approval(self, task_id: str, step_id: str, device_id: str, capability: str,
                     args: dict[str, Any], risk: str, reason: str) -> str:
        aid = "apr_" + uuid.uuid4().hex[:10]
        self._exec(
            "INSERT INTO approvals(id,task_id,step_id,device_id,capability,args,risk,reason,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (aid, task_id, step_id, device_id, capability, json.dumps(args), risk, reason, time.time()))
        return aid

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if row:
            row["args"] = json.loads(row["args"])
        return row

    def get_pending_approval(self, task_id: str, step_id: str) -> dict[str, Any] | None:
        row = self._one(
            "SELECT * FROM approvals WHERE task_id=? AND step_id=? AND status='pending' "
            "ORDER BY created_at DESC LIMIT 1", (task_id, step_id))
        if row:
            row["args"] = json.loads(row["args"])
        return row

    def list_approvals_for_task(self, task_id: str) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM approvals WHERE task_id=? ORDER BY created_at", (task_id,))
        for r in rows:
            r["args"] = json.loads(r["args"])
        return rows

    def list_approvals(self, status: str | None = "pending") -> list[dict[str, Any]]:
        rows = (self._all("SELECT * FROM approvals WHERE status=? ORDER BY created_at", (status,))
                if status else self._all("SELECT * FROM approvals ORDER BY created_at DESC LIMIT 100"))
        for r in rows:
            r["args"] = json.loads(r["args"])
        return rows

    def decide_approval(self, approval_id: str, status: str) -> bool:
        return self._exec(
            "UPDATE approvals SET status=?, decided_at=? WHERE id=? AND status='pending'",
            (status, time.time(), approval_id)) > 0

    def expire_approval(self, approval_id: str) -> None:
        self._exec("UPDATE approvals SET status='expired', decided_at=? WHERE id=? AND status='pending'",
                   (time.time(), approval_id))

    def expire_pending_approvals(self) -> None:
        self._exec("UPDATE approvals SET status='expired', decided_at=? WHERE status='pending'", (time.time(),))

    # ---------------------------------------------------------------- attempts
    def create_attempt(self, task_id: str, step_id: str, attempt_no: int, target_type: str,
                       target_id: str, idempotency_key: str, request: dict[str, Any]) -> dict[str, Any]:
        aid = "att_" + uuid.uuid4().hex[:12]
        self._exec(
            "INSERT INTO attempts(id,task_id,step_id,attempt_no,target_type,target_id,"
            "idempotency_key,status,request,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (aid, task_id, step_id, attempt_no, target_type, target_id, idempotency_key,
             "created", json.dumps(request), time.time()))
        return self.get_attempt(aid)  # type: ignore[return-value]

    def get_attempt(self, attempt_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM attempts WHERE id=?", (attempt_id,))
        if row:
            row["request"] = json.loads(row["request"])
            row["result"] = json.loads(row["result"]) if row["result"] else None
        return row

    def list_attempts(self, task_id: str | None = None, step_id: str | None = None,
                      limit: int = 200) -> list[dict[str, Any]]:
        if task_id and step_id:
            rows = self._all("SELECT * FROM attempts WHERE task_id=? AND step_id=? "
                             "ORDER BY attempt_no LIMIT ?", (task_id, step_id, limit))
        elif task_id:
            rows = self._all("SELECT * FROM attempts WHERE task_id=? ORDER BY created_at LIMIT ?",
                             (task_id, limit))
        else:
            rows = self._all("SELECT * FROM attempts ORDER BY created_at DESC LIMIT ?", (limit,))
        for r in rows:
            r["request"] = json.loads(r["request"])
            r["result"] = json.loads(r["result"]) if r["result"] else None
        return rows

    def start_attempt(self, attempt_id: str) -> None:
        self._exec("UPDATE attempts SET status='running', started_at=? WHERE id=?", (time.time(), attempt_id))

    def finish_attempt(self, attempt_id: str, status: str, result: dict[str, Any] | None = None) -> None:
        self._exec("UPDATE attempts SET status=?, result=?, finished_at=? WHERE id=?",
                   (status, json.dumps(result) if result is not None else None, time.time(), attempt_id))

    # -------------------------------------------------------------------- jobs
    def record_job(self, job: dict[str, Any], signature: str, idempotency_key: str | None,
                   task_id: str | None, step_id: str | None) -> None:
        """Write-ahead record of a signed job, stored before it is sent.

        The stored payload is redacted; ``job_hash`` binds the record to the exact
        signed bytes without keeping secrets from the arguments on disk.
        """
        self._exec(
            "INSERT INTO jobs(job_id,idempotency_key,task_id,step_id,target_type,target_id,"
            "capability,job,job_hash,signature,status,issued_at,expires_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,'dispatched',?,?)",
            (job["job_id"], idempotency_key, task_id, step_id, job["target_type"], job["target_id"],
             job["capability"], json.dumps(redact_value(job), sort_keys=True, default=str),
             sha256_hex(canonical(job)), signature, job["issued_at"], job["expires_at"]))

    def finish_job(self, job_id: str, status: str, result: dict[str, Any] | None = None) -> bool:
        """Record a job outcome once. Returns False if it was already finished."""
        return self._exec(
            "UPDATE jobs SET status=?, result=?, finished_at=? WHERE job_id=? AND status='dispatched'",
            (status, json.dumps(redact_value(result), default=str) if result is not None else None,
             time.time(), job_id)) > 0

    @staticmethod
    def _job(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        row["job"] = json.loads(row["job"])
        row["result"] = json.loads(row["result"]) if row["result"] else None
        return row

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        return self._job(self._one("SELECT * FROM jobs WHERE job_id=?", (job_id,)))

    def get_job_for_attempt(self, idempotency_key: str) -> dict[str, Any] | None:
        return self._job(self._one(
            "SELECT * FROM jobs WHERE idempotency_key=? ORDER BY issued_at DESC LIMIT 1",
            (idempotency_key,)))

    def list_jobs(self, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        rows = (self._all("SELECT * FROM jobs WHERE status=? ORDER BY issued_at DESC LIMIT ?",
                          (status, limit)) if status else
                self._all("SELECT * FROM jobs ORDER BY issued_at DESC LIMIT ?", (limit,)))
        return [self._job(r) for r in rows]  # type: ignore[misc]

    # --------------------------------------------------------- overlay peers
    def add_overlay_peer(self, device_id: str, public_key: str, address: str) -> None:
        self._exec("INSERT INTO overlay_peers(device_id,public_key,address,status,created_at) "
                   "VALUES(?,?,?,'active',?)", (device_id, public_key, address, time.time()))

    def get_overlay_peer(self, device_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM overlay_peers WHERE device_id=?", (device_id,))

    def find_overlay_peer_by_key(self, public_key: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM overlay_peers WHERE public_key=?", (public_key,))

    def list_overlay_peers(self, include_revoked: bool = True) -> list[dict[str, Any]]:
        sql = "SELECT * FROM overlay_peers" + ("" if include_revoked else " WHERE status='active'")
        return self._all(sql + " ORDER BY created_at")

    def revoke_overlay_peer(self, device_id: str) -> bool:
        return self._exec("UPDATE overlay_peers SET status='revoked', revoked_at=? "
                          "WHERE device_id=? AND status='active'", (time.time(), device_id)) > 0

    # ---------------------------------------------------------- consent grants
    def create_consent_grant(self, subject_type: str, subject_id: str, capability: str,
                             constraints: dict[str, Any], purpose: str, created_by: str,
                             expires_at: float, max_uses: int | None) -> dict[str, Any]:
        gid = "grt_" + uuid.uuid4().hex[:12]
        self._exec(
            "INSERT INTO consent_grants(id,subject_type,subject_id,capability,constraints,purpose,"
            "created_by,created_at,expires_at,max_uses) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (gid, subject_type, subject_id, capability, json.dumps(constraints), purpose,
             created_by, time.time(), expires_at, max_uses))
        return self.get_consent_grant(gid)  # type: ignore[return-value]

    @staticmethod
    def _grant(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        row["constraints"] = json.loads(row["constraints"])
        return row

    def get_consent_grant(self, grant_id: str) -> dict[str, Any] | None:
        return self._grant(self._one("SELECT * FROM consent_grants WHERE id=?", (grant_id,)))

    def list_consent_grants(self, include_inactive: bool = False) -> list[dict[str, Any]]:
        if include_inactive:
            rows = self._all("SELECT * FROM consent_grants ORDER BY created_at DESC LIMIT 500")
        else:
            rows = self._all(
                "SELECT * FROM consent_grants WHERE revoked_at IS NULL AND expires_at>? "
                "AND (max_uses IS NULL OR uses<max_uses) ORDER BY created_at DESC",
                (time.time(),))
        return [self._grant(r) for r in rows]  # type: ignore[misc]

    def revoke_consent_grant(self, grant_id: str) -> bool:
        return self._exec(
            "UPDATE consent_grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
            (time.time(), grant_id)) > 0

    def list_usable_grants(self, subject_type: str, subject_id: str,
                           capability: str) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT * FROM consent_grants WHERE subject_type=? AND subject_id=? AND capability=? "
            "AND revoked_at IS NULL AND expires_at>? AND (max_uses IS NULL OR uses<max_uses) "
            "ORDER BY created_at", (subject_type, subject_id, capability, time.time()))
        return [self._grant(r) for r in rows]  # type: ignore[misc]

    def consume_consent_grant(self, grant_id: str) -> bool:
        with self._lock:
            return self._exec(
                "UPDATE consent_grants SET uses=uses+1 WHERE id=? AND revoked_at IS NULL "
                "AND expires_at>? AND (max_uses IS NULL OR uses<max_uses)",
                (grant_id, time.time())) == 1

    # ----------------------------------------------------------- control state
    def control_state(self) -> dict[str, Any]:
        row = self._one("SELECT * FROM control_state WHERE id=1")
        if row is None:  # defensive for an externally-created partial database
            now = time.time()
            self._exec("INSERT INTO control_state(id,dispatch_enabled,stop_generation,updated_at) "
                       "VALUES(1,1,0,?)", (now,))
            row = self._one("SELECT * FROM control_state WHERE id=1")
        assert row is not None
        row["dispatch_enabled"] = bool(row["dispatch_enabled"])
        return row

    def set_dispatch_enabled(self, enabled: bool, actor: str, reason: str = "") -> dict[str, Any]:
        """Persist the emergency dispatch gate. Disabling monotonically raises its generation."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT dispatch_enabled,stop_generation FROM control_state WHERE id=1").fetchone()
                generation = int(row["stop_generation"] if row else 0)
                was_enabled = bool(row["dispatch_enabled"] if row else True)
                if not enabled and was_enabled:
                    generation += 1
                self._conn.execute(
                    "INSERT INTO control_state(id,dispatch_enabled,stop_generation,stopped_at,stopped_by,"
                    "reason,updated_at) VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                    "dispatch_enabled=excluded.dispatch_enabled,stop_generation=excluded.stop_generation,"
                    "stopped_at=excluded.stopped_at,stopped_by=excluded.stopped_by,reason=excluded.reason,"
                    "updated_at=excluded.updated_at",
                    (1 if enabled else 0, generation, None if enabled else now,
                     None if enabled else actor, "" if enabled else reason[:500], now))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return self.control_state()

    def dispatch_enabled(self) -> bool:
        return bool(self.control_state()["dispatch_enabled"])

    # --------------------------------------------------------------- world/events
    def append_event(self, event_id: str, ts: float, event_type: str, subject: str,
                     data: dict[str, Any], source: str, sensitivity: str,
                     expires_at: float | None) -> int:
        """Append an event, or return the existing sequence for a deterministic ID."""
        safe = redact_value(data)
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO events(id,ts,type,subject,data,source,sensitivity,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (event_id, ts, event_type, subject, json.dumps(safe, sort_keys=True),
                 source, sensitivity, expires_at))
            row = self._conn.execute("SELECT seq FROM events WHERE id=?", (event_id,)).fetchone()
            assert row is not None
            return int(row["seq"])

    @staticmethod
    def _event(row: dict[str, Any]) -> dict[str, Any]:
        row["data"] = json.loads(row["data"])
        return row

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM events WHERE id=?", (event_id,))
        return self._event(row) if row else None

    def list_events_after(self, seq: int, limit: int = 1000) -> list[dict[str, Any]]:
        now = time.time()
        rows = self._all(
            "SELECT * FROM events WHERE seq>? AND (expires_at IS NULL OR expires_at>?) "
            "ORDER BY seq ASC LIMIT ?", (seq, now, limit))
        return [self._event(r) for r in rows]

    def consumer_offset(self, consumer: str) -> int:
        row = self._one("SELECT last_seq FROM consumer_offsets WHERE consumer=?", (consumer,))
        return int(row["last_seq"]) if row else 0

    def ack_event(self, consumer: str, seq: int) -> None:
        now = time.time()
        self._exec(
            "INSERT INTO consumer_offsets(consumer,last_seq,updated_at) VALUES(?,?,?) "
            "ON CONFLICT(consumer) DO UPDATE SET last_seq=max(last_seq,excluded.last_seq),"
            "updated_at=excluded.updated_at", (consumer, seq, now))

    def list_events(self, subject: str | None = None, event_type: str | None = None,
                    limit: int = 100, since: float | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = ["(expires_at IS NULL OR expires_at>?)"]
        params: list[Any] = [time.time()]
        if subject:
            clauses.append("subject=?")
            params.append(subject)
        if event_type:
            clauses.append("type=?")
            params.append(event_type)
        if since is not None:
            clauses.append("ts>=?")
            params.append(since)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        rows = self._all(f"SELECT * FROM events{where} ORDER BY seq DESC LIMIT ?", tuple(params))
        return [self._event(row) for row in rows]

    def upsert_fact(self, fact: dict[str, Any]) -> None:
        safe = redact_value(fact)
        self._exec(
            "INSERT INTO world_facts(id,subject,predicate,value,source,confidence,observed_at,"
            "expires_at,sensitivity,provenance) VALUES(?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(subject,predicate,source) DO UPDATE SET id=excluded.id,value=excluded.value,"
            "confidence=excluded.confidence,observed_at=excluded.observed_at,"
            "expires_at=excluded.expires_at,sensitivity=excluded.sensitivity,"
            "provenance=excluded.provenance",
            (safe["id"], safe["subject"], safe["predicate"], json.dumps(safe["value"], sort_keys=True),
             safe["source"], safe["confidence"], safe["observed_at"], safe["expires_at"],
             safe["sensitivity"], json.dumps(safe["provenance"], sort_keys=True)))

    def delete_fact(self, fact_id: str) -> bool:
        return self._exec("DELETE FROM world_facts WHERE id=?", (fact_id,)) > 0

    def list_facts(self, subject: str | None = None, predicate: str | None = None,
                   include_expired: bool = False, limit: int = 1000) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if subject:
            clauses.append("subject=?")
            params.append(subject)
        if predicate:
            clauses.append("predicate=?")
            params.append(predicate)
        if not include_expired:
            clauses.append("expires_at>?")
            params.append(time.time())
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        rows = self._all(
            f"SELECT * FROM world_facts{where} ORDER BY observed_at DESC LIMIT ?", tuple(params))
        for row in rows:
            row["value"] = json.loads(row["value"])
            row["provenance"] = json.loads(row["provenance"])
        return rows

    def purge_expired_facts(self, now: float | None = None) -> int:
        return self._exec("DELETE FROM world_facts WHERE expires_at<=?", (now or time.time(),))

    # ------------------------------------------------------------------- goals
    def save_goal(self, goal: dict[str, Any]) -> None:
        safe = redact_value(goal)
        self._exec(
            "INSERT INTO goals(id,objective,status,data,created_at,updated_at,finished_at) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET objective=excluded.objective,"
            "status=excluded.status,data=excluded.data,updated_at=excluded.updated_at,"
            "finished_at=excluded.finished_at",
            (safe["id"], safe["objective"], safe["status"], json.dumps(safe, default=str),
             safe["created_at"], safe["updated_at"], safe.get("finished_at")))

    def get_goal(self, goal_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT data FROM goals WHERE id=?", (goal_id,))
        return json.loads(row["data"]) if row else None

    def list_goals(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if status:
            rows = self._all("SELECT data FROM goals WHERE status=? ORDER BY created_at DESC LIMIT ?",
                             (status, limit))
        else:
            rows = self._all("SELECT data FROM goals ORDER BY created_at DESC LIMIT ?", (limit,))
        return [json.loads(r["data"]) for r in rows]

    def list_active_goals(self) -> list[dict[str, Any]]:
        rows = self._all(
            "SELECT data FROM goals WHERE status IN ('draft','planned','awaiting_permit','active','paused') "
            "ORDER BY created_at")
        return [json.loads(r["data"]) for r in rows]

    # ------------------------------------------------------------------ agents
    def add_agent_token(self, token_hash: str, name: str, host_device_id: str,
                        capabilities: list[dict[str, Any]], expires_at: float) -> None:
        self._exec(
            "INSERT INTO agent_tokens(token_hash,name,host_device_id,capabilities,expires_at) VALUES(?,?,?,?,?)",
            (token_hash, name, host_device_id, json.dumps(capabilities), expires_at))

    def consume_agent_token(self, token_hash: str) -> dict[str, Any] | None:
        with self._lock:
            now = time.time()
            changed = self._exec(
                "UPDATE agent_tokens SET used_at=? WHERE token_hash=? "
                "AND used_at IS NULL AND expires_at>=?", (now, token_hash, now))
            if changed != 1:
                return None
            return self._one("SELECT * FROM agent_tokens WHERE token_hash=?", (token_hash,))

    def add_agent(self, name: str, host_device_id: str, public_key: str,
                  capabilities: list[dict[str, Any]]) -> dict[str, Any]:
        aid = "agt_" + uuid.uuid4().hex[:12]
        self._exec(
            "INSERT INTO agents(id,name,host_device_id,public_key,capabilities,created_at) VALUES(?,?,?,?,?,?)",
            (aid, name, host_device_id, public_key, json.dumps(capabilities), time.time()))
        return self.get_agent(aid)  # type: ignore[return-value]

    def _agent(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        row["capabilities"] = json.loads(row["capabilities"])
        return row

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        return self._agent(self._one("SELECT * FROM agents WHERE id=?", (agent_id,)))

    def find_agent(self, ref: str) -> dict[str, Any] | None:
        return self._agent(self._one(
            "SELECT * FROM agents WHERE id=? OR lower(name)=lower(?)", (ref, ref)))

    def list_agents(self) -> list[dict[str, Any]]:
        return [self._agent(r) for r in self._all("SELECT * FROM agents ORDER BY name")]  # type: ignore[misc]

    def update_agent_capabilities(self, agent_id: str, capabilities: list[dict[str, Any]]) -> None:
        self._exec("UPDATE agents SET capabilities=? WHERE id=?", (json.dumps(capabilities), agent_id))

    def revoke_agent(self, agent_id: str) -> bool:
        return self._exec("UPDATE agents SET status='revoked' WHERE id=? AND status='active'", (agent_id,)) > 0

    # ------------------------------------------------------- proactive triggers
    def save_trigger(self, trigger: dict[str, Any]) -> None:
        self._exec(
            "INSERT INTO proactive_triggers(id,name,event_type,subject_pattern,intent_template,"
            "cooldown_s,max_fires,fires,enabled,last_fired_at,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "event_type=excluded.event_type,subject_pattern=excluded.subject_pattern,"
            "intent_template=excluded.intent_template,cooldown_s=excluded.cooldown_s,"
            "max_fires=excluded.max_fires,fires=excluded.fires,enabled=excluded.enabled,"
            "last_fired_at=excluded.last_fired_at",
            (trigger["id"], trigger["name"], trigger["event_type"], trigger.get("subject_pattern", "*"),
             trigger["intent_template"], int(trigger.get("cooldown_s", 60)), trigger.get("max_fires"),
             int(trigger.get("fires", 0)), 1 if trigger.get("enabled", True) else 0,
             trigger.get("last_fired_at"), trigger["created_at"]))

    def _trigger(self, row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        row["enabled"] = bool(row["enabled"])
        return row

    def get_trigger(self, trigger_id: str) -> dict[str, Any] | None:
        return self._trigger(self._one("SELECT * FROM proactive_triggers WHERE id=?", (trigger_id,)))

    def list_triggers(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        sql = ("SELECT * FROM proactive_triggers WHERE enabled=1 ORDER BY created_at"
               if enabled_only else "SELECT * FROM proactive_triggers ORDER BY created_at")
        return [self._trigger(r) for r in self._all(sql)]  # type: ignore[misc]

    def reserve_trigger_firing(self, trigger_id: str, event_id: str, task_id: str,
                               now: float) -> tuple[bool, str]:
        """Atomically enforce trigger enabled/cooldown/budget and reserve one event firing."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT enabled,max_fires,fires,last_fired_at,cooldown_s FROM proactive_triggers "
                    "WHERE id=?", (trigger_id,)).fetchone()
                if row is None:
                    reason = "trigger missing"
                elif not bool(row["enabled"]):
                    reason = "trigger disabled"
                elif row["max_fires"] is not None and row["fires"] >= row["max_fires"]:
                    reason = "max_fires reached"
                elif row["last_fired_at"] is not None and now - row["last_fired_at"] < row["cooldown_s"]:
                    reason = "cooldown active"
                elif self._conn.execute(
                        "SELECT 1 FROM trigger_firings WHERE trigger_id=? AND event_id=?",
                        (trigger_id, event_id)).fetchone():
                    reason = "event already reserved"
                else:
                    self._conn.execute(
                        "INSERT INTO trigger_firings(trigger_id,event_id,task_id,status,created_at) "
                        "VALUES(?,?,?,'reserved',?)", (trigger_id, event_id, task_id, now))
                    self._conn.execute(
                        "UPDATE proactive_triggers SET fires=fires+1,last_fired_at=? WHERE id=?",
                        (now, trigger_id))
                    self._conn.execute("COMMIT")
                    return True, "reserved"
                self._conn.execute("COMMIT")
                return False, reason
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def finish_trigger_firing(self, trigger_id: str, event_id: str, status: str) -> None:
        self._exec("UPDATE trigger_firings SET status=?,finished_at=? WHERE trigger_id=? AND event_id=?",
                   (status, time.time(), trigger_id, event_id))

    def get_trigger_firing(self, trigger_id: str, event_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM trigger_firings WHERE trigger_id=? AND event_id=?",
                         (trigger_id, event_id))

    def list_pending_trigger_firings(self) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM trigger_firings WHERE status='reserved' ORDER BY created_at")

    def delete_trigger(self, trigger_id: str) -> bool:
        return self._exec("DELETE FROM proactive_triggers WHERE id=?", (trigger_id,)) > 0

    # ------------------------------------------------------------ schedules
    @staticmethod
    def _schedule(row: dict[str, Any] | None) -> dict[str, Any] | None:
        if row is None:
            return None
        row["spec"] = json.loads(row["spec"])
        row["goal_options"] = json.loads(row["goal_options"])
        return row

    def save_schedule(self, schedule: dict[str, Any]) -> None:
        safe = redact_value(schedule)
        self._exec(
            "INSERT INTO schedules(id,name,objective,kind,spec,timezone,next_run_at,end_at,max_runs,runs,"
            "status,catch_up_s,breaker_threshold,consecutive_failures,last_error,goal_options,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "name=excluded.name,objective=excluded.objective,kind=excluded.kind,spec=excluded.spec,"
            "timezone=excluded.timezone,next_run_at=excluded.next_run_at,end_at=excluded.end_at,"
            "max_runs=excluded.max_runs,status=excluded.status,catch_up_s=excluded.catch_up_s,"
            "breaker_threshold=excluded.breaker_threshold,goal_options=excluded.goal_options,"
            "updated_at=excluded.updated_at",
            (safe["id"], safe["name"], safe["objective"], safe["kind"],
             json.dumps(safe["spec"], sort_keys=True), safe.get("timezone"), safe.get("next_run_at"),
             safe.get("end_at"), safe.get("max_runs"), int(safe.get("runs", 0)), safe["status"],
             int(safe["catch_up_s"]), int(safe["breaker_threshold"]),
             int(safe.get("consecutive_failures", 0)), safe.get("last_error"),
             json.dumps(safe.get("goal_options", {}), sort_keys=True), safe["created_at"],
             safe["updated_at"]))

    def get_schedule(self, schedule_id: str) -> dict[str, Any] | None:
        return self._schedule(self._one("SELECT * FROM schedules WHERE id=?", (schedule_id,)))

    def list_schedules(self) -> list[dict[str, Any]]:
        return [self._schedule(r) for r in self._all(
            "SELECT * FROM schedules ORDER BY created_at")]  # type: ignore[misc]

    def list_due_schedules(self, now: float) -> list[dict[str, Any]]:
        return [self._schedule(r) for r in self._all(
            "SELECT * FROM schedules WHERE status='active' AND next_run_at IS NOT NULL "
            "AND next_run_at<=? ORDER BY next_run_at", (now,))]  # type: ignore[misc]

    def set_schedule_status(self, schedule_id: str, status: str) -> bool:
        return self._exec("UPDATE schedules SET status=?,updated_at=? WHERE id=?",
                          (status, time.time(), schedule_id)) == 1

    def delete_schedule(self, schedule_id: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                changed = self._conn.execute("DELETE FROM schedules WHERE id=?", (schedule_id,)).rowcount
                if changed:
                    self._conn.execute("UPDATE schedule_firings SET status='deleted',finished_at=? "
                                       "WHERE schedule_id=? AND status IN ('reserved','published')",
                                       (time.time(), schedule_id))
                self._conn.execute("COMMIT")
                return changed == 1
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def reserve_schedule_firing(self, schedule_id: str, due_at: float, next_run_at: float | None,
                                event_id: str, goal_id: str, now: float) -> tuple[bool, str]:
        """Atomically claim one due occurrence and advance its schedule."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                control = self._conn.execute(
                    "SELECT dispatch_enabled FROM control_state WHERE id=1").fetchone()
                row = self._conn.execute("SELECT * FROM schedules WHERE id=?", (schedule_id,)).fetchone()
                active = self._conn.execute(
                    "SELECT 1 FROM schedule_firings WHERE schedule_id=? "
                    "AND status IN ('reserved','published','submitted') LIMIT 1", (schedule_id,)).fetchone()
                if control is not None and not bool(control["dispatch_enabled"]):
                    reason = "dispatch disabled"
                elif row is None:
                    reason = "schedule missing"
                elif row["status"] != "active":
                    reason = "schedule not active"
                elif row["next_run_at"] is None or float(row["next_run_at"]) > now or due_at < float(row["next_run_at"]):
                    reason = "occurrence is no longer due"
                elif due_at > now:
                    reason = "occurrence is not due"
                elif active is not None:
                    reason = "an occurrence is already active"
                elif row["max_runs"] is not None and int(row["runs"]) >= int(row["max_runs"]):
                    reason = "max_runs reached"
                elif row["end_at"] is not None and due_at > float(row["end_at"]):
                    reason = "end bound reached"
                else:
                    self._conn.execute(
                        "INSERT INTO schedule_firings(schedule_id,due_at,event_id,goal_id,status,created_at) "
                        "VALUES(?,?,?,?, 'reserved',?)", (schedule_id, due_at, event_id, goal_id, now))
                    new_runs = int(row["runs"]) + 1
                    terminal = (next_run_at is None or
                                (row["max_runs"] is not None and new_runs >= int(row["max_runs"])) or
                                (row["end_at"] is not None and next_run_at > float(row["end_at"])))
                    self._conn.execute(
                        "UPDATE schedules SET runs=?,next_run_at=?,status=?,updated_at=? WHERE id=?",
                        (new_runs, None if terminal else next_run_at,
                         "completed" if terminal else row["status"],
                         now, schedule_id))
                    self._conn.execute("COMMIT")
                    return True, "reserved"
                self._conn.execute("COMMIT")
                return False, reason
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def expire_schedule(self, schedule_id: str, reason: str, now: float) -> bool:
        return self._exec(
            "UPDATE schedules SET status='expired',next_run_at=NULL,last_error=?,updated_at=? "
            "WHERE id=? AND status='active'", (reason[:500], now, schedule_id)) == 1

    def update_schedule_firing(self, schedule_id: str, due_at: float, status: str,
                               error: str | None = None) -> None:
        if status == "reserved":
            self._exec("UPDATE schedule_firings SET status='reserved',error=?,finished_at=NULL "
                       "WHERE schedule_id=? AND due_at=?",
                       (error[:500] if error else None, schedule_id, due_at))
            return
        stamp = {"published": "published_at", "submitted": "submitted_at"}.get(status, "finished_at")
        self._exec(f"UPDATE schedule_firings SET status=?,error=?,{stamp}=? "
                   "WHERE schedule_id=? AND due_at=?",
                   (status, error[:500] if error else None, time.time(), schedule_id, due_at))

    def get_schedule_firing(self, schedule_id: str, due_at: float) -> dict[str, Any] | None:
        return self._one("SELECT * FROM schedule_firings WHERE schedule_id=? AND due_at=?",
                         (schedule_id, due_at))

    def list_schedule_firings(self, schedule_id: str, limit: int = 100) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM schedule_firings WHERE schedule_id=? "
                         "ORDER BY due_at DESC LIMIT ?", (schedule_id, limit))

    def list_active_schedule_firings(self) -> list[dict[str, Any]]:
        return self._all("SELECT * FROM schedule_firings WHERE status IN "
                         "('reserved','published','submitted') ORDER BY created_at")

    def record_schedule_result(self, schedule_id: str, success: bool,
                               error: str | None = None) -> dict[str, Any] | None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT * FROM schedules WHERE id=?", (schedule_id,)).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                failures = 0 if success else int(row["consecutive_failures"]) + 1
                status = row["status"]
                if not success and failures >= int(row["breaker_threshold"]):
                    status = "broken"
                self._conn.execute(
                    "UPDATE schedules SET consecutive_failures=?,last_error=?,status=?,updated_at=? WHERE id=?",
                    (failures, None if success else (error or "failure")[:500], status,
                     time.time(), schedule_id))
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return self.get_schedule(schedule_id)

    def reset_schedule_breaker(self, schedule_id: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute("SELECT status,next_run_at FROM schedules WHERE id=?",
                                         (schedule_id,)).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return False
                active = self._conn.execute(
                    "SELECT 1 FROM schedule_firings WHERE schedule_id=? "
                    "AND status IN ('reserved','published') LIMIT 1", (schedule_id,)).fetchone()
                status = row["status"]
                if status == "broken":
                    status = "active" if row["next_run_at"] is not None or active is not None else "completed"
                self._conn.execute(
                    "UPDATE schedules SET consecutive_failures=0,last_error=NULL,status=?,updated_at=? WHERE id=?",
                    (status, time.time(), schedule_id))
                self._conn.execute("COMMIT")
                return True
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
