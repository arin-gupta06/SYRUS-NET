from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import pytest

from syrus.server.db import Database
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine

from conftest import FakePlanner


class ScriptedHub:
    def __init__(self, results: list[dict[str, Any]] | None = None, delay: float = 0.0):
        self.results = list(results or [])
        self.delay = delay
        self.calls: list[dict[str, Any]] = []
        self.active = 0
        self.max_active = 0

    def is_online(self, device_id: str) -> bool:
        return True

    def is_agent_online(self, agent_id: str) -> bool:
        return True

    async def dispatch(self, device_id, capability, args, timeout=30.0, context=None):
        return await self._run("device", device_id, capability, args, context)

    async def dispatch_agent(self, agent_id, capability, args, timeout=30.0, context=None):
        return await self._run("agent", agent_id, capability, args, context)

    async def _run(self, kind, target_id, capability, args, context):
        self.calls.append({"kind": kind, "target_id": target_id, "capability": capability,
                           "args": args, "context": context})
        self.active += 1
        self.max_active = max(self.max_active, self.active)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            if self.results:
                return self.results.pop(0)
            return {"ok": True, "output": {"done": True}}
        finally:
            self.active -= 1


def _policy(confirm_high: bool = True) -> PolicyEngine:
    rules = [{"name": "low", "match": {"risk": "low"}, "effect": "allow"}]
    if confirm_high:
        rules.append({"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"})
    return PolicyEngine({"default": "deny", "rules": rules})


def _device(db: Database, name="laptop"):
    return db.add_device(name, "test", "A" * 43 + "=", [], [
        {"name": "system.info", "meta": {}},
        {"name": "fs.read", "meta": {"roots": ["C:\\tmp"]}},
        {"name": "exec.run", "meta": {"commands": ["hostname"]}},
    ])


async def _wait(db: Database, task_id: str, status: str | None = None, timeout=3.0):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        task = db.get_task(task_id)
        if task and (task["finished_at"] or (status and task["status"] == status)):
            return task
        await asyncio.sleep(0.01)
    raise AssertionError(f"task {task_id} did not reach {status or 'completion'}: {db.get_task(task_id)}")


def _manual_task(db: Database, capability: str, status: str, step_status: str,
                 risk: str = "low", task_id: str = "tsk_manual",
                 device_id: str = "dev_x") -> dict[str, Any]:
    task = {"id": task_id, "kind": "direct", "intent": "manual", "status": status,
            "created_at": time.time(), "finished_at": None, "clarification": None, "error": None,
            "steps": [{"id": "s1", "device": "laptop", "device_id": device_id,
                       "capability": capability, "args": {}, "depends_on": [], "purpose": "test",
                       "risk": risk, "status": step_status, "policy": None, "approval_id": None,
                       "result": None, "error": None}]}
    db.save_task(task)
    return task


@pytest.mark.asyncio
async def test_transient_idempotent_failure_retries_with_attempts(data_dir):
    db = Database(data_dir / "retry.db")
    _device(db)
    hub = ScriptedHub([
        {"ok": False, "error": "device offline"},
        {"ok": False, "error": "timed out after 30s"},
        {"ok": True, "output": {"cpu": 1}},
    ])
    orch = Orchestrator(db, hub, _policy(), FakePlanner(), max_attempts=3)
    task = orch.submit_direct("laptop", "system.info", {})
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert done["steps"][0]["attempts"] == 3
    attempts = db.list_attempts(task_id=task["id"])
    assert [a["status"] for a in attempts] == ["failed", "failed", "succeeded"]
    assert len({a["idempotency_key"] for a in attempts}) == 3


@pytest.mark.asyncio
async def test_non_idempotent_operation_is_not_retried(data_dir):
    db = Database(data_dir / "noretry.db")
    _device(db)
    hub = ScriptedHub([{"ok": False, "error": "device offline"}])
    orch = Orchestrator(db, hub, _policy(), FakePlanner(), max_attempts=3)
    task = orch.submit_direct("laptop", "exec.run", {"command_id": "hostname"})
    await _wait(db, task["id"], "awaiting_approval")
    approval = db.list_approvals("pending")[0]
    assert orch.decide(approval["id"], True)
    done = await _wait(db, task["id"])
    assert done["status"] == "failed"
    attempts = db.list_attempts(task_id=task["id"])
    assert len(attempts) == 1
    assert attempts[0]["status"] == "failed"


@pytest.mark.asyncio
async def test_per_target_concurrency_is_bounded(data_dir):
    db = Database(data_dir / "serial.db")
    _device(db)
    hub = ScriptedHub(delay=0.05)
    orch = Orchestrator(db, hub, _policy(), FakePlanner(), max_target_concurrency=1)
    t1 = orch.submit_direct("laptop", "system.info", {})
    t2 = orch.submit_direct("laptop", "system.info", {})
    d1, d2 = await asyncio.gather(_wait(db, t1["id"]), _wait(db, t2["id"]))
    assert d1["status"] == d2["status"] == "completed"
    assert hub.max_active == 1


@pytest.mark.asyncio
async def test_cancel_running_task_marks_attempts_interrupted(data_dir):
    db = Database(data_dir / "cancel.db")
    _device(db)
    hub = ScriptedHub(delay=5.0)
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    task = orch.submit_direct("laptop", "system.info", {})
    await asyncio.sleep(0.05)
    assert orch.cancel_task(task["id"])
    done = await _wait(db, task["id"])
    assert done["status"] == "cancelled"
    assert done["steps"][0]["status"] == "cancelled"
    attempts = db.list_attempts(task_id=task["id"])
    assert attempts[0]["status"] == "interrupted"


@pytest.mark.asyncio
async def test_recovery_retries_read_only_and_marks_unknown_for_side_effects(data_dir):
    db = Database(data_dir / "recover.db")
    device = _device(db)
    hub = ScriptedHub()
    orch = Orchestrator(db, hub, _policy(), FakePlanner())

    read_task = _manual_task(db, "system.info", "running", "running", task_id="tsk_read",
                             device_id=device["id"])
    db.save_task(read_task)
    prior = db.create_attempt("tsk_read", "s1", 1, "device", device["id"],
                              "tsk_read:s1:1", {"capability": "system.info", "args": {}})
    db.start_attempt(prior["id"])
    write_task = _manual_task(db, "exec.run", "running", "running", risk="high",
                              task_id="tsk_write", device_id=device["id"])
    db.save_task(write_task)
    # The side-effecting job really was sent (write-ahead record exists) before the crash.
    w_attempt = db.create_attempt("tsk_write", "s1", 1, "device", device["id"],
                                  "tsk_write:s1:1", {"capability": "exec.run", "args": {}})
    db.start_attempt(w_attempt["id"])
    now = time.time()
    db.record_job({"job_id": "job_w", "target_type": "device", "target_id": device["id"],
                   "capability": "exec.run", "args": {}, "issued_at": now, "expires_at": now + 60},
                  "sig", "tsk_write:s1:1", "tsk_write", "s1")

    recovered = await orch.recover()
    assert set(recovered) == {"tsk_read", "tsk_write"}
    read_done = await _wait(db, "tsk_read")
    write_done = await _wait(db, "tsk_write")
    assert read_done["status"] == "completed"
    assert write_done["status"] == "failed"
    assert write_done["steps"][0]["status"] == "unknown"
    assert "not retried" in write_done["steps"][0]["error"]
    read_attempts = db.list_attempts(task_id="tsk_read")
    assert [a["status"] for a in read_attempts] == ["interrupted", "succeeded"]
    assert len({a["idempotency_key"] for a in read_attempts}) == 2
    assert len([c for c in hub.calls if c["capability"] == "exec.run"]) == 0


@pytest.mark.asyncio
async def test_approval_waits_survive_orchestrator_restart(data_dir):
    db = Database(data_dir / "approval.db")
    _device(db)
    hub1 = ScriptedHub()
    orch1 = Orchestrator(db, hub1, _policy(), FakePlanner(), approval_timeout_s=10)
    task = orch1.submit_direct("laptop", "fs.read", {"path": "C:\\tmp\\a.txt"})
    waiting = await _wait(db, task["id"], "awaiting_approval")
    approval_id = waiting["steps"][0]["approval_id"]
    await orch1.shutdown()

    hub2 = ScriptedHub()
    orch2 = Orchestrator(db, hub2, _policy(), FakePlanner(), approval_timeout_s=10)
    assert await orch2.recover() == [task["id"]]
    await _wait(db, task["id"], "awaiting_approval")
    assert orch2.decide(approval_id, True)
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert hub2.calls[0]["context"]["approval_id"] == approval_id
    assert hub1.calls == []


@pytest.mark.asyncio
async def test_planning_task_fails_cleanly_on_restart(data_dir):
    db = Database(data_dir / "planning.db")
    task = {"id": "tsk_planning", "kind": "intent", "intent": "do something", "status": "planning",
            "created_at": time.time(), "finished_at": None, "clarification": None,
            "error": None, "steps": []}
    db.save_task(task)
    orch = Orchestrator(db, ScriptedHub(), _policy(), FakePlanner())
    assert await orch.recover() == []
    done = db.get_task("tsk_planning")
    assert done["status"] == "failed"
    assert "restarted" in done["error"]
