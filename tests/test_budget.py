from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from syrus.server.db import Database
from syrus.server.orchestrator import Orchestrator, normalize_budget
from syrus.server.policy import PolicyEngine

from conftest import FakeHub, FakePlanner


def _policy() -> PolicyEngine:
    return PolicyEngine({"default": "deny", "rules": [
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
        {"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"},
    ]})


def _device(db: Database):
    return db.add_device("laptop", "test", "A" * 43 + "=", [], [
        {"name": "system.info", "meta": {}},
        {"name": "fs.read", "meta": {"roots": ["C:\\tmp"]}},
    ])


def _plan(steps):
    return {"clarification": None, "steps": steps}


def _step(sid, capability="system.info", depends_on=None):
    return {"id": sid, "device": "laptop", "agent": None, "capability": capability,
            "args": {}, "depends_on": depends_on or [], "purpose": "test"}


async def _wait(db: Database, task_id: str, timeout=5.0):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        task = db.get_task(task_id)
        if task and task["finished_at"]:
            return task
        await asyncio.sleep(0.01)
    raise AssertionError(f"task did not finish: {db.get_task(task_id)}")


def test_budget_validation():
    assert normalize_budget(None)["max_steps"] == 10
    assert normalize_budget({"max_steps": 2})["max_steps"] == 2
    with pytest.raises(ValueError):
        normalize_budget({"max_steps": 0})
    with pytest.raises(ValueError):
        normalize_budget({"unknown": 1})
    with pytest.raises(ValueError):
        normalize_budget({"max_duration_s": True})


@pytest.mark.asyncio
async def test_step_budget_stops_remaining_steps(data_dir):
    db = Database(data_dir / "steps.db")
    _device(db)
    planner = FakePlanner([_plan([_step("s1"), _step("s2", depends_on=["s1"])])])
    orch = Orchestrator(db, FakeHub(), _policy(), planner)
    task = orch.submit_intent("two steps", budget={"max_steps": 1})
    done = await _wait(db, task["id"])
    assert done["status"] == "budget_exceeded"
    assert done["budget_exceeded"] == "task exceeded its 1 step budget"
    assert done["steps"][0]["status"] == "succeeded"
    assert done["steps"][1]["status"] == "skipped"


@pytest.mark.asyncio
async def test_default_step_budget_is_ten(data_dir):
    db = Database(data_dir / "steps2.db")
    _device(db)
    planner2 = FakePlanner([_plan([_step("s1")])])
    orch2 = Orchestrator(db, FakeHub(), _policy(), planner2)
    task2 = orch2.submit_intent("one step")
    done = await _wait(db, task2["id"])
    assert done["status"] == "completed"
    assert done["budget"]["max_steps"] == 10


@pytest.mark.asyncio
async def test_attempt_budget_limits_retries(data_dir):
    db = Database(data_dir / "attempts.db")
    _device(db)
    hub = FakeHub(result={"ok": False, "error": "device offline"})
    orch = Orchestrator(db, hub, _policy(), FakePlanner(), max_attempts=5)
    task = orch._new_task("direct", "test", {"max_dispatch_attempts": 1})
    task["steps"] = [{"id": "s1", "device": "laptop", "device_id": db.find_device("laptop")["id"],
                      "capability": "system.info", "args": {}, "depends_on": [],
                      "purpose": "test", "risk": "low", "status": "pending",
                      "policy": None, "approval_id": None, "result": None, "error": None}]
    db.save_task(task)
    await orch._execute(task)
    done = db.get_task(task["id"])
    assert done["status"] == "budget_exceeded"
    assert len(hub.calls) == 1
    attempts = db.list_attempts(task_id=task["id"])
    assert len(attempts) == 1


@pytest.mark.asyncio
async def test_time_budget_marks_slow_task_exceeded(data_dir):
    db = Database(data_dir / "time.db")
    _device(db)
    hub = FakeHub()
    hub.delay = 0.2
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    task = orch._new_task("direct", "test", {"max_duration_s": 5})
    task["execution_started_at"] = __import__("time").time() - 10
    task["steps"] = [{"id": "s1", "device": "laptop", "device_id": db.find_device("laptop")["id"],
                      "capability": "system.info", "args": {}, "depends_on": [],
                      "purpose": "test", "risk": "low", "status": "pending",
                      "policy": None, "approval_id": None, "result": None, "error": None}]
    db.save_task(task)
    await orch._execute(task)
    done = db.get_task(task["id"])
    assert done["status"] == "budget_exceeded"
    assert "time budget" in done["error"]
    assert hub.calls == []


@pytest.mark.asyncio
async def test_result_budget_does_not_store_oversized_output(data_dir):
    db = Database(data_dir / "result.db")
    _device(db)
    hub = FakeHub(result={"ok": True, "output": {"blob": "x" * 5000}})
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    task = orch._new_task("direct", "test", {"max_result_bytes": 1024})
    task["steps"] = [{"id": "s1", "device": "laptop", "device_id": db.find_device("laptop")["id"],
                      "capability": "system.info", "args": {}, "depends_on": [],
                      "purpose": "test", "risk": "low", "status": "pending",
                      "policy": None, "approval_id": None, "result": None, "error": None}]
    db.save_task(task)
    await orch._execute(task)
    done = db.get_task(task["id"])
    assert done["status"] == "budget_exceeded"
    assert done["steps"][0]["result"] is None
    assert "result-byte" in done["error"]


@pytest.mark.asyncio
async def test_direct_submit_with_custom_budget(data_dir):
    db = Database(data_dir / "custom.db")
    _device(db)
    orch = Orchestrator(db, FakeHub(), _policy(), FakePlanner())
    task = orch.submit_direct("laptop", "system.info", {}, budget={"max_steps": 2})
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert done["budget"]["max_steps"] == 2
