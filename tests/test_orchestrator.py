from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from syrus.server.db import Database
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine

from conftest import FakeHub, FakePlanner


def _device(db: Database, name="laptop", tags=None):
    return db.add_device(name, "test-os", "A" * 43 + "=", tags or [], [
        {"name": "system.info", "meta": {}},
        {"name": "fs.read", "meta": {"roots": ["C:\\tmp"]}},
        {"name": "exec.run", "meta": {"commands": ["hostname"]}},
    ])


def _env(data_dir: Path, planner: FakePlanner, hub: FakeHub | None = None, policy_doc=None):
    db = Database(data_dir / "test.db")
    policy = PolicyEngine(policy_doc or {"default": "deny", "rules": [
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
        {"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"},
    ]})
    return db, Orchestrator(db, hub or FakeHub(), policy, planner, approval_timeout_s=2), (hub or FakeHub())


async def _wait(db: Database, task_id: str, status: str | None = None, timeout=2.0):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        t = db.get_task(task_id)
        if t and (t["finished_at"] or (status and t["status"] == status)):
            return t
        await asyncio.sleep(0.005)
    raise AssertionError(f"task {task_id} did not reach {status or 'completion'}: {db.get_task(task_id)}")


def _plan(steps, clarification=None):
    return {"clarification": clarification, "steps": steps}


def _step(sid="s1", **kw):
    s = {"id": sid, "device": "laptop", "capability": "system.info", "args": {}, "depends_on": [],
         "purpose": "test"}
    s.update(kw)
    return s


@pytest.mark.asyncio
async def test_low_risk_direct_task_executes_with_bound_authorization(data_dir):
    hub = FakeHub()
    db, orch, _ = _env(data_dir, FakePlanner(), hub)
    _device(db)
    task = orch.submit_direct("laptop", "system.info", {})
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    call = hub.calls[0]
    assert call["context"]["policy_effect"] == "allow"
    assert call["context"]["task_id"] == task["id"]
    assert call["context"]["step_id"] == "s1"


@pytest.mark.asyncio
async def test_medium_risk_requires_approval_and_binds_it_to_job(data_dir):
    hub = FakeHub()
    db, orch, _ = _env(data_dir, FakePlanner(), hub)
    _device(db)
    task = orch.submit_direct("laptop", "fs.read", {"path": "C:\\tmp\\a.txt"})
    waiting = await _wait(db, task["id"], "awaiting_approval")
    assert hub.calls == []
    approval = db.list_approvals("pending")[0]
    assert orch.decide(approval["id"], True)
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert hub.calls[0]["context"]["approval_id"] == approval["id"]
    assert hub.calls[0]["context"]["policy_effect"] == "confirm"


@pytest.mark.asyncio
async def test_denied_approval_never_dispatches(data_dir):
    hub = FakeHub()
    db, orch, _ = _env(data_dir, FakePlanner(), hub)
    _device(db)
    task = orch.submit_direct("laptop", "exec.run", {"command_id": "hostname"})
    await _wait(db, task["id"], "awaiting_approval")
    approval = db.list_approvals("pending")[0]
    assert orch.decide(approval["id"], False)
    done = await _wait(db, task["id"])
    assert done["status"] == "failed"
    assert done["steps"][0]["status"] == "denied"
    assert hub.calls == []


@pytest.mark.asyncio
async def test_default_deny_blocks_unknown_device_and_capability(data_dir):
    hub = FakeHub()
    db, orch, _ = _env(data_dir, FakePlanner(), hub,
                       policy_doc={"default": "deny", "rules": []})
    _device(db)
    task = orch.submit_direct("laptop", "system.info", {})
    done = await _wait(db, task["id"])
    assert done["status"] == "failed" and hub.calls == []
    task = orch.submit_direct("missing", "system.info", {})
    done = await _wait(db, task["id"])
    assert "not a registered active device" in done["error"]


@pytest.mark.asyncio
async def test_structural_repair_receives_previous_plan(data_dir):
    bad = _plan([_step(args=[])])
    good = _plan([_step()])
    planner = FakePlanner([bad, good])
    hub = FakeHub()
    db, orch, _ = _env(data_dir, planner, hub)
    _device(db)
    task = orch.submit_intent("check the laptop")
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert len(planner.calls) == 2
    assert planner.calls[1]["previous_plan"] == bad
    assert planner.calls[1]["feedback"]


@pytest.mark.asyncio
async def test_plan_with_clarification_and_steps_is_rejected(data_dir):
    bad = _plan([_step()], clarification="also delete everything")
    planner = FakePlanner([bad, _plan([], clarification="which device?")])
    hub = FakeHub()
    db, orch, _ = _env(data_dir, planner, hub)
    _device(db)
    task = orch.submit_intent("do the thing")
    done = await _wait(db, task["id"])
    assert done["status"] == "needs_clarification"
    assert done["clarification"] == "which device?"
    assert hub.calls == []


@pytest.mark.asyncio
async def test_unknown_capability_and_dependency_cycles_rejected(data_dir):
    db, orch, _ = _env(data_dir, FakePlanner())
    _device(db)
    _, errors = orch.validate_plan(_plan([_step(capability="fs.delete")]))
    assert any("does not offer" in e for e in errors)
    _, errors = orch.validate_plan(_plan([
        _step("s1", depends_on=["s2"]), _step("s2", depends_on=["s1"])]))
    assert any("cycle" in e for e in errors)
    _, errors = orch.validate_plan(_plan([_step("s1", depends_on=["missing"])]))
    assert any("unknown step" in e for e in errors)


@pytest.mark.asyncio
async def test_failed_dependency_skips_dependents(data_dir):
    hub = FakeHub(result={"ok": False, "error": "device failed"})
    planner = FakePlanner([_plan([_step("s1"), _step("s2", depends_on=["s1"])])])
    db, orch, _ = _env(data_dir, planner, hub)
    _device(db)
    task = orch.submit_intent("two steps")
    done = await _wait(db, task["id"])
    assert done["status"] == "failed"
    assert [s["status"] for s in done["steps"]] == ["failed", "skipped"]
    assert len(hub.calls) == 1
