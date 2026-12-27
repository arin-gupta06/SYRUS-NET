"""Living Core goal coordinator: event-driven wake-up and deterministic acceptance."""
from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from syrus.server.db import Database
from syrus.server.goals import GoalEngine, GoalError
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine
from syrus.server.world import EventBus, WorldModel

from conftest import FakePlanner


POLICY = PolicyEngine({"default": "deny", "rules": [
    {"name": "low", "match": {"risk": "low"}, "effect": "allow"}]})
PLAN = {"clarification": None, "steps": [{"id": "s1", "device": "laptop", "agent": None,
        "capability": "system.info", "args": {}, "depends_on": [], "purpose": "check"}],
        "needs_followup": False}


class WorldHub:
    def __init__(self, outputs: list[dict[str, Any]], world: WorldModel | None = None,
                 fact_source: str | None = None):
        self.outputs = list(outputs)
        self.world = world
        self.fact_source = fact_source
        self.calls = []

    def is_online(self, device_id): return True
    def is_agent_online(self, agent_id): return True

    async def dispatch(self, device_id, capability, args, timeout=30.0, context=None):
        self.calls.append((capability, context))
        output = self.outputs.pop(0) if self.outputs else {"value": 0}
        if self.world is not None and self.fact_source:
            self.world.observe("device:laptop", "healthy", True, source=self.fact_source,
                               ttl_s=300, provenance={"task_id": context.get("task_id")})
        return {"ok": True, "output": output}


def setup(tmp_path, planner_responses, outputs=None, source=None):
    db = Database(tmp_path / "goal.db")
    db.add_device("laptop", "test", "A" * 43 + "=", [], [{"name": "system.info", "meta": {}}])
    world = WorldModel(db)
    bus = EventBus(world)
    hub = WorldHub(outputs or [{"value": 42}] * 5, world, source)
    orch = Orchestrator(db, hub, POLICY, FakePlanner(planner_responses), world=world)
    goals = GoalEngine(db, orch, world, bus)
    return db, world, bus, hub, orch, goals


async def wait_goal(db, goal_id, statuses=("completed", "failed", "paused"), timeout=5):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        g = db.get_goal(goal_id)
        if g and g["status"] in statuses:
            return g
        await asyncio.sleep(0.01)
    raise AssertionError(db.get_goal(goal_id))


@pytest.mark.asyncio
async def test_goal_completes_from_signed_result_field_without_get_polling(tmp_path):
    db, world, bus, hub, orch, goals = setup(tmp_path, [PLAN], [{"value": 42}])
    goal = goals.create_goal("measure the answer", max_tasks=2, acceptance=[{
        "type": "capability_result_field", "capability": "system.info", "field": "value",
        "operator": "eq", "value": 42, "label": "answer is 42"}])
    done = await wait_goal(db, goal["id"])
    assert done["status"] == "completed" and len(done["task_ids"]) == 1
    assert done["verification"][0]["satisfied"] is True
    assert done["verification"][0]["evidence"]["value"] == 42
    events = [e["type"] for e in db.list_events(limit=100)]
    assert "task.finished" in events and "goal.completed" in events
    await orch.shutdown(); goals.close(); bus.close(); db.close()


@pytest.mark.asyncio
async def test_unmet_acceptance_runs_bounded_second_iteration_then_fails(tmp_path):
    db, world, bus, hub, orch, goals = setup(tmp_path, [PLAN, PLAN], [{"value": 1}, {"value": 2}])
    goal = goals.create_goal("reach 99", max_tasks=2, acceptance=[{
        "type": "capability_result_field", "capability": "system.info", "field": "value",
        "operator": "eq", "value": 99, "label": "value reaches 99"}])
    done = await wait_goal(db, goal["id"])
    assert done["status"] == "failed" and len(done["task_ids"]) == 2
    assert done["failure_reason"].startswith("acceptance criteria unmet")
    assert all(not v["satisfied"] for v in done["verification"])
    assert db.get_task(done["task_ids"][1])["goal_id"] == goal["id"]
    await orch.shutdown(); goals.close(); bus.close(); db.close()


@pytest.mark.asyncio
async def test_trusted_fact_acceptance_rejects_external_fact(tmp_path):
    db, world, bus, hub, orch, goals = setup(tmp_path, [PLAN], source="external")
    goal = goals.create_goal("verify health", max_tasks=1, acceptance=[{
        "type": "fact_equals", "subject": "device:laptop", "predicate": "healthy",
        "value": True, "trusted_only": True, "max_age_s": 60, "label": "trusted health"}])
    done = await wait_goal(db, goal["id"])
    assert done["status"] == "failed"
    assert done["verification"][0]["reason"] == "no fresh trusted fact"
    assert world.get("device:laptop", "healthy", "external") is not None
    await orch.shutdown(); goals.close(); bus.close(); db.close()


@pytest.mark.asyncio
async def test_fresh_system_fact_satisfies_acceptance(tmp_path):
    db, world, bus, hub, orch, goals = setup(tmp_path, [PLAN], source="system")
    goal = goals.create_goal("verify health", acceptance=[{
        "type": "fact_equals", "subject": "device:laptop", "predicate": "healthy",
        "value": True, "trusted_only": True, "max_age_s": 60}])
    done = await wait_goal(db, goal["id"])
    assert done["status"] == "completed"
    assert done["verification"][0]["evidence"]["source"] == "system"
    await orch.shutdown(); goals.close(); bus.close(); db.close()


@pytest.mark.asyncio
async def test_supervised_goal_pauses_instead_of_replanning(tmp_path):
    db, world, bus, hub, orch, goals = setup(tmp_path, [PLAN], [{"value": 1}])
    goal = goals.create_goal("reach 99", autonomy="supervised", max_tasks=3, acceptance=[{
        "type": "capability_result_field", "capability": "system.info", "field": "value", "value": 99}])
    paused = await wait_goal(db, goal["id"])
    assert paused["status"] == "paused" and len(paused["task_ids"]) == 1
    assert "owner review" in paused["pause_reason"]
    await orch.shutdown(); goals.close(); bus.close(); db.close()


def test_acceptance_language_rejects_code_and_invalid_criteria(tmp_path):
    db, world, bus, hub, orch, goals = setup(tmp_path, [])
    with pytest.raises(GoalError, match="not supported"):
        goals.create_goal("x goal", acceptance=[{"type": "python", "code": "os.system('x')"}],
                          auto_start=False)
    with pytest.raises(GoalError, match="operator"):
        goals.create_goal("x goal", acceptance=[{"type": "fact_numeric_threshold",
                          "subject": "x", "predicate": "y", "operator": "exec", "value": 1}],
                          auto_start=False)
    goals.close(); bus.close(); db.close()


def test_governed_memory_stores_refs_not_raw_tool_output(tmp_path):
    from syrus.server.memory import MemoryStore

    db = Database(tmp_path / "memory.db")
    memory = MemoryStore(db)
    goal = {"id": "goal_1", "objective": "verify backup", "status": "completed",
            "verification": [{"criterion": {"type": "fact_equals", "label": "backup healthy"},
                              "satisfied": True, "reason": "fresh trusted fact matched",
                              "evidence": {"fact_id": "fact_1", "source": "system"}}]}
    first = memory.record_goal_outcome(goal, "tsk_1")
    memory.record_goal_outcome(goal, "tsk_1")                  # idempotent
    rows = memory.query(subject="goal:goal_1")
    assert len(rows) == 1 and rows[0]["trust"] == "verified"
    assert rows[0]["provenance"] == {"goal_id": "goal_1", "task_id": "tsk_1",
                                      "basis": "deterministic_acceptance"}
    assert rows[0]["data"]["verification"][0]["evidence"]["fact_id"] == "fact_1"
    assert "raw tool output" not in str(rows[0]).lower()
    assert db.delete_memory(first["id"])
    db.close()
