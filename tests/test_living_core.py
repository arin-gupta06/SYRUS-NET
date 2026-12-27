"""Phase 1 Living Core: durable event delivery, idempotent triggers and persistent stop."""
from __future__ import annotations

import asyncio
import threading
import time

import pytest

from syrus.server.db import Database
from syrus.server.goals import GoalEngine
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine
from syrus.server.proactive import ProactiveEngine
from syrus.server.world import EventBus, WorldModel

from conftest import FakeHub, FakePlanner


POLICY = PolicyEngine({"default": "deny", "rules": [
    {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
    {"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"},
]})
PLAN = {"clarification": None, "steps": [{
    "id": "s1", "device": "laptop", "agent": None, "capability": "system.info",
    "args": {}, "depends_on": [], "purpose": "observe",
}], "needs_followup": False}


def _device(db: Database):
    return db.add_device("laptop", "test", "A" * 43 + "=", [],
                         [{"name": "system.info", "meta": {}}])


async def _wait(db: Database, predicate, timeout: float = 4.0):
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        value = predicate()
        if value:
            return value
        await asyncio.sleep(0.01)
    raise AssertionError("condition not reached")


def test_internal_world_events_use_the_same_bus_as_api_events(tmp_path):
    db = Database(tmp_path / "events.db")
    world = WorldModel(db)
    bus = EventBus(world)
    seen = []
    bus.subscribe("device.connected", seen.append)
    world.observe("device:d1", "presence", {"online": True}, event_type="device.connected")
    assert [e["type"] for e in seen] == ["device.connected"]
    assert seen[0]["seq"] == 1 and db.list_events()[0]["id"] == seen[0]["id"]
    bus.close()
    db.close()


def test_named_consumer_replays_after_failure_and_acks_only_success(tmp_path):
    db = Database(tmp_path / "replay.db")
    world = WorldModel(db)
    bus = EventBus(world)
    calls = []

    def broken(event):
        calls.append(event["id"])
        raise RuntimeError("crash after event was durable")

    bus.subscribe("*", broken, consumer="worker")
    event = bus.publish("device.disconnected", "device:d1", {})
    assert calls == [event["id"]] and db.consumer_offset("worker") == 0
    bus.close()

    world2 = WorldModel(db)
    bus2 = EventBus(world2)
    recovered = []
    bus2.subscribe("*", recovered.append, consumer="worker")
    assert bus2.replay_consumer("worker") == 1
    assert [e["id"] for e in recovered] == [event["id"]]
    assert db.consumer_offset("worker") == event["seq"]
    assert bus2.replay_consumer("worker") == 0
    bus2.close()
    db.close()


def test_expired_events_are_not_replayed(tmp_path):
    db = Database(tmp_path / "expiry.db")
    world = WorldModel(db)
    event = world.record_event("old.event", "system:x", {}, ttl_s=1)
    db._exec("UPDATE events SET expires_at=? WHERE id=?", (time.time() - 1, event["id"]))
    bus = EventBus(world)
    seen = []
    bus.subscribe("*", seen.append, consumer="late")
    assert bus.replay_consumer("late") == 0 and seen == []
    assert db.list_events() == []
    bus.close()
    db.close()


@pytest.mark.asyncio
async def test_proactive_replays_event_after_restart_exactly_once_with_external_taint(tmp_path):
    db = Database(tmp_path / "proactive.db")
    _device(db)
    world = WorldModel(db)
    bus = EventBus(world)
    hub = FakeHub()
    planner = FakePlanner([PLAN])
    orch = Orchestrator(db, hub, POLICY, planner, world=world)
    goals = GoalEngine(db, orch, world)
    # Trigger exists before the event, but no proactive consumer is alive when it is published.
    proactive_seed = ProactiveEngine(db, orch, bus, goals)
    trig = proactive_seed.create_trigger("disconnect-check", "device.disconnected",
                                         "check {subject}", max_fires=1)
    proactive_seed.close()
    event = bus.publish("device.disconnected", "device:laptop", {})
    assert len(db.list_tasks()) == 0

    proactive = ProactiveEngine(db, orch, bus, goals)
    assert proactive.start() >= 1
    task = await _wait(db, lambda: next((t for t in db.list_tasks() if t["id"].startswith("tsk_p_")), None))
    assert task["source_taint"] == "external"
    firing = db.get_trigger_firing(trig["id"], event["id"])
    assert firing and firing["status"] == "submitted" and firing["task_id"] == task["id"]
    assert proactive.start() == 0
    assert len([t for t in db.list_tasks() if t["id"] == task["id"]]) == 1
    await orch.shutdown()
    proactive.close()
    bus.close()
    db.close()


def test_trigger_reservation_is_atomic_across_connections(tmp_path):
    path = tmp_path / "race.db"
    db1, db2 = Database(path), Database(path)
    trigger = {"id": "trig_race", "name": "race", "event_type": "x", "subject_pattern": "*",
               "intent_template": "x", "cooldown_s": 60, "max_fires": 1, "fires": 0,
               "enabled": True, "last_fired_at": None, "created_at": time.time()}
    db1.save_trigger(trigger)
    results = []

    def reserve(db, task):
        results.append(db.reserve_trigger_firing("trig_race", "evt_1", task, time.time())[0])

    threads = [threading.Thread(target=reserve, args=(db1, "tsk_1")),
               threading.Thread(target=reserve, args=(db2, "tsk_2"))]
    for t in threads: t.start()
    for t in threads: t.join()
    assert sorted(results) == [False, True]
    assert db1.get_trigger("trig_race")["fires"] == 1
    db1.close(); db2.close()


@pytest.mark.asyncio
async def test_persistent_emergency_stop_blocks_submit_recovery_and_dispatch(tmp_path):
    path = tmp_path / "stop.db"
    db = Database(path)
    _device(db)
    hub = FakeHub()
    orch = Orchestrator(db, hub, POLICY, FakePlanner([PLAN]))
    goals = GoalEngine(db, orch)

    # An unrelated direct task (not attached to a goal) is also cancelled by stop_all.
    task = orch.submit_direct("laptop", "system.info", {})
    await asyncio.sleep(0.01)
    stopped = goals.stop_all(reason="owner pressed the physical stop")
    assert stopped["emergency_stop"] and stopped["stop_generation"] == 1
    assert task["id"] in stopped["stopped_tasks"] or db.get_task(task["id"])["finished_at"] is not None
    assert db.dispatch_enabled() is False
    with pytest.raises(ValueError, match="emergency stop"):
        orch.submit_direct("laptop", "system.info", {})
    await orch.shutdown()
    db.close()

    # Restart does not clear it and active work is not recovered.
    db2 = Database(path)
    orch2 = Orchestrator(db2, FakeHub(), POLICY, FakePlanner([PLAN]))
    assert db2.dispatch_enabled() is False
    assert await orch2.recover() == []
    state = db2.control_state()
    assert state["reason"] == "owner pressed the physical stop" and state["stop_generation"] == 1
    cleared = GoalEngine(db2, orch2).clear_emergency_stop()
    assert cleared["dispatch_enabled"] and cleared["stop_generation"] == 1
    assert orch2.submit_direct("laptop", "system.info", {})
    await orch2.shutdown()
    db2.close()


def test_task_lease_claim_is_atomic_and_expired_lease_transfers(tmp_path):
    path = tmp_path / "leases.db"
    a, b = Database(path), Database(path)
    results = []

    def claim(db, owner):
        results.append((owner, db.claim_task("tsk_1", owner, ttl_s=45, now=100.0)))

    threads = [threading.Thread(target=claim, args=(a, "one")),
               threading.Thread(target=claim, args=(b, "two"))]
    for t in threads: t.start()
    for t in threads: t.join()
    assert sum(1 for _, ok in results if ok) == 1
    winner = next(owner for owner, ok in results if ok)
    loser = "two" if winner == "one" else "one"
    assert not b.claim_task("tsk_1", loser, now=120.0)
    assert b.claim_task("tsk_1", loser, now=146.0)      # 45-second lease expired
    lease = a.get_task_lease("tsk_1")
    assert lease["owner_id"] == loser and lease["generation"] == 2
    assert not a.renew_task_lease("tsk_1", winner)
    a.close(); b.close()


class SlowHub(FakeHub):
    def __init__(self):
        super().__init__()
        self.calls = []

    async def dispatch(self, device_id, capability, args, timeout=30.0, context=None):
        self.calls.append(context)
        await asyncio.sleep(0.2)
        return {"ok": True, "output": {"done": True}}


@pytest.mark.asyncio
async def test_two_orchestrators_cannot_recover_and_execute_the_same_task(tmp_path):
    path = tmp_path / "two.db"
    seed = Database(path)
    dev = _device(seed)
    task = {"id": "tsk_shared", "kind": "direct", "intent": "x", "status": "running",
            "created_at": time.time(), "finished_at": None, "clarification": None, "error": None,
            "steps": [{"id": "s1", "device": "laptop", "device_id": dev["id"],
                       "capability": "system.info", "args": {}, "depends_on": [], "purpose": "x",
                       "risk": "low", "status": "pending", "policy": None, "approval_id": None,
                       "result": None, "error": None}],
            "budget": {"max_steps": 10, "max_dispatch_attempts": 12, "max_duration_s": 600,
                       "max_result_bytes": 4194304, "max_replans": 3},
            "usage": {"steps_started": 0, "dispatch_attempts": 0, "result_bytes": 0},
            "execution_started_at": time.time(), "source_taint": "owner", "goal_id": None}
    seed.save_task(task)
    seed.close()

    db1, db2 = Database(path), Database(path)
    hub1, hub2 = SlowHub(), SlowHub()
    one = Orchestrator(db1, hub1, POLICY, FakePlanner())
    two = Orchestrator(db2, hub2, POLICY, FakePlanner())
    recovered = await asyncio.gather(one.recover(), two.recover())
    assert sorted(map(len, recovered)) == [0, 1]
    await _wait(db1, lambda: (t := db1.get_task("tsk_shared")) and t.get("finished_at") and t)
    assert len(hub1.calls) + len(hub2.calls) == 1
    assert len(db1.list_attempts(task_id="tsk_shared")) == 1
    await one.shutdown(); await two.shutdown()
    db1.close(); db2.close()
