from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient

from syrus.server.app import create_app
from syrus.server.db import Database
from syrus.server.scheduler import Scheduler, SchedulerError, next_daily
from syrus.server.world import EventBus, WorldModel
from conftest import FakePlanner


class StubGoals:
    emergency_stop = False

    def __init__(self, db: Database):
        self.db = db

    def create_goal(self, objective: str, **kwargs):
        goal_id = kwargs["goal_id"]
        existing = self.db.get_goal(goal_id)
        if existing:
            return existing
        goal = {"id": goal_id, "objective": objective, "autonomy": kwargs["autonomy"],
                "status": "draft", "provenance": kwargs["provenance"], "created_at": 1.0,
                "updated_at": 1.0, "finished_at": None, "spent_tasks": 0, "spent_steps": 0,
                "max_tasks": kwargs["max_tasks"], "max_steps": kwargs["max_steps"],
                "acceptance": [], "verification": [], "processed_task_ids": [],
                "task_ids": [], "result_refs": []}
        self.db.save_goal(goal)
        return goal

    def advance_goal(self, goal_id: str):
        goal = self.db.get_goal(goal_id)
        assert goal is not None
        goal["status"] = "active"
        self.db.save_goal(goal)
        return goal


def make_scheduler(tmp_path: Path, now: float):
    db = Database(tmp_path / "scheduler.db")
    world = WorldModel(db)
    bus = EventBus(world)
    scheduler = Scheduler(db, bus, StubGoals(db), now_fn=lambda: now)
    return db, world, bus, scheduler


def rfc3339(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


def test_validation_and_bounded_recurrence(tmp_path):
    _, _, _, scheduler = make_scheduler(tmp_path, 1_700_000_000.0)
    with pytest.raises(SchedulerError, match="exactly one"):
        scheduler.create_schedule(name="bad", objective="valid objective")
    with pytest.raises(SchedulerError, match="at least 60"):
        scheduler.create_schedule(name="bad", objective="valid objective", interval_s=59, max_runs=2)
    with pytest.raises(SchedulerError, match="require max_runs"):
        scheduler.create_schedule(name="bad", objective="valid objective", interval_s=60)
    with pytest.raises(SchedulerError, match="UTC offset"):
        scheduler.create_schedule(name="bad", objective="valid objective", run_at="2030-01-01T10:00:00")
    with pytest.raises(SchedulerError, match="IANA"):
        scheduler.create_schedule(name="bad", objective="valid objective", daily_at="10:00",
                                  timezone_name="Not/AZone", max_runs=2)


def test_daily_dst_gap_and_fold_are_deterministic():
    zone = ZoneInfo("America/New_York")
    before_gap = datetime(2024, 3, 10, 0, 0, tzinfo=zone).timestamp()
    gap = datetime.fromtimestamp(next_daily(before_gap, "02:30", "America/New_York"), zone)
    assert (gap.hour, gap.minute) == (3, 30)

    before_fold = datetime(2024, 11, 3, 0, 0, tzinfo=zone).timestamp()
    fold = datetime.fromtimestamp(next_daily(before_fold, "01:30", "America/New_York"), zone)
    assert (fold.hour, fold.minute, fold.fold) == (1, 30, 0)


def test_atomic_double_reservation(tmp_path):
    path = tmp_path / "race.db"
    db1 = Database(path)
    db2 = Database(path)
    now = 1_700_000_000.0
    scheduler = Scheduler(db1, EventBus(WorldModel(db1)), StubGoals(db1), now_fn=lambda: now)
    schedule = scheduler.create_schedule(name="race", objective="perform bounded work",
                                         run_at=rfc3339(now))
    due = schedule["next_run_at"]
    barrier = threading.Barrier(2)
    results: list[bool] = []

    def reserve(db: Database):
        barrier.wait()
        results.append(db.reserve_schedule_firing(schedule["id"], due, None,
                       Scheduler._event_id(schedule["id"], due),
                       Scheduler._goal_id(schedule["id"], due), now)[0])

    threads = [threading.Thread(target=reserve, args=(db,)) for db in (db1, db2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False, True]


def test_restart_publication_is_exactly_once(tmp_path):
    now = 1_700_000_000.0
    db, world, bus, scheduler = make_scheduler(tmp_path, now)
    schedule = scheduler.create_schedule(name="once", objective="perform bounded work",
                                         run_at=rfc3339(now))
    due = schedule["next_run_at"]
    event_id = Scheduler._event_id(schedule["id"], due)
    goal_id = Scheduler._goal_id(schedule["id"], due)
    assert db.reserve_schedule_firing(schedule["id"], due, None, event_id, goal_id, now)[0]
    bus.publish("schedule.due", f"schedule:{schedule['id']}", {"schedule_id": schedule["id"]},
                event_id=event_id)
    db.update_schedule_firing(schedule["id"], due, "published")

    restarted = Scheduler(db, bus, StubGoals(db), now_fn=lambda: now)
    assert restarted.process_once()["dispatched"] == 1
    restarted.process_once()
    assert len(db.list_events(event_type="schedule.due")) == 1
    assert len(db.list_goals()) == 1


def test_catch_up_coalesces_and_stale_one_shot_expires(tmp_path):
    now = 1_700_000_000.0
    db, _, _, scheduler = make_scheduler(tmp_path, now)
    recurring = scheduler.create_schedule(
        name="interval", objective="perform recurring work", interval_s=60,
        start_at=rfc3339(now - 185), max_runs=3)
    stale = scheduler.create_schedule(
        name="stale", objective="perform stale work", run_at=rfc3339(now - 100), catch_up_s=30)
    result = scheduler.process_once(now)
    firing = db.list_schedule_firings(recurring["id"])[0]
    assert firing["due_at"] == pytest.approx(now - 5)
    assert result["expired"] == 1
    assert db.get_schedule(stale["id"])["status"] == "expired"


def test_stop_prevents_reservation_until_clear(tmp_path):
    now = 1_700_000_000.0
    db, _, _, scheduler = make_scheduler(tmp_path, now)
    schedule = scheduler.create_schedule(name="stopped", objective="perform bounded work",
                                         run_at=rfc3339(now))
    db.set_dispatch_enabled(False, "test", "stop")
    assert scheduler.process_once(now)["reserved"] == 0
    assert db.list_schedule_firings(schedule["id"]) == []
    db.set_dispatch_enabled(True, "test")
    assert scheduler.process_once(now)["reserved"] == 1


def test_breaker_opens_after_publication_failures(tmp_path, monkeypatch):
    now = 1_700_000_000.0
    db, _, bus, scheduler = make_scheduler(tmp_path, now)
    schedule = scheduler.create_schedule(name="breaker", objective="perform bounded work",
                                         interval_s=60, start_at=rfc3339(now), max_runs=3,
                                         breaker_threshold=2)
    monkeypatch.setattr(bus, "publish", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("boom")))
    scheduler.process_once(now)
    scheduler.process_once(now + 60)
    assert db.get_schedule(schedule["id"])["status"] == "broken"
    assert scheduler.reset_breaker(schedule["id"])["status"] == "active"


def test_outcome_failure_opens_breaker_and_terminal_reset_stays_completed(tmp_path):
    now = 1_700_000_000.0
    db, _, _, scheduler = make_scheduler(tmp_path, now)
    schedule = scheduler.create_schedule(name="outcome", objective="perform bounded work",
                                         run_at=rfc3339(now), breaker_threshold=1)
    assert scheduler.process_once(now)["dispatched"] == 1
    firing = db.list_schedule_firings(schedule["id"])[0]
    goal = db.get_goal(firing["goal_id"])
    assert goal is not None
    goal.update(status="failed", finished_at=now, updated_at=now)
    db.save_goal(goal)
    assert scheduler.process_once(now)["settled"] == 1
    assert db.get_schedule(schedule["id"])["status"] == "broken"
    assert scheduler.reset_breaker(schedule["id"])["status"] == "completed"


def test_authenticated_schedule_api(data_dir: Path):
    token = (data_dir / "admin_token").read_text().strip()
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(create_app(data_dir, planner=FakePlanner())) as client:
        body = {"name": "api", "objective": "perform bounded work",
                "run_at": "2035-01-01T00:00:00Z"}
        assert client.post("/v1/schedules", json=body).status_code == 401
        created = client.post("/v1/schedules", json=body, headers=headers)
        assert created.status_code == 201
        schedule_id = created.json()["id"]
        assert client.get("/v1/schedules", headers=headers).status_code == 200
        assert client.patch(f"/v1/schedules/{schedule_id}", json={"catch_up_s": 90},
                            headers=headers).json()["catch_up_s"] == 90
        assert client.patch(f"/v1/schedules/{schedule_id}", json={"breaker_threshold": "bad"},
                            headers=headers).status_code == 400
        invalid = {"name": "invalid", "objective": "perform bounded work",
                   "run_at": "2035-01-01T00:00:00Z",
                   "goal_options": {"acceptance": 42}}
        assert client.post("/v1/schedules", json=invalid, headers=headers).status_code == 400
        assert client.post(f"/v1/schedules/{schedule_id}/pause", headers=headers).status_code == 200
        assert client.post(f"/v1/schedules/{schedule_id}/resume", headers=headers).status_code == 200
        assert client.get(f"/v1/schedules/{schedule_id}/firings", headers=headers).json() == []
        assert client.post(f"/v1/schedules/{schedule_id}/breaker-reset", headers=headers).status_code == 200
        assert client.delete(f"/v1/schedules/{schedule_id}", headers=headers).status_code == 200
