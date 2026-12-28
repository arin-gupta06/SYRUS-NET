"""Durable bounded scheduling for governed goals."""
from __future__ import annotations

import asyncio
import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..common.crypto import canonical, sha256_hex
from .db import Database
from .goals import GoalEngine, GoalError, TERMINAL_STATUSES
from .world import EventBus

_DAILY = re.compile(r"^(?:[01]\d|2[0-3]):[0-5]\d$")


class SchedulerError(ValueError):
    pass


def parse_rfc3339(value: str, label: str = "timestamp") -> float:
    if not isinstance(value, str) or not value.strip():
        raise SchedulerError(f"{label} must be an RFC3339 timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SchedulerError(f"{label} must be an RFC3339 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise SchedulerError(f"{label} must include a UTC offset")
    return parsed.timestamp()


def _local_occurrence(day: datetime, hour: int, minute: int, zone: ZoneInfo) -> float:
    """Resolve a wall time deterministically: first fold; gaps roll forward by the gap."""
    wall = datetime(day.year, day.month, day.day, hour, minute, tzinfo=zone, fold=0)
    utc = wall.astimezone(timezone.utc)
    round_trip = utc.astimezone(zone)
    if (round_trip.hour, round_trip.minute) != (hour, minute):
        wall = round_trip
    return wall.timestamp()


def next_daily(after: float, hhmm: str, timezone_name: str) -> float:
    if not _DAILY.fullmatch(hhmm or ""):
        raise SchedulerError("daily_at must be HH:MM")
    try:
        zone = ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise SchedulerError("timezone must be a valid IANA timezone") from exc
    hour, minute = (int(part) for part in hhmm.split(":"))
    local = datetime.fromtimestamp(after, zone)
    for offset in range(0, 4):
        day = local + timedelta(days=offset)
        candidate = _local_occurrence(day, hour, minute, zone)
        if candidate > after + 1e-6:
            return candidate
    raise SchedulerError("could not calculate the next daily occurrence")


class Scheduler:
    def __init__(self, db: Database, bus: EventBus, goals: GoalEngine, *,
                 poll_interval_s: float = 1.0, breaker_threshold: int = 3,
                 now_fn=time.time):
        self.db = db
        self.bus = bus
        self.goals = goals
        self.poll_interval_s = max(0.05, float(poll_interval_s))
        self.default_breaker_threshold = max(1, int(breaker_threshold))
        self._now = now_fn
        self._task: asyncio.Task | None = None
        self._wake: asyncio.Event | None = None
        self._closed = False

    @staticmethod
    def _event_id(schedule_id: str, due_at: float) -> str:
        return "evt_sched_" + sha256_hex(canonical([schedule_id, round(due_at, 6)]))[:24]

    @staticmethod
    def _goal_id(schedule_id: str, due_at: float) -> str:
        return "goal_sched_" + sha256_hex(canonical([schedule_id, round(due_at, 6)]))[:20]

    def create_schedule(self, *, name: str, objective: str, run_at: str | None = None,
                        interval_s: int | None = None, daily_at: str | None = None,
                        timezone_name: str | None = None, start_at: str | None = None,
                        end_at: str | None = None, max_runs: int | None = None,
                        catch_up_s: int = 3600, breaker_threshold: int | None = None,
                        goal_options: dict[str, Any] | None = None,
                        enabled: bool = True) -> dict[str, Any]:
        name, objective = (name or "").strip(), (objective or "").strip()
        if not 1 <= len(name) <= 80:
            raise SchedulerError("name must be 1..80 characters")
        if not 3 <= len(objective) <= 1000:
            raise SchedulerError("objective must be 3..1000 characters")
        modes = sum(value is not None for value in (run_at, interval_s, daily_at))
        if modes != 1:
            raise SchedulerError("set exactly one of run_at, interval_s, or daily_at")
        if not isinstance(catch_up_s, int) or isinstance(catch_up_s, bool) or catch_up_s < 0:
            raise SchedulerError("catch_up_s must be a non-negative integer")
        if max_runs is not None and (not isinstance(max_runs, int) or isinstance(max_runs, bool)
                                     or not 1 <= max_runs <= 365):
            raise SchedulerError("max_runs must be between 1 and 365")
        end_ts = parse_rfc3339(end_at, "end_at") if end_at else None
        now = self._now()
        timezone_value: str | None = None
        if run_at is not None:
            kind, spec = "one_shot", {"run_at": run_at}
            next_run = parse_rfc3339(run_at, "run_at")
            if max_runs not in (None, 1):
                raise SchedulerError("one-shot schedules may only use max_runs=1")
            max_runs = 1
        elif interval_s is not None:
            if not isinstance(interval_s, int) or isinstance(interval_s, bool) or interval_s < 60:
                raise SchedulerError("interval_s must be at least 60")
            if max_runs is None and end_ts is None:
                raise SchedulerError("recurring schedules require max_runs and/or end_at")
            start_ts = parse_rfc3339(start_at, "start_at") if start_at else now + int(interval_s)
            kind, spec, next_run = "interval", {"interval_s": int(interval_s)}, start_ts
        else:
            timezone_value = timezone_name or ""
            if not _DAILY.fullmatch(daily_at or ""):
                raise SchedulerError("daily_at must be HH:MM")
            try:
                ZoneInfo(timezone_value)
            except (ZoneInfoNotFoundError, ValueError) as exc:
                raise SchedulerError("timezone must be a valid IANA timezone") from exc
            if max_runs is None and end_ts is None:
                raise SchedulerError("recurring schedules require max_runs and/or end_at")
            anchor = parse_rfc3339(start_at, "start_at") - 1e-6 if start_at else now
            kind, spec = "daily", {"daily_at": daily_at}
            next_run = next_daily(anchor, daily_at or "", timezone_value)
        if end_ts is not None and next_run > end_ts:
            raise SchedulerError("the first occurrence is after end_at")
        threshold = self.default_breaker_threshold if breaker_threshold is None else breaker_threshold
        if not isinstance(threshold, int) or isinstance(threshold, bool) or not 1 <= threshold <= 100:
            raise SchedulerError("breaker_threshold must be between 1 and 100")
        options = dict(goal_options or {})
        allowed = {"max_tasks", "max_steps", "acceptance"}
        if set(options) - allowed:
            raise SchedulerError("goal_options contains unsupported fields; scheduled goals are always bounded")
        if ("max_tasks" in options and
                (not isinstance(options["max_tasks"], int) or isinstance(options["max_tasks"], bool)
                 or not 1 <= options["max_tasks"] <= 20)):
            raise SchedulerError("goal_options.max_tasks must be between 1 and 20")
        if ("max_steps" in options and
                (not isinstance(options["max_steps"], int) or isinstance(options["max_steps"], bool)
                 or not 1 <= options["max_steps"] <= 50)):
            raise SchedulerError("goal_options.max_steps must be between 1 and 50")
        if "acceptance" in options:
            try:
                options["acceptance"] = self.goals.normalize_acceptance(options["acceptance"])
            except ValueError as exc:
                raise SchedulerError(str(exc)) from exc
        created = self._now()
        schedule = {
            "id": "sched_" + uuid.uuid4().hex[:12], "name": name, "objective": objective,
            "kind": kind, "spec": spec, "timezone": timezone_value, "next_run_at": next_run,
            "end_at": end_ts, "max_runs": max_runs, "runs": 0,
            "status": "active" if enabled else "paused", "catch_up_s": catch_up_s,
            "breaker_threshold": threshold, "consecutive_failures": 0, "last_error": None,
            "goal_options": options, "created_at": created, "updated_at": created,
        }
        try:
            self.db.save_schedule(schedule)
        except Exception as exc:
            if "UNIQUE constraint failed: schedules.name" in str(exc):
                raise SchedulerError("a schedule with that name already exists") from exc
            raise
        self.db.audit("user", "schedule.created", {"schedule_id": schedule["id"], "kind": kind})
        self.wake()
        return self.db.get_schedule(schedule["id"]) or schedule

    def _next_after(self, schedule: dict[str, Any], occurrence: float) -> float | None:
        if schedule["kind"] == "one_shot":
            return None
        if schedule["kind"] == "interval":
            return occurrence + int(schedule["spec"]["interval_s"])
        return next_daily(occurrence, schedule["spec"]["daily_at"], schedule["timezone"])

    def _coalesced(self, schedule: dict[str, Any], now: float) -> tuple[float, float | None]:
        due = float(schedule["next_run_at"])
        if schedule["kind"] == "interval" and due < now:
            interval = int(schedule["spec"]["interval_s"])
            due += int((now - due) // interval) * interval
        elif schedule["kind"] == "daily" and due < now:
            # The latest local occurrence is at most one wall-clock day behind now.
            latest = next_daily(now - 36 * 3600, schedule["spec"]["daily_at"], schedule["timezone"])
            while True:
                following = next_daily(latest, schedule["spec"]["daily_at"], schedule["timezone"])
                if following > now:
                    break
                latest = following
            if latest >= due:
                due = latest
        return due, self._next_after(schedule, due)

    def _settle_outcomes(self) -> int:
        settled = 0
        for firing in self.db.list_active_schedule_firings():
            if firing["status"] != "submitted":
                continue
            goal = self.db.get_goal(firing["goal_id"])
            if goal is None or goal.get("status") not in TERMINAL_STATUSES:
                continue
            success = goal["status"] == "completed"
            self.db.update_schedule_firing(firing["schedule_id"], firing["due_at"],
                                           "succeeded" if success else "failed",
                                           None if success else f"goal {goal['status']}")
            self.db.record_schedule_result(firing["schedule_id"], success,
                                           None if success else f"goal {goal['status']}")
            settled += 1
        return settled

    def _dispatch(self, firing: dict[str, Any]) -> bool:
        if not self.db.dispatch_enabled():
            return False
        schedule = self.db.get_schedule(firing["schedule_id"])
        if schedule is None or schedule["status"] in ("paused", "broken", "deleted"):
            return False
        due_at = float(firing["due_at"])
        try:
            self.bus.publish(
                "schedule.due", f"schedule:{schedule['id']}",
                {"schedule_id": schedule["id"], "due_at": due_at,
                 "goal_id": firing["goal_id"], "objective": schedule["objective"]},
                source="system", sensitivity="internal", event_id=firing["event_id"])
            self.db.update_schedule_firing(schedule["id"], due_at, "published")
            options = dict(schedule["goal_options"])
            goal = self.goals.create_goal(
                schedule["objective"], autonomy="bounded",
                max_tasks=int(options.get("max_tasks", 5)), max_steps=int(options.get("max_steps", 15)),
                acceptance=options.get("acceptance"), auto_start=False, goal_id=firing["goal_id"],
                provenance={"schedule_id": schedule["id"], "due_at": due_at,
                            "event_id": firing["event_id"], "source_taint": "external"})
            if goal["status"] == "draft" and goal["autonomy"] != "manual":
                self.goals.advance_goal(goal["id"])
            self.db.update_schedule_firing(schedule["id"], due_at, "submitted")
            self.db.audit("scheduler", "schedule.dispatched", {
                "schedule_id": schedule["id"], "due_at": due_at,
                "event_id": firing["event_id"], "goal_id": firing["goal_id"]})
            return True
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"[:500]
            self.db.update_schedule_firing(schedule["id"], due_at, "reserved", error)
            self.db.record_schedule_result(schedule["id"], False, error)
            self.db.audit("scheduler", "schedule.failed", {"schedule_id": schedule["id"],
                          "due_at": due_at, "error": error})
            return False

    def process_once(self, now: float | None = None) -> dict[str, int]:
        now = self._now() if now is None else now
        settled = self._settle_outcomes()
        if not self.db.dispatch_enabled():
            return {"reserved": 0, "dispatched": 0, "settled": settled, "expired": 0}
        dispatched = 0
        for firing in self.db.list_active_schedule_firings():
            if firing["status"] in ("reserved", "published"):
                dispatched += int(self._dispatch(firing))
        reserved = expired = 0
        for schedule in self.db.list_due_schedules(now):
            if schedule["kind"] == "one_shot" and now - float(schedule["next_run_at"]) > schedule["catch_up_s"]:
                expired += int(self.db.expire_schedule(schedule["id"], "missed catch-up window", now))
                continue
            due_at, next_run = self._coalesced(schedule, now)
            if schedule.get("end_at") is not None and due_at > float(schedule["end_at"]):
                expired += int(self.db.expire_schedule(schedule["id"], "end bound reached", now))
                continue
            event_id, goal_id = self._event_id(schedule["id"], due_at), self._goal_id(schedule["id"], due_at)
            ok, _ = self.db.reserve_schedule_firing(
                schedule["id"], due_at, next_run, event_id, goal_id, now)
            if not ok:
                continue
            reserved += 1
            firing = self.db.get_schedule_firing(schedule["id"], due_at)
            if firing is not None:
                dispatched += int(self._dispatch(firing))
        return {"reserved": reserved, "dispatched": dispatched, "settled": settled, "expired": expired}

    async def _run(self) -> None:
        assert self._wake is not None
        while not self._closed:
            self.process_once()
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=self.poll_interval_s)
                self._wake.clear()
            except asyncio.TimeoutError:
                pass

    def start(self) -> dict[str, int]:
        self._closed = False
        self._wake = asyncio.Event()
        result = self.process_once()
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run())
        return result

    async def close(self) -> None:
        self._closed = True
        self.wake()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    def wake(self) -> None:
        if self._wake is not None:
            self._wake.set()

    def update(self, schedule_id: str, changes: dict[str, Any]) -> dict[str, Any]:
        schedule = self.db.get_schedule(schedule_id)
        if schedule is None:
            raise SchedulerError(f"unknown schedule '{schedule_id}'")
        allowed = {"name", "objective", "catch_up_s", "breaker_threshold", "goal_options"}
        if set(changes) - allowed:
            raise SchedulerError("only name, objective, catch_up_s, breaker_threshold, and goal_options may be updated")
        name = str(changes.get("name", schedule["name"])).strip()
        objective = str(changes.get("objective", schedule["objective"])).strip()
        if not 1 <= len(name) <= 80:
            raise SchedulerError("name must be 1..80 characters")
        if not 3 <= len(objective) <= 1000:
            raise SchedulerError("objective must be 3..1000 characters")
        catch_up_s = changes.get("catch_up_s", schedule["catch_up_s"])
        threshold = changes.get("breaker_threshold", schedule["breaker_threshold"])
        if isinstance(catch_up_s, bool) or not isinstance(catch_up_s, int) or catch_up_s < 0:
            raise SchedulerError("catch_up_s must be a non-negative integer")
        if not isinstance(threshold, int) or isinstance(threshold, bool) or not 1 <= threshold <= 100:
            raise SchedulerError("breaker_threshold must be between 1 and 100")
        options = changes.get("goal_options", schedule["goal_options"])
        if not isinstance(options, dict) or set(options) - {"max_tasks", "max_steps", "acceptance"}:
            raise SchedulerError("goal_options contains unsupported fields; scheduled goals are always bounded")
        if ("max_tasks" in options and
                (not isinstance(options["max_tasks"], int) or isinstance(options["max_tasks"], bool)
                 or not 1 <= options["max_tasks"] <= 20)):
            raise SchedulerError("goal_options.max_tasks must be between 1 and 20")
        if ("max_steps" in options and
                (not isinstance(options["max_steps"], int) or isinstance(options["max_steps"], bool)
                 or not 1 <= options["max_steps"] <= 50)):
            raise SchedulerError("goal_options.max_steps must be between 1 and 50")
        if "acceptance" in options:
            try:
                options["acceptance"] = self.goals.normalize_acceptance(options["acceptance"])
            except ValueError as exc:
                raise SchedulerError(str(exc)) from exc
        schedule.update(name=name, objective=objective, catch_up_s=catch_up_s,
                        breaker_threshold=threshold, goal_options=options,
                        updated_at=self._now())
        try:
            self.db.save_schedule(schedule)
        except Exception as exc:
            if "UNIQUE constraint failed: schedules.name" in str(exc):
                raise SchedulerError("a schedule with that name already exists") from exc
            raise
        self.db.audit("user", "schedule.updated", {"schedule_id": schedule_id})
        return self.db.get_schedule(schedule_id) or schedule

    def pause(self, schedule_id: str) -> dict[str, Any]:
        schedule = self.db.get_schedule(schedule_id)
        if schedule is None:
            raise SchedulerError(f"unknown schedule '{schedule_id}'")
        if schedule["status"] not in ("active", "broken"):
            raise SchedulerError(f"cannot pause {schedule['status']} schedule")
        self.db.set_schedule_status(schedule_id, "paused")
        return self.db.get_schedule(schedule_id) or schedule

    def resume(self, schedule_id: str) -> dict[str, Any]:
        schedule = self.db.get_schedule(schedule_id)
        if schedule is None:
            raise SchedulerError(f"unknown schedule '{schedule_id}'")
        if schedule["status"] != "paused":
            raise SchedulerError("only paused schedules can be resumed")
        self.db.set_schedule_status(schedule_id, "active")
        self.wake()
        return self.db.get_schedule(schedule_id) or schedule

    def reset_breaker(self, schedule_id: str) -> dict[str, Any]:
        if not self.db.reset_schedule_breaker(schedule_id):
            raise SchedulerError(f"unknown schedule '{schedule_id}'")
        self.wake()
        return self.db.get_schedule(schedule_id)  # type: ignore[return-value]
