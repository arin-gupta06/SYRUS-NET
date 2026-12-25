"""Durable goal engine: bounded autonomy, task-graph tracking, budgets and emergency stop."""
from __future__ import annotations

import threading
import time
import uuid
from typing import Any

from .db import Database
from .orchestrator import Orchestrator
from .world import WorldModel

AUTONOMY_LEVELS = {"manual", "bounded", "supervised"}
TERMINAL_STATUSES = {"completed", "failed", "cancelled", "stopped"}


class GoalError(ValueError):
    pass


class GoalEngine:
    def __init__(self, db: Database, orch: Orchestrator, world: WorldModel | None = None):
        self.db = db
        self.orch = orch
        self.world = world
        self._lock = threading.RLock()
        self.emergency_stop = False

    def _emit(self, event_type: str, goal: dict[str, Any]) -> None:
        if self.world is None:
            return
        try:
            self.world.observe(
                f"goal:{goal['id']}", "status",
                {"status": goal["status"], "spent_tasks": goal["spent_tasks"],
                 "spent_steps": goal["spent_steps"]},
                source="system", ttl_s=3600,
                event_type=event_type,
                event_data={"goal_id": goal["id"], "status": goal["status"]},
            )
        except Exception:
            pass

    def create_goal(
        self,
        objective: str,
        *,
        autonomy: str = "bounded",
        max_tasks: int = 5,
        max_steps: int = 15,
        acceptance: list[str] | None = None,
        auto_start: bool = True,
    ) -> dict[str, Any]:
        objective = (objective or "").strip()
        if len(objective) < 3 or len(objective) > 1000:
            raise GoalError("objective must be between 3 and 1000 characters")
        if autonomy not in AUTONOMY_LEVELS:
            raise GoalError(f"autonomy must be one of {sorted(AUTONOMY_LEVELS)}")
        if not 1 <= max_tasks <= 20:
            raise GoalError("max_tasks must be between 1 and 20")
        if not 1 <= max_steps <= 50:
            raise GoalError("max_steps must be between 1 and 50")
        if self.emergency_stop and auto_start:
            raise GoalError("emergency stop is active; clear it before starting new goals")

        now = time.time()
        goal = {
            "id": "goal_" + uuid.uuid4().hex[:12],
            "objective": objective,
            "autonomy": autonomy,
            "status": "draft",
            "max_tasks": int(max_tasks),
            "max_steps": int(max_steps),
            "spent_tasks": 0,
            "spent_steps": 0,
            "acceptance": [str(a)[:300] for a in (acceptance or [])][:10],
            "task_ids": [],
            "result_refs": [],
            "created_at": now,
            "updated_at": now,
            "finished_at": None,
        }
        with self._lock:
            self.db.save_goal(goal)
            self.db.audit("goal_engine", "goal.created", {"goal_id": goal["id"], "autonomy": autonomy})
            self._emit("goal.created", goal)
        if auto_start and autonomy != "manual":
            return self.advance_goal(goal["id"])
        return goal

    def _require(self, goal_id: str) -> dict[str, Any]:
        goal = self.db.get_goal(goal_id)
        if goal is None:
            raise GoalError(f"unknown goal '{goal_id}'")
        return goal

    def _refresh_usage(self, goal: dict[str, Any]) -> None:
        spent_steps = 0
        refs: list[dict[str, Any]] = []
        for tid in goal["task_ids"]:
            task = self.db.get_task(tid)
            if task is None:
                continue
            steps = task.get("steps") or []
            spent_steps += len(steps)
            refs.append({
                "task_id": tid,
                "status": task["status"],
                "step_count": len(steps),
                "finished_at": task.get("finished_at"),
            })
        goal["spent_tasks"] = len(goal["task_ids"])
        goal["spent_steps"] = spent_steps
        goal["result_refs"] = refs

    def advance_goal(self, goal_id: str, intent: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self.emergency_stop:
                raise GoalError("emergency stop is active")
            goal = self._require(goal_id)
            if goal["status"] in TERMINAL_STATUSES:
                raise GoalError(f"goal is already {goal['status']}")
            if goal["status"] == "paused":
                raise GoalError("goal is paused; resume it first")
            self._refresh_usage(goal)
            if goal["spent_tasks"] >= goal["max_tasks"]:
                goal["status"] = "failed"
                goal["finished_at"] = time.time()
                goal["updated_at"] = goal["finished_at"]
                self.db.save_goal(goal)
                self.db.audit("goal_engine", "goal.budget_exhausted", {"goal_id": goal_id, "reason": "max_tasks"})
                raise GoalError("goal task budget exhausted")
            if goal["spent_steps"] >= goal["max_steps"]:
                goal["status"] = "failed"
                goal["finished_at"] = time.time()
                goal["updated_at"] = goal["finished_at"]
                self.db.save_goal(goal)
                self.db.audit("goal_engine", "goal.budget_exhausted", {"goal_id": goal_id, "reason": "max_steps"})
                raise GoalError("goal step budget exhausted")

            task = self.orch.submit_intent(intent or goal["objective"])
            goal["task_ids"].append(task["id"])
            goal["status"] = "active"
            goal["updated_at"] = time.time()
            self._refresh_usage(goal)
            self.db.save_goal(goal)
            self.db.audit("goal_engine", "goal.advanced", {"goal_id": goal_id, "task_id": task["id"]})
            self._emit("goal.advanced", goal)
            return goal

    def sync_goal(self, goal_id: str) -> dict[str, Any]:
        with self._lock:
            goal = self._require(goal_id)
            self._refresh_usage(goal)
            if goal["status"] == "active" and goal["result_refs"]:
                statuses = {r["status"] for r in goal["result_refs"]}
                if all(r["finished_at"] is not None for r in goal["result_refs"]):
                    now = time.time()
                    if "failed" in statuses or "cancelled" in statuses:
                        goal["status"] = "failed"
                    elif "completed" in statuses:
                        goal["status"] = "completed"
                    if goal["status"] in TERMINAL_STATUSES:
                        goal["finished_at"] = now
            goal["updated_at"] = time.time()
            self.db.save_goal(goal)
            return goal

    def pause_goal(self, goal_id: str) -> dict[str, Any]:
        with self._lock:
            goal = self._require(goal_id)
            if goal["status"] in TERMINAL_STATUSES:
                raise GoalError(f"cannot pause {goal['status']} goal")
            goal["status"] = "paused"
            goal["updated_at"] = time.time()
            self.db.save_goal(goal)
            self.db.audit("user", "goal.paused", {"goal_id": goal_id})
            self._emit("goal.paused", goal)
            return goal

    def resume_goal(self, goal_id: str) -> dict[str, Any]:
        with self._lock:
            if self.emergency_stop:
                raise GoalError("emergency stop is active")
            goal = self._require(goal_id)
            if goal["status"] != "paused":
                raise GoalError("only paused goals can be resumed")
            goal["status"] = "active"
            goal["updated_at"] = time.time()
            self.db.save_goal(goal)
            self.db.audit("user", "goal.resumed", {"goal_id": goal_id})
            self._emit("goal.resumed", goal)
            return goal

    def cancel_goal(self, goal_id: str) -> dict[str, Any]:
        with self._lock:
            goal = self._require(goal_id)
            for tid in goal["task_ids"]:
                self.orch.cancel_task(tid)
            now = time.time()
            goal["status"] = "cancelled"
            goal["updated_at"] = now
            goal["finished_at"] = now
            self._refresh_usage(goal)
            self.db.save_goal(goal)
            self.db.audit("user", "goal.cancelled", {"goal_id": goal_id})
            self._emit("goal.cancelled", goal)
            return goal

    def stop_all(self, actor: str = "user") -> dict[str, Any]:
        """Independent emergency stop: halts all active goals and cancels running tasks without a model."""
        with self._lock:
            self.emergency_stop = True
            stopped: list[str] = []
            now = time.time()
            for goal in self.db.list_active_goals():
                for tid in goal.get("task_ids", []):
                    self.orch.cancel_task(tid)
                goal["status"] = "stopped"
                goal["updated_at"] = now
                goal["finished_at"] = now
                self._refresh_usage(goal)
                self.db.save_goal(goal)
                stopped.append(goal["id"])
            self.db.audit(actor, "system.emergency_stop", {"stopped_goals": stopped})
            return {"emergency_stop": True, "stopped_goals": stopped}

    def clear_emergency_stop(self, actor: str = "user") -> dict[str, Any]:
        with self._lock:
            self.emergency_stop = False
            self.db.audit(actor, "system.emergency_stop_cleared", {})
            return {"emergency_stop": False}
