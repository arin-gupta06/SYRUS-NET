"""Durable goal engine: bounded autonomy, task-graph tracking, budgets and emergency stop."""
from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any

from ..common.crypto import canonical, sha256_hex
from ..common.redaction import redact_value
from .db import Database
from .memory import MemoryStore
from .orchestrator import Orchestrator
from .world import EventBus, WorldModel

AUTONOMY_LEVELS = {"manual", "bounded", "supervised"}
TERMINAL_STATUSES = {"completed", "failed", "cancelled", "stopped"}


class GoalError(ValueError):
    pass


class GoalEngine:
    def __init__(self, db: Database, orch: Orchestrator, world: WorldModel | None = None,
                 bus: EventBus | None = None, memory: MemoryStore | None = None):
        self.db = db
        self.orch = orch
        self.world = world
        self.bus = bus
        self.memory = memory
        self._lock = threading.RLock()
        self._unsubscribe = (bus.subscribe("task.finished", self._on_task_finished,
                                           consumer="goals") if bus else None)

    def start(self) -> int:
        """Repair goal state and replay task completions after the durable cursor."""
        for goal in self.db.list_active_goals():
            if goal["status"] == "active":
                self.sync_goal(goal["id"])
        return self.bus.replay_consumer("goals") if self.bus else 0

    def close(self) -> None:
        if self._unsubscribe:
            self._unsubscribe()

    def _on_task_finished(self, event: dict[str, Any]) -> None:
        goal_id = (event.get("data") or {}).get("goal_id")
        if goal_id and self.db.get_goal(str(goal_id)) is not None:
            self.sync_goal(str(goal_id))

    @property
    def emergency_stop(self) -> bool:
        return not self.db.dispatch_enabled()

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

    @staticmethod
    def normalize_acceptance(items: list[Any] | None) -> list[dict[str, Any]]:
        """Small deterministic acceptance language; no model-written code or expressions."""
        if items is None or items == []:
            return [{"type": "task_status", "status": "completed", "label": "task completed"}]
        if not isinstance(items, list):
            raise GoalError("acceptance must be a list")
        if len(items) > 10:
            raise GoalError("acceptance may contain at most 10 criteria")
        out: list[dict[str, Any]] = []
        for i, raw in enumerate(items):
            if isinstance(raw, str):
                out.append({"type": "task_status", "status": "completed", "label": raw[:300]})
                continue
            if not isinstance(raw, dict):
                raise GoalError(f"acceptance[{i}] must be a string or object")
            kind = raw.get("type")
            criterion = dict(raw)
            criterion["label"] = str(raw.get("label", kind or "criterion"))[:300]
            if kind == "task_status":
                if raw.get("status", "completed") not in ("completed", "partial"):
                    raise GoalError(f"acceptance[{i}].status must be completed or partial")
                criterion["status"] = raw.get("status", "completed")
            elif kind in ("fact_equals", "fact_numeric_threshold"):
                if not isinstance(raw.get("subject"), str) or not isinstance(raw.get("predicate"), str):
                    raise GoalError(f"acceptance[{i}] needs subject and predicate")
                criterion["max_age_s"] = int(raw.get("max_age_s", 300))
                if not 1 <= criterion["max_age_s"] <= 30 * 24 * 3600:
                    raise GoalError(f"acceptance[{i}].max_age_s is out of range")
                criterion["trusted_only"] = bool(raw.get("trusted_only", True))
                if kind == "fact_numeric_threshold":
                    if raw.get("operator") not in ("lt", "lte", "gt", "gte", "eq"):
                        raise GoalError(f"acceptance[{i}].operator is invalid")
                    if not isinstance(raw.get("value"), (int, float)) or isinstance(raw.get("value"), bool):
                        raise GoalError(f"acceptance[{i}].value must be numeric")
                elif "value" not in raw:
                    raise GoalError(f"acceptance[{i}] needs value")
            elif kind == "capability_result_field":
                if not isinstance(raw.get("capability"), str) or not isinstance(raw.get("field"), str):
                    raise GoalError(f"acceptance[{i}] needs capability and field")
                if raw.get("operator", "eq") not in ("lt", "lte", "gt", "gte", "eq"):
                    raise GoalError(f"acceptance[{i}].operator is invalid")
                criterion["operator"] = raw.get("operator", "eq")
                if "value" not in raw:
                    raise GoalError(f"acceptance[{i}] needs value")
            else:
                raise GoalError(f"acceptance[{i}].type is not supported")
            # Bound persisted criteria and reject unserialisable values.
            if len(canonical(criterion)) > 4096:
                raise GoalError(f"acceptance[{i}] is too large")
            out.append(criterion)
        return out

    @staticmethod
    def _compare(actual: Any, operator: str, expected: Any) -> bool:
        if operator == "eq":
            return actual == expected
        if not isinstance(actual, (int, float)) or isinstance(actual, bool):
            return False
        return {"lt": actual < expected, "lte": actual <= expected,
                "gt": actual > expected, "gte": actual >= expected}[operator]

    @staticmethod
    def _field(value: Any, path: str) -> Any:
        current = value
        for part in path.split("."):
            if not isinstance(current, dict) or part not in current:
                return None
            current = current[part]
        return current

    def _evaluate_acceptance(self, goal: dict[str, Any]) -> list[dict[str, Any]]:
        now = time.time()
        tasks = [self.db.get_task(tid) for tid in goal.get("task_ids", [])]
        tasks = [t for t in tasks if t is not None]
        verdicts: list[dict[str, Any]] = []
        for criterion in goal["acceptance"]:
            kind = criterion["type"]
            ok, evidence, reason = False, None, "not satisfied"
            if kind == "task_status":
                wanted = criterion["status"]
                matches = [t for t in tasks if t["status"] == wanted]
                ok = bool(matches)
                evidence = {"task_id": matches[-1]["id"], "status": wanted} if matches else None
                reason = "matching task status" if ok else f"no task is {wanted}"
            elif kind in ("fact_equals", "fact_numeric_threshold"):
                facts = self.world.facts(subject=criterion["subject"], predicate=criterion["predicate"],
                                         source=criterion.get("source"),
                                         trusted_only=criterion.get("trusted_only", True)) if self.world else []
                fresh = [f for f in facts if now - f["observed_at"] <= criterion["max_age_s"]]
                if fresh:
                    fact = fresh[0]
                    operator = criterion.get("operator", "eq")
                    ok = self._compare(fact["value"], operator, criterion["value"])
                    evidence = {"fact_id": fact["id"], "source": fact["source"],
                                "observed_at": fact["observed_at"], "value": fact["value"]}
                    reason = "fresh trusted fact matched" if ok else "fresh trusted fact did not match"
                else:
                    reason = "no fresh trusted fact"
            elif kind == "capability_result_field":
                for task in reversed(tasks):
                    for step in reversed(task.get("steps") or []):
                        if step.get("capability") != criterion["capability"] or step.get("status") != "succeeded":
                            continue
                        actual = self._field(step.get("result"), criterion["field"])
                        ok = self._compare(actual, criterion.get("operator", "eq"), criterion["value"])
                        evidence = {"task_id": task["id"], "step_id": step["id"], "value": actual}
                        reason = "signed result field matched" if ok else "signed result field did not match"
                        break
                    if evidence is not None:
                        break
            verdicts.append({"criterion": criterion, "satisfied": ok,
                             "reason": reason, "evidence": evidence, "checked_at": now})
        return verdicts

    def create_goal(
        self,
        objective: str,
        *,
        autonomy: str = "bounded",
        max_tasks: int = 5,
        max_steps: int = 15,
        acceptance: list[Any] | None = None,
        auto_start: bool = True,
        goal_id: str | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if goal_id:
            existing = self.db.get_goal(goal_id)
            if existing is not None:
                return existing
            if not goal_id.startswith("goal_") or len(goal_id) > 64:
                raise GoalError("goal_id must start with goal_ and be at most 64 characters")
        if provenance is not None and (not isinstance(provenance, dict) or len(canonical(provenance)) > 8192):
            raise GoalError("provenance must be an object within the size limit")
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
            "id": goal_id or "goal_" + uuid.uuid4().hex[:12],
            "objective": objective,
            "provenance": redact_value(provenance or {}),
            "autonomy": autonomy,
            "status": "draft",
            "max_tasks": int(max_tasks),
            "max_steps": int(max_steps),
            "spent_tasks": 0,
            "spent_steps": 0,
            "acceptance": self.normalize_acceptance(acceptance),
            "verification": [],
            "processed_task_ids": [],
            "task_ids": [],
            "result_refs": [],
            "created_at": now,
            "updated_at": now,
            "finished_at": None,
        }
        with self._lock:
            self.db.save_goal(goal)
            self.db.audit("goal_engine", "goal.created", {"goal_id": goal["id"], "autonomy": autonomy,
                                                               "provenance": goal["provenance"]})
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

            next_index = len(goal["task_ids"]) + 1
            deterministic_id = "tsk_g_" + sha256_hex(canonical([goal_id, next_index]))[:16]
            unmet = [v for v in goal.get("verification", []) if not v.get("satisfied")]
            orientation = ""
            if unmet:
                orientation = "\nAcceptance criteria still unmet:\n" + "\n".join(
                    f"- {v['criterion'].get('label')}: {v['reason']}" for v in unmet[:10])
            source_taint = str(goal.get("provenance", {}).get("source_taint", "owner"))
            task = self.orch.submit_intent(
                (intent or goal["objective"]) + orientation,
                source_taint=source_taint, task_id=deterministic_id, goal_id=goal_id)
            if task["id"] not in goal["task_ids"]:
                goal["task_ids"].append(task["id"])
            goal["status"] = "active"
            goal["updated_at"] = time.time()
            self._refresh_usage(goal)
            self.db.save_goal(goal)
            self.db.audit("goal_engine", "goal.advanced", {"goal_id": goal_id, "task_id": task["id"]})
            self._emit("goal.advanced", goal)
            return goal

    def sync_goal(self, goal_id: str) -> dict[str, Any]:
        """Advance the deterministic goal state machine from durable task/world evidence."""
        with self._lock:
            goal = self._require(goal_id)
            goal.setdefault("verification", [])
            goal.setdefault("processed_task_ids", [])
            self._refresh_usage(goal)
            if goal["status"] != "active":
                goal["updated_at"] = time.time()
                self.db.save_goal(goal)
                return goal

            tasks = [self.db.get_task(tid) for tid in goal["task_ids"]]
            tasks = [t for t in tasks if t is not None]
            if any(t.get("finished_at") is None for t in tasks):
                goal["updated_at"] = time.time()
                self.db.save_goal(goal)
                return goal
            latest = tasks[-1] if tasks else None
            if latest is None:
                return self.advance_goal(goal_id)

            if latest["id"] not in goal["processed_task_ids"]:
                goal["verification"] = self._evaluate_acceptance(goal)
                goal["processed_task_ids"].append(latest["id"])
                self.db.audit("goal_engine", "goal.acceptance_checked", {
                    "goal_id": goal_id, "task_id": latest["id"],
                    "satisfied": sum(1 for v in goal["verification"] if v["satisfied"]),
                    "total": len(goal["verification"]),
                })
                if self.memory is not None:
                    self.memory.record_goal_outcome(goal, latest["id"])

            if goal["verification"] and all(v["satisfied"] for v in goal["verification"]):
                goal["status"] = "completed"
                goal["finished_at"] = time.time()
                goal["updated_at"] = goal["finished_at"]
                self.db.save_goal(goal)
                self.db.audit("goal_engine", "goal.completed", {"goal_id": goal_id,
                              "task_id": latest["id"], "verified": True})
                self._emit("goal.completed", goal)
                return goal

            self._refresh_usage(goal)
            exhausted = goal["spent_tasks"] >= goal["max_tasks"] or goal["spent_steps"] >= goal["max_steps"]
            if exhausted:
                goal["status"] = "failed"
                goal["finished_at"] = time.time()
                goal["failure_reason"] = "acceptance criteria unmet when goal budget was exhausted"
            elif goal["autonomy"] == "bounded":
                goal["updated_at"] = time.time()
                self.db.save_goal(goal)  # repair point: startup can deterministically submit the next iteration
                return self.advance_goal(goal_id)
            else:
                goal["status"] = "paused"
                goal["pause_reason"] = "acceptance criteria unmet; owner review required"
            goal["updated_at"] = time.time()
            self.db.save_goal(goal)
            self._emit(f"goal.{goal['status']}", goal)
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

    def stop_all(self, actor: str = "user", reason: str = "owner emergency stop") -> dict[str, Any]:
        """Persistently fence every dispatch path, then cancel all unfinished work."""
        with self._lock:
            # Disable first. Submit/recovery/dispatch checks now fail even if cancellation races.
            state = self.db.set_dispatch_enabled(False, actor, reason)
            stopped_tasks: list[str] = []
            for task in self.db.list_active_tasks():
                if self.orch.cancel_task(task["id"]):
                    stopped_tasks.append(task["id"])
            stopped: list[str] = []
            now = time.time()
            for goal in self.db.list_active_goals():
                goal["status"] = "stopped"
                goal["updated_at"] = now
                goal["finished_at"] = now
                self._refresh_usage(goal)
                self.db.save_goal(goal)
                stopped.append(goal["id"])
            self.db.audit(actor, "system.emergency_stop", {
                "generation": state["stop_generation"], "reason": reason,
                "stopped_goals": stopped, "stopped_tasks": stopped_tasks})
            return {"emergency_stop": True, "dispatch_enabled": False,
                    "stop_generation": state["stop_generation"], "reason": reason,
                    "stopped_goals": stopped, "stopped_tasks": stopped_tasks}

    def clear_emergency_stop(self, actor: str = "user") -> dict[str, Any]:
        with self._lock:
            state = self.db.set_dispatch_enabled(True, actor)
            self.db.audit(actor, "system.emergency_stop_cleared",
                          {"generation": state["stop_generation"]})
            return {"emergency_stop": False, "dispatch_enabled": True,
                    "stop_generation": state["stop_generation"]}
