"""Orchestrator: plan -> validate -> policy -> (approval) -> dispatch -> record."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any, Protocol

from ..common.capabilities import CATALOG, INTERNAL_CAPABILITIES, validate_args
from ..common.redaction import redact_text
from .consent import select_grant
from .db import Database
from .feedback import render_observations
from .hub import Hub
from ..common.security import is_sensitive_path
from .monitor import assess_step
from .fastpath import match_fastpath
from .planner import PlanPayload, PlannerError
from .policy import Decision, PolicyEngine
from pydantic import ValidationError

MAX_STEPS = 10
STEP_TIMEOUT_S = {"exec.run": 60.0, "eera.task.submit": 100.0, "eera.mcp.call": 45.0,
                  "pilot.task": 330.0, "pilot.approved": 330.0, "pilot.approved_strong": 330.0}
DEFAULT_STEP_TIMEOUT_S = 30.0
IDEMPOTENT_CAPABILITIES = {
    "system.info", "fs.list", "fs.read", "fs.find", "net.tcp_check", "net.wifi_info", "net.lan_devices",
    "pilot.ui.inspect", "system.clipboard", "web.weather", "web.search", "eera.status",
}
TERMINAL_STEP_STATES = {"succeeded", "failed", "denied", "skipped", "interrupted", "unknown", "cancelled"}
TRANSIENT_ERROR_MARKERS = ("offline", "timed out", "dispatch failed", "disconnected")
GRANT_BLOCKING_TAINTS = {"untrusted", "external", "tool_output", "model", "retrieved"}
TAINT_LEVELS = {"owner", "trusted", "model", "untrusted", "external", "tool_output", "retrieved"}
DEFAULT_BUDGET = {
    "max_steps": 10,
    "max_dispatch_attempts": 12,
    "max_duration_s": 600,
    "max_result_bytes": 4 * 1024 * 1024,
    "max_replans": 3,
}
BUDGET_LIMITS = {
    "max_steps": (1, 10),
    "max_dispatch_attempts": (1, 50),
    "max_duration_s": (5, 3600),
    "max_result_bytes": (1024, 16 * 1024 * 1024),
    "max_replans": (0, 5),
}
PLANNER_CALL_TIMEOUT_S = 180.0
TASK_LEASE_TTL_S = 8.0
TASK_LEASE_RENEW_S = 2.0


def normalize_budget(raw: dict[str, Any] | None) -> dict[str, int]:
    budget = dict(DEFAULT_BUDGET)
    if raw:
        unknown = set(raw) - set(BUDGET_LIMITS)
        if unknown:
            raise ValueError(f"unknown budget fields: {sorted(unknown)}")
        budget.update(raw)
    for key, (low, high) in BUDGET_LIMITS.items():
        value = budget[key]
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError(f"budget.{key} must be an integer from {low} to {high}")
    return budget


class PlannerLike(Protocol):
    """Planners receive ``observations`` (keyword) only for follow-up rounds."""

    async def plan(self, intent: str, devices: list[dict[str, Any]] | dict[str, Any],
                   feedback: str | None = None,
                   previous_plan: dict[str, Any] | None = None,
                   observations: str | None = None,
                   orientation: str | None = None) -> dict[str, Any]: ...


class Orchestrator:
    def __init__(self, db: Database, hub: Hub, policy: PolicyEngine, planner: PlannerLike,
                 approval_timeout_s: float = 300.0, max_attempts: int = 3,
                 max_target_concurrency: int = 1, world: Any = None,
                 reconcile_timeout_s: float = 90.0, orientation: Any = None):
        self.db = db
        self.hub = hub
        self.policy = policy
        self.planner = planner
        self.world = world
        self.orientation = orientation
        self.approval_timeout_s = approval_timeout_s
        self.reconcile_timeout_s = reconcile_timeout_s
        self.max_attempts = max(1, max_attempts)
        self.max_target_concurrency = max(1, max_target_concurrency)
        self._waiters: dict[str, asyncio.Future] = {}
        self._tasks: set[asyncio.Task] = set()
        self._task_handles: dict[str, asyncio.Task] = {}
        self._cancel_requested: set[str] = set()
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._recovery_waiters: dict[str, asyncio.Task] = {}
        self._shutting_down = False
        self.instance_id = "orch_" + uuid.uuid4().hex[:16]

    def _require_dispatch_enabled(self) -> dict[str, Any]:
        state = self.db.control_state()
        if not state["dispatch_enabled"]:
            raise ValueError(f"emergency stop is active (generation {state['stop_generation']}): "
                             f"{state.get('reason') or 'dispatch disabled'}")
        return state

    # ------------------------------------------------------------ public API
    def registry_view(self) -> dict[str, Any]:
        devices = [
            {"name": d["name"], "os": d["os"], "tags": d["tags"], "online": self.hub.is_online(d["id"]),
             "capabilities": d["capabilities"]}
            for d in self.db.list_devices() if d["status"] == "active"
        ]
        agents = [
            {"name": a["name"], "host_device_id": a["host_device_id"],
             "online": self.hub.is_agent_online(a["id"]), "capabilities": a["capabilities"]}
            for a in self.db.list_agents() if a["status"] == "active"
        ]
        return {"devices": devices, "agents": agents}

    def submit_intent(self, intent: str, budget: dict[str, Any] | None = None,
                      source_taint: str = "model",
                      context: list[dict[str, str]] | None = None,
                      task_id: str | None = None,
                      goal_id: str | None = None) -> dict[str, Any]:
        self._require_dispatch_enabled()
        if task_id:
            existing = self.db.get_task(task_id)
            if existing is not None:
                return existing
        task = self._new_task("intent", intent, budget, source_taint, task_id=task_id,
                              goal_id=goal_id)
        if context:
            safe_ctx = [
                {"role": "assistant" if m.get("role") == "assistant" else "user",
                 "content": redact_text(str(m.get("content", "")))[:400]}
                for m in context[-6:] if isinstance(m, dict) and m.get("content")
            ]
            if safe_ctx:
                task["context"] = safe_ctx
                self.db.save_task(task)
        self.db.audit("user", "task.submitted", {"task_id": task["id"], "intent": intent,
                                                  "source_taint": source_taint})
        if self.db.claim_task(task["id"], self.instance_id, TASK_LEASE_TTL_S):
            self._spawn(self._guard(task, self._run_intent(task)), task["id"])
        return task

    def submit_direct(self, device: str, capability: str, args: dict[str, Any],
                      budget: dict[str, Any] | None = None,
                      source_taint: str = "owner") -> dict[str, Any]:
        self._require_dispatch_enabled()
        task = self._new_task("direct", f"{capability} on {device}", budget, source_taint)
        self.db.audit("user", "task.submitted", {"task_id": task["id"], "direct": True,
                                                  "source_taint": source_taint})
        if self.db.claim_task(task["id"], self.instance_id, TASK_LEASE_TTL_S):
            self._spawn(self._guard(task, self._run_direct(task, device, capability, args)), task["id"])
        return task

    def submit_agent(self, agent: str, capability: str, args: dict[str, Any],
                     budget: dict[str, Any] | None = None,
                     source_taint: str = "owner") -> dict[str, Any]:
        self._require_dispatch_enabled()
        task = self._new_task("direct", f"{capability} on agent {agent}", budget, source_taint)
        self.db.audit("user", "task.submitted", {"task_id": task["id"], "agent": True,
                                                  "source_taint": source_taint})
        if self.db.claim_task(task["id"], self.instance_id, TASK_LEASE_TTL_S):
            self._spawn(self._guard(task, self._run_agent(task, agent, capability, args)), task["id"])
        return task

    def dry_run_target(self, target_type: str, target: str, capability: str,
                       args: dict[str, Any], source_taint: str = "owner") -> dict[str, Any]:
        step = {"id": "s1", "device": target if target_type == "device" else None,
                "agent": target if target_type == "agent" else None,
                "capability": capability, "args": args, "depends_on": [],
                "purpose": "dry-run request"}
        return self.dry_run_plan({"clarification": None, "steps": [step]}, source_taint)

    def dry_run_plan(self, plan: dict[str, Any],
                     source_taint: str = "owner") -> dict[str, Any]:
        """Validate and authorize a plan without consuming grants or executing anything."""
        steps, errors = self.validate_plan(plan)
        if errors:
            return {"valid": False, "errors": errors, "steps": [], "requires_approval": False,
                    "would_use_grant": False}
        previews = [self._preview_step(step, source_taint) for step in steps]
        return {
            "valid": True,
            "errors": [],
            "steps": previews,
            "requires_approval": any(p["requires_approval"] for p in previews),
            "would_use_grant": any(p["policy"]["effect"] == "grant" for p in previews),
        }

    def cancel_task(self, task_id: str) -> bool:
        task = self.db.get_task(task_id)
        if task is None or task.get("finished_at"):
            return False
        task["cancel_requested"] = True
        self.db.save_task(task)
        self._cancel_requested.add(task_id)
        handle = self._task_handles.get(task_id)
        if handle and not handle.done():
            handle.cancel()
        else:
            for step in task.get("steps", []):
                if step["status"] in ("pending", "running", "awaiting_approval", "reconciling"):
                    step["status"] = "cancelled"
                    step["error"] = "cancelled by operator"
            task["status"] = "cancelled"
            task["error"] = "cancelled by operator"
            task["finished_at"] = time.time()
            self.db.save_task(task)
            self.db.audit("orchestrator", "task.finished", {"task_id": task_id, "status": "cancelled"})
        self.db.audit("user", "task.cancel_requested", {"task_id": task_id})
        return True

    def decide(self, approval_id: str, approve: bool) -> bool:
        ok = self.db.decide_approval(approval_id, "approved" if approve else "denied")
        if not ok:
            return False
        self.db.audit("user", "approval.approved" if approve else "approval.denied", {"approval_id": approval_id})
        fut = self._waiters.get(approval_id)
        if fut and not fut.done():
            fut.set_result(approve)
        return True

    async def shutdown(self) -> None:
        self._shutting_down = True
        for t in list(self._tasks):
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    # --------------------------------------------------------------- internals
    def _spawn(self, coro, task_id: str | None = None) -> None:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        if task_id:
            self._task_handles[task_id] = t

        def _done(_: asyncio.Task) -> None:
            self._tasks.discard(t)
            if task_id:
                self._task_handles.pop(task_id, None)
                self._cancel_requested.discard(task_id)
        t.add_done_callback(_done)

    async def _lease_heartbeat(self, task_id: str, owner_task: asyncio.Task) -> None:
        while True:
            await asyncio.sleep(TASK_LEASE_RENEW_S)
            if not self.db.renew_task_lease(task_id, self.instance_id, TASK_LEASE_TTL_S):
                self.db.audit("orchestrator", "task.lease_lost",
                              {"task_id": task_id, "owner_id": self.instance_id})
                owner_task.cancel()
                return

    async def _guard(self, task: dict[str, Any], coro) -> None:
        """Hold the durable task lease and turn operator cancellation into a terminal state."""
        owner_task = asyncio.current_task()
        assert owner_task is not None
        heartbeat = asyncio.create_task(self._lease_heartbeat(task["id"], owner_task))
        try:
            await coro
        except asyncio.CancelledError:
            if self._shutting_down:
                return  # leave the task active so recover() resumes it next start
            current = self.db.get_task(task["id"]) or task
            if not (current.get("cancel_requested") or task["id"] in self._cancel_requested):
                raise
            for step in current.get("steps", []):
                if step["status"] in ("pending", "running", "awaiting_approval", "reconciling"):
                    step["status"] = "cancelled"
                    step["error"] = "cancelled by operator"
            current["status"] = "cancelled"
            current["error"] = "cancelled by operator"
            current["finished_at"] = time.time()
            self.db.save_task(current)
            self.db.audit("orchestrator", "task.finished",
                          {"task_id": current["id"], "status": "cancelled"})
        finally:
            heartbeat.cancel()
            await asyncio.gather(heartbeat, return_exceptions=True)
            self.db.release_task_lease(task["id"], self.instance_id)

    def _target_semaphore(self, key: str) -> asyncio.Semaphore:
        sem = self._semaphores.get(key)
        if sem is None:
            sem = asyncio.Semaphore(self.max_target_concurrency)
            self._semaphores[key] = sem
        return sem

    def _schedule_recovery_after_lease(self, task_id: str, lease_until: float) -> None:
        if task_id in self._recovery_waiters or self._shutting_down:
            return

        async def retry() -> None:
            try:
                await asyncio.sleep(max(0.05, lease_until - time.time() + 0.05))
                self._recovery_waiters.pop(task_id, None)
                if not self._shutting_down:
                    await self.recover()
            finally:
                self._recovery_waiters.pop(task_id, None)

        waiter = asyncio.create_task(retry())
        self._recovery_waiters[task_id] = waiter
        self._tasks.add(waiter)
        waiter.add_done_callback(self._tasks.discard)

    async def recover(self) -> list[str]:
        """Resume durable work after a control-plane restart.

        Read-only operations interrupted in flight are retried safely. Non-idempotent
        operations are marked 'unknown' instead of being blindly executed again.
        Pending approvals are restored from the database. A persisted emergency stop
        fences all recovery until the owner explicitly clears it.
        """
        if not self.db.dispatch_enabled():
            return []
        recovered: list[str] = []
        for task in self.db.list_active_tasks():
            if not self.db.claim_task(task["id"], self.instance_id, TASK_LEASE_TTL_S):
                lease = self.db.get_task_lease(task["id"])
                if lease is not None:
                    self._schedule_recovery_after_lease(task["id"], float(lease["lease_until"]))
                continue
            if task["status"] == "planning":
                task["status"] = "failed"
                task["error"] = "control plane restarted while the task was being planned"
                task["finished_at"] = time.time()
                self.db.save_task(task)
                self.db.audit("orchestrator", "task.finished",
                              {"task_id": task["id"], "status": "failed", "recovered": True})
                self.db.release_task_lease(task["id"], self.instance_id)
                continue
            for step in task.get("steps", []):
                if step["status"] in ("running", "reconciling"):
                    self._recover_running_step(task, step)
                elif step["status"] == "awaiting_approval":
                    approval = self.db.get_approval(step.get("approval_id", ""))
                    if approval is None or approval["status"] == "expired":
                        step["status"] = "pending"
                        step["approval_id"] = None
                        step["error"] = "approval expired during restart; policy will be re-evaluated"
            task["status"] = "running"
            task["error"] = None
            self.db.save_task(task)
            self.db.audit("orchestrator", "task.recovered", {"task_id": task["id"]})
            self._spawn(self._guard(task, self._execute(task)), task["id"])
            recovered.append(task["id"])
        return recovered

    def _recover_running_step(self, task: dict[str, Any], step: dict[str, Any]) -> None:
        """Decide, from durable records only, how to resume a step that was executing.

        * no attempt or no write-ahead job record: the job never left this process, so the
          step is re-run (it keeps its approval; policy is re-evaluated);
        * an attempt that already finished: adopt its stored result;
        * a dispatched read-only job: retry with a new job;
        * a dispatched side-effecting job: mark it ``reconciling`` so the device is asked
          for its signed outcome before anything runs again.
        """
        attempts = self.db.list_attempts(task["id"], step["id"])
        latest = max(attempts, key=lambda a: a["attempt_no"]) if attempts else None
        for attempt in attempts:
            if attempt["status"] == "running" and attempt is not latest:
                self.db.finish_attempt(attempt["id"], "interrupted", {"error": "control plane restarted"})
        step.pop("reconcile_job_id", None)
        step.pop("reconcile_attempt_id", None)
        if latest is None or latest["status"] not in ("running", "succeeded", "failed"):
            step.update(status="pending", error=None)
            return
        if latest["status"] in ("succeeded", "failed"):
            result = latest["result"] or {}
            if latest["status"] == "succeeded":
                step.update(status="succeeded", result=result.get("output"), error=None,
                            attempts=latest["attempt_no"])
            else:
                step.update(status="failed", error=str(result.get("error")),
                            attempts=latest["attempt_no"])
            return
        job = self.db.get_job_for_attempt(latest["idempotency_key"])
        if job is None:
            self.db.finish_attempt(latest["id"], "interrupted",
                                   {"error": "control plane restarted before the job was sent"})
            step.update(status="pending", error=None)
            return
        if step["capability"] in IDEMPOTENT_CAPABILITIES:
            self.db.finish_attempt(latest["id"], "interrupted", {"error": "control plane restarted"})
            self.db.finish_job(job["job_id"], "abandoned")
            step.update(status="pending", error="retried after control-plane restart")
            return
        step.update(status="reconciling", reconcile_job_id=job["job_id"],
                    reconcile_attempt_id=latest["id"],
                    error="control plane restarted; asking the device what happened")

    async def _reconcile_step(self, task: dict[str, Any], step: dict[str, Any]) -> bool:
        """Settle a recovered side-effecting step. Returns True if it is safe to run it now."""
        job_id = step.pop("reconcile_job_id", None)
        attempt_id = step.pop("reconcile_attempt_id", None)
        reconcile = getattr(self.hub, "reconcile_job", None)
        outcome: dict[str, Any] = {"state": "unsupported"}
        if job_id and reconcile is not None:
            outcome = await reconcile(job_id, timeout=self.reconcile_timeout_s)
        state = outcome["state"]
        self.db.audit("orchestrator", "step.reconciled",
                      {"task_id": task["id"], "step": step["id"], "job_id": job_id, "state": state})
        attempt = self.db.get_attempt(attempt_id) if attempt_id else None
        attempt_no = attempt["attempt_no"] if attempt else None
        if state == "done":
            result = outcome["result"]
            if attempt_id:
                self.db.finish_attempt(attempt_id, "succeeded" if result.get("ok") else "failed", result)
            if result.get("ok"):
                task["usage"]["result_bytes"] += len(json.dumps(result.get("output"), default=str).encode())
                step.update(status="succeeded", result=result.get("output"), error=None,
                            attempts=attempt_no)
            else:
                step.update(status="failed", error=str(result.get("error")), attempts=attempt_no)
            return False
        if state == "not_received":
            if attempt_id:
                self.db.finish_attempt(attempt_id, "interrupted",
                                       {"error": "the device never received the job"})
            step.update(status="pending", error=None)
            return True
        if attempt_id:
            self.db.finish_attempt(attempt_id, "unknown", {"error": state})
        step.update(status="unknown", attempts=attempt_no,
                    error=("control plane restarted during execution and the device could not "
                           f"confirm the outcome ({state}); the action was not retried"))
        return False

    def _new_task(self, kind: str, intent: str,
                  budget: dict[str, Any] | None = None,
                  source_taint: str = "owner", task_id: str | None = None,
                  goal_id: str | None = None) -> dict[str, Any]:
        if source_taint not in TAINT_LEVELS:
            raise ValueError(f"unknown source taint '{source_taint}'")
        task = {"id": task_id or "tsk_" + uuid.uuid4().hex[:10], "kind": kind, "intent": intent, "status": "planning",
                "created_at": time.time(), "finished_at": None, "clarification": None,
                "error": None, "steps": [], "budget": normalize_budget(budget),
                "usage": {"steps_started": 0, "dispatch_attempts": 0, "result_bytes": 0},
                "execution_started_at": None, "source_taint": source_taint,
                "goal_id": goal_id}
        self.db.save_task(task)
        if self.world is not None:
            try:
                self.world.observe(
                    f"task:{task['id']}", "status",
                    {"status": "planning", "kind": kind, "source_taint": source_taint},
                    source="system", ttl_s=7 * 24 * 3600, sensitivity="internal",
                    provenance={"task_id": task["id"], "goal_id": goal_id}, event_type="task.created",
                    event_data={"task_id": task["id"], "goal_id": goal_id, "kind": kind,
                                "source_taint": source_taint})
            except Exception:
                pass
        return task

    def _finish(self, task: dict[str, Any], status: str, error: str | None = None) -> None:
        task["status"] = status
        task["error"] = error
        task["finished_at"] = time.time()
        self.db.save_task(task)
        self.db.release_task_lease(task["id"], self.instance_id)
        self.db.audit("orchestrator", "task.finished", {"task_id": task["id"], "status": status, "error": error})
        if self.world is not None:
            try:
                self.world.observe(
                    f"task:{task['id']}", "status",
                    {"status": status, "error": error, "kind": task["kind"],
                     "steps": [{"id": s["id"], "capability": s["capability"], "status": s["status"]}
                               for s in task.get("steps", [])]},
                    source="system", ttl_s=7 * 24 * 3600, sensitivity="internal",
                    provenance={"task_id": task["id"], "goal_id": task.get("goal_id")},
                    event_type="task.finished",
                    event_data={"task_id": task["id"], "goal_id": task.get("goal_id"),
                                "status": status, "error": error})
            except Exception:
                pass

    async def _run_intent(self, task: dict[str, Any]) -> None:
        try:
            task["planning"] = {"round": 0, "needs_followup": False, "stopped": None}
            if await self._plan_round(task, observations=None):
                await self._intent_loop(task)
        except PlannerError as exc:
            self._finish(task, "failed", str(exc))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # never leave a task stuck in a running state
            self._finish(task, "failed", f"internal error: {exc}")

    async def _resume_intent(self, task: dict[str, Any]) -> None:
        """Continue a multi-round intent task after a control-plane restart."""
        try:
            await self._intent_loop(task)
        except PlannerError as exc:
            self._finish(task, "failed", str(exc))
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._finish(task, "failed", f"internal error: {exc}")

    async def _intent_loop(self, task: dict[str, Any]) -> None:
        """Execute, then re-plan from the results, within hard bounds."""
        loop = task["planning"]
        while True:
            if await self._run_pending_steps(task):
                return
            if not loop["needs_followup"]:
                break
            reason = self._replan_bound_reason(task)
            if reason:
                loop.update(needs_followup=False, stopped=reason)
                self.db.audit("orchestrator", "plan.followup_stopped",
                              {"task_id": task["id"], "reason": reason})
                break
            # loop["round"] counts completed planning rounds. It only advances once a
            # round is planned, so a restart during the planner call re-plans the same round.
            round_no = loop["round"] + 1
            finished = [s for s in task["steps"] if s["status"] in TERMINAL_STEP_STATES]
            observations = render_observations(finished)
            self.db.audit("orchestrator", "plan.followup_requested",
                          {"task_id": task["id"], "round": round_no,
                           "observed_steps": [s["id"] for s in finished],
                           "observation_chars": len(observations)})
            if not await self._plan_round(task, observations=observations, round_no=round_no):
                return
            self.db.save_task(task)
        self._conclude(task)

    def _replan_bound_reason(self, task: dict[str, Any]) -> str | None:
        budget = task["budget"]
        if task["planning"]["round"] >= budget["max_replans"]:
            return f"task reached its limit of {budget['max_replans']} follow-up planning rounds"
        if len(task["steps"]) >= budget["max_steps"]:
            return f"task reached its {budget['max_steps']} step budget"
        return self._budget_reason(task)

    async def _call_planner(self, task: dict[str, Any], feedback: str | None,
                            previous_plan: dict[str, Any] | None,
                            observations: str | None) -> dict[str, Any]:
        timeout = PLANNER_CALL_TIMEOUT_S
        started = task.get("execution_started_at")
        if started is not None:
            timeout = min(timeout, task["budget"]["max_duration_s"] - (time.time() - started))
        if timeout <= 0:
            raise PlannerError(f"task exceeded its {task['budget']['max_duration_s']}s time budget")
        kwargs: dict[str, Any] = {"observations": observations} if observations else {}
        orientation_text = None
        if self.orientation is not None:
            try:
                from .orientation import render_orientation
                built = await self.orientation.build(task["intent"])
                if built.get("records"):
                    orientation_text = render_orientation(built)
                if self.orientation.db is self.db:
                    self.db.audit("orientation", "orientation.built", {
                        "task_id": task["id"], "records": len(built.get("records", [])),
                        "mode": built.get("mode"), "degradation": built.get("degradation")})
            except Exception as exc:
                self.db.audit("orientation", "orientation.degraded", {
                    "task_id": task["id"], "error": type(exc).__name__})
        if orientation_text:
            kwargs["orientation"] = orientation_text
            task["orientation_used"] = True
        else:
            task["orientation_used"] = False
        if not observations and not feedback and previous_plan is None:
            fast = match_fastpath(task["intent"], self.registry_view())
            if fast is not None:
                return fast
        intent = task["intent"]
        if task.get("context") and not observations:
            ctx_lines = "\n".join(f"{m['role']}: {m['content']}" for m in task["context"])
            intent = f"Recent conversation:\n{ctx_lines}\n\nCurrent request: {intent}"
        try:
            return await asyncio.wait_for(
                self.planner.plan(intent, self.registry_view(), feedback, previous_plan,
                                  **kwargs), timeout)
        except asyncio.TimeoutError as exc:
            raise PlannerError(f"planner did not answer within {timeout:.0f}s") from exc

    async def _plan_round(self, task: dict[str, Any], observations: str | None,
                          round_no: int = 0) -> bool:
        """Ask for (more) steps and append the validated ones. False if the task finished."""
        loop = task["planning"]
        followup = round_no > 0
        feedback: str | None = None
        previous_plan: dict[str, Any] | None = None
        steps: list[dict[str, Any]] = []
        payload: PlanPayload | None = None
        for attempt in range(2):  # one bounded repair attempt per round
            plan = await self._call_planner(task, feedback, previous_plan, observations)
            self.db.audit("model", "plan.proposed", {"task_id": task["id"], "round": round_no,
                                                     "attempt": attempt, "plan": plan})
            payload, errors = self._parse_plan(plan)
            if not errors:
                assert payload is not None
                if payload.clarification and payload.steps:
                    errors = ["plan cannot contain both clarification and executable steps"]
                elif payload.clarification:
                    task["clarification"] = payload.clarification
                    if not followup:
                        self._finish(task, "needs_clarification")
                        return False
                    loop.update(round=round_no, needs_followup=False)
                    return True
                elif not payload.steps:
                    if not followup:
                        errors = ["plan has no steps and no clarification"]
                    else:   # the model says the request is complete
                        loop.update(round=round_no, needs_followup=False)
                        return True
                else:
                    if followup:
                        payload, errors = self._namespace_followup(task, payload, round_no)
                    if not errors:
                        assert payload is not None
                        steps, errors = self.validate_plan(payload)
                    if (followup and not errors
                            and len(task["steps"]) + len(steps) > task["budget"]["max_steps"]):
                        errors = [f"plan would exceed the task's {task['budget']['max_steps']} step budget"]
            if not errors:
                break
            previous_plan = plan
            feedback = "\n".join(f"- {e}" for e in errors)
            self.db.audit("orchestrator", "plan.rejected", {"task_id": task["id"],
                                                            "round": round_no, "errors": errors})
        else:
            if not followup:
                self._finish(task, "failed", "plan failed validation: " + (feedback or "unknown error"))
                return False
            loop.update(round=round_no, needs_followup=False,
                        stopped="follow-up plan failed validation: " + (feedback or "unknown error"))
            return True
        assert payload is not None
        for step in steps:
            step["round"] = round_no
            if followup:
                step["input_taint"] = "tool_output"
            elif task.get("orientation_used"):
                # Retrieved evidence influenced target/arguments; never consume standing grants.
                step["input_taint"] = "retrieved"
        # New steps and the round counter are saved together, so a restart can never
        # re-plan a round whose steps were already accepted.
        task["steps"].extend(steps)
        loop.update(round=round_no, needs_followup=bool(payload.needs_followup))
        self.db.save_task(task)
        return True

    def _namespace_followup(self, task: dict[str, Any], payload: PlanPayload,
                            round_no: int) -> tuple[PlanPayload | None, list[str]]:
        """Give follow-up steps fresh ids and resolve references to earlier steps.

        A dependency on an earlier step is only allowed if that step succeeded; it is then
        already satisfied and dropped. Unknown references are left for validation to reject.
        """
        mapping = {s.id: f"r{round_no}s{i + 1}" for i, s in enumerate(payload.steps)}
        earlier = {s["id"]: s for s in task["steps"]}
        errors: list[str] = []
        raw = payload.model_dump()
        for step in raw["steps"]:
            deps: list[str] = []
            for dep in step["depends_on"]:
                if dep in mapping:
                    deps.append(mapping[dep])
                elif dep in earlier:
                    if earlier[dep]["status"] != "succeeded":
                        errors.append(f"step {step['id']}: depends on earlier step '{dep}', "
                                      "which did not succeed")
                else:
                    deps.append(dep)
            step["depends_on"] = deps
            step["id"] = mapping[step["id"]]
        if errors:
            return None, errors
        return PlanPayload.model_validate(raw), []

    async def _run_direct(self, task: dict[str, Any], device: str, capability: str, args: dict[str, Any]) -> None:
        try:
            steps, errors = self.validate_plan({"steps": [{
                "id": "s1", "device": device, "capability": capability, "args": args,
                "depends_on": [], "purpose": "direct request"}]})
            if errors:
                self._finish(task, "failed", "; ".join(errors))
                return
            task["steps"] = steps
            await self._execute(task)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._finish(task, "failed", f"internal error: {exc}")

    async def _run_agent(self, task: dict[str, Any], agent_name: str, capability: str,
                         args: dict[str, Any]) -> None:
        """Direct task to an independently identified agent (for example Eera)."""
        try:
            agent = self.db.find_agent(agent_name)
            if agent is None or agent["status"] != "active":
                self._finish(task, "failed", f"agent '{agent_name}' is not registered and active")
                return
            host = self.db.get_device(agent["host_device_id"])
            if host is None or host["status"] != "active":
                self._finish(task, "failed", f"agent '{agent_name}' has no active host device")
                return
            offered = {c["name"]: c for c in agent["capabilities"]}
            if capability not in CATALOG or capability not in offered:
                self._finish(task, "failed", f"agent '{agent['name']}' does not offer '{capability}'")
                return
            try:
                args = validate_args(capability, args)
            except ValueError as exc:
                self._finish(task, "failed", str(exc))
                return
            task["steps"] = [{
                "id": "s1", "target_type": "agent", "agent_id": agent["id"],
                "host_device_id": host["id"], "device": agent["name"], "capability": capability,
                "args": args, "depends_on": [], "purpose": "direct agent request",
                "risk": CATALOG[capability].risk, "status": "pending", "policy": None,
                "approval_id": None, "result": None, "error": None}]
            await self._execute(task)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._finish(task, "failed", f"internal error: {exc}")

    def _find_grant(self, target_type: str, target_id: str, capability: str,
                    args: dict[str, Any], risk: str) -> dict[str, Any] | None:
        if risk in ("high", "critical"):
            return None
        grants = self.db.list_usable_grants(target_type, target_id, capability)
        return select_grant(grants, subject_type=target_type, subject_id=target_id,
                            capability=capability, args=args, risk=risk)

    def _authorize(self, *, target_type: str, target_id: str, capability: str,
                   args: dict[str, Any], risk: str, target_name: str,
                   tags: list[str], consume_grant: bool,
                   source_taint: str = "owner") -> tuple[Decision, str | None]:
        sensitive_reason = (
            is_sensitive_path(str(args.get("path", "")))
            if capability in ("fs.read", "fs.list") else None
        )
        effective_risk = "high" if sensitive_reason else risk
        decision = self.policy.decide(capability=capability, risk=effective_risk,
                                      device_name=target_name, device_tags=tags)
        if sensitive_reason and decision.effect == "allow":
            decision = Decision("confirm", "sensitive-path",
                                f"Sensitive path requires owner confirmation: {sensitive_reason}")
        elif sensitive_reason and decision.effect == "confirm":
            decision = Decision("confirm", decision.rule,
                                f"Sensitive path ({sensitive_reason}); {decision.reason}")
        if decision.effect != "confirm":
            return decision, None
        if source_taint in GRANT_BLOCKING_TAINTS:
            return decision, None
        grant = self._find_grant(target_type, target_id, capability, args, effective_risk)
        if grant is None:
            return decision, None
        if consume_grant and not self.db.consume_consent_grant(grant["id"]):
            return decision, None  # lost a race; require fresh approval
        return (Decision("grant", f"grant:{grant['id']}",
                         f"covered by consent grant '{grant['purpose']}'"), grant["id"])

    def _preview_step(self, step: dict[str, Any], source_taint: str = "owner") -> dict[str, Any]:
        target_type = step.get("target_type", "device")
        if target_type == "agent":
            agent = self.db.get_agent(step["agent_id"])
            host = self.db.get_device(agent["host_device_id"]) if agent else None
            if agent is None or host is None:
                return {**step, "policy": {"effect": "deny", "rule": "missing-target",
                                           "reason": "agent or host not found"},
                        "grant_id": None, "requires_approval": False}
            target_id, target_name, tags = agent["id"], agent["name"], host["tags"]
        else:
            dev = self.db.get_device(step["device_id"])
            if dev is None:
                return {**step, "policy": {"effect": "deny", "rule": "missing-target",
                                           "reason": "device not found"},
                        "grant_id": None, "requires_approval": False}
            target_id, target_name, tags = dev["id"], dev["name"], dev["tags"]
        decision, grant_id = self._authorize(
            target_type=target_type, target_id=target_id, capability=step["capability"],
            args=step["args"], risk=step["risk"], target_name=target_name,
            tags=tags, consume_grant=False, source_taint=source_taint)
        return {
            **step,
            "policy": {"effect": decision.effect, "rule": decision.rule, "reason": decision.reason},
            "grant_id": grant_id,
            "requires_approval": decision.effect == "confirm",
        }

    def _parse_plan(self, plan: Any) -> tuple[PlanPayload | None, list[str]]:
        if not isinstance(plan, dict):
            return None, ["plan must be a JSON object"]
        try:
            return PlanPayload.model_validate(plan), []
        except ValidationError as exc:
            return None, [f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:8]]

    # -------------------------------------------------------------- validation
    def validate_plan(self, plan: PlanPayload | dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        if isinstance(plan, PlanPayload):
            payload = plan
        else:
            payload, errors = self._parse_plan(plan)
            if errors:
                return [], errors
            assert payload is not None
        if payload.clarification:
            return [], ["a clarification is not executable; ask the user first"]
        if not payload.steps:
            return [], ["plan has no steps and no clarification"]
        errors: list[str] = []
        steps: list[dict[str, Any]] = []
        ids: set[str] = set()
        for s in payload.steps:
            sid = s.id
            if sid in ids:
                errors.append(f"duplicate step id '{sid}'")
                continue
            ids.add(sid)
            cap = s.capability
            if cap in INTERNAL_CAPABILITIES:
                # Approved continuations are created only by the orchestrator after a human yes.
                errors.append(f"step {sid}: capability '{cap}' cannot be planned")
                continue
            if (s.device is None) == (s.agent is None):
                errors.append(f"step {sid}: set exactly one of 'device' or 'agent'")
                continue
            if s.agent is not None:
                agent = self.db.find_agent(s.agent)
                host = self.db.get_device(agent["host_device_id"]) if agent else None
                if agent is None or agent["status"] != "active" or host is None or host["status"] != "active":
                    errors.append(f"step {sid}: agent '{s.agent}' is not an active agent on an active host")
                    continue
                offered = {c["name"]: c for c in agent["capabilities"]}
                if cap not in CATALOG or cap not in offered:
                    errors.append(f"step {sid}: agent '{agent['name']}' does not offer capability '{cap}'")
                    continue
                try:
                    args = validate_args(cap, s.args)
                except ValueError as exc:
                    errors.append(f"step {sid}: {exc}")
                    continue
                steps.append({
                    "id": sid, "target_type": "agent", "agent_id": agent["id"],
                    "host_device_id": host["id"], "device": agent["name"], "capability": cap, "args": args,
                    "depends_on": list(s.depends_on), "purpose": s.purpose, "risk": CATALOG[cap].risk,
                    "status": "pending", "policy": None, "approval_id": None, "result": None, "error": None})
                continue
            dev = self.db.find_device(s.device or "")
            if dev is None or dev["status"] != "active":
                errors.append(f"step {sid}: device '{s.device}' is not a registered active device")
                continue
            offered = {c["name"]: c for c in dev["capabilities"]}
            if cap not in CATALOG or cap not in offered:
                errors.append(f"step {sid}: device '{dev['name']}' does not offer capability '{cap}'")
                continue
            try:
                args = validate_args(cap, s.args)
            except ValueError as exc:
                errors.append(f"step {sid}: {exc}")
                continue
            if cap == "exec.run":
                allowed = offered[cap]["meta"].get("commands", [])
                if args["command_id"] not in allowed:
                    errors.append(f"step {sid}: command_id '{args['command_id']}' not in allowlist {allowed}")
                    continue
            steps.append({
                "id": sid, "device": dev["name"], "device_id": dev["id"], "capability": cap, "args": args,
                "depends_on": list(s.depends_on), "purpose": s.purpose, "risk": CATALOG[cap].risk,
                "status": "pending", "policy": None, "approval_id": None, "result": None, "error": None})
        for s in steps:
            for d in s["depends_on"]:
                if d not in ids:
                    errors.append(f"step {s['id']}: depends_on unknown step '{d}'")
        if not errors and self._topological(steps) is None:
            errors.append("steps contain a dependency cycle")
        return steps, errors

    @staticmethod
    def _topological(steps: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
        done: set[str] = set()
        order: list[dict[str, Any]] = []
        remaining = list(steps)
        while remaining:
            ready = [s for s in remaining if all(d in done for d in s["depends_on"])]
            if not ready:
                return None
            for s in ready:
                order.append(s)
                done.add(s["id"])
                remaining.remove(s)
        return order

    # --------------------------------------------------------------- execution
    def _budget_reason(self, task: dict[str, Any], *, check_steps: bool = False,
                       check_attempts: bool = False) -> str | None:
        budget = task["budget"]
        usage = task["usage"]
        started = task.get("execution_started_at")
        if started is not None and time.time() - started > budget["max_duration_s"]:
            return f"task exceeded its {budget['max_duration_s']}s time budget"
        if check_steps and usage["steps_started"] >= budget["max_steps"]:
            return f"task exceeded its {budget['max_steps']} step budget"
        if check_attempts and usage["dispatch_attempts"] >= budget["max_dispatch_attempts"]:
            return f"task exceeded its {budget['max_dispatch_attempts']} dispatch-attempt budget"
        if usage["result_bytes"] >= budget["max_result_bytes"]:
            return f"task exceeded its {budget['max_result_bytes']} result-byte budget"
        return None

    def _mark_budget_exceeded(self, task: dict[str, Any], reason: str) -> None:
        if not task.get("budget_exceeded"):
            task["budget_exceeded"] = reason
            self.db.audit("orchestrator", "task.budget_exceeded",
                          {"task_id": task["id"], "reason": reason})

    def _save_usage(self, task: dict[str, Any]) -> None:
        self.db.save_task(task)

    async def _execute(self, task: dict[str, Any]) -> None:
        lease = self.db.get_task_lease(task["id"])
        if lease is None or lease["owner_id"] != self.instance_id:
            if not self.db.claim_task(task["id"], self.instance_id, TASK_LEASE_TTL_S):
                return
        if task.get("kind") == "intent" and task.get("planning"):
            await self._resume_intent(task)
            return
        if await self._run_pending_steps(task):
            return
        self._conclude(task)

    async def _run_pending_steps(self, task: dict[str, Any]) -> bool:
        """Run every step that is not yet terminal. True if the task stopped (cancel/shutdown)."""
        task["status"] = "running"
        if not task.get("execution_started_at"):
            task["execution_started_at"] = time.time()
        task["budget"] = normalize_budget(task.get("budget"))
        task.setdefault("usage", {"steps_started": 0, "dispatch_attempts": 0, "result_bytes": 0})
        self.db.save_task(task)
        # Pilot continuations can append steps while we run, so repeat until nothing new
        # appears. Each pass only runs non-terminal steps, and the step budget bounds it.
        for _pass in range(MAX_STEPS + 1):
            before = len(task["steps"])
            stopped = await self._run_steps_once(task)
            if stopped or len(task["steps"]) == before:
                return stopped
        return bool(task.get("cancel_requested")) or self._shutting_down

    async def _run_steps_once(self, task: dict[str, Any]) -> bool:
        by_id = {s["id"]: s for s in task["steps"]}
        for step in self._topological(task["steps"]) or []:
            if self._shutting_down:
                return True
            current = self.db.get_task(task["id"])
            if current and (current.get("cancel_requested") or task["id"] in self._cancel_requested):
                task["cancel_requested"] = True
                for remaining in task["steps"]:
                    if remaining["status"] in ("pending", "awaiting_approval", "reconciling"):
                        remaining["status"] = "cancelled"
                        remaining["error"] = "cancelled by operator"
                task["status"] = "cancelled"
                task["error"] = "cancelled by operator"
                task["finished_at"] = time.time()
                self.db.save_task(task)
                self.db.audit("orchestrator", "task.finished",
                              {"task_id": task["id"], "status": "cancelled"})
                return True
            if step["status"] in TERMINAL_STEP_STATES:
                continue
            if step["status"] == "reconciling":
                run_now = await self._reconcile_step(task, step)
                self.db.save_task(task)
                if not run_now:
                    continue
            if any(by_id[d]["status"] != "succeeded" for d in step["depends_on"]):
                step["status"] = "skipped"
                step["error"] = "a dependency did not succeed"
                self.db.save_task(task)
                continue
            reason = self._budget_reason(task, check_steps=True)
            if reason:
                self._mark_budget_exceeded(task, reason)
                step["status"] = "skipped"
                step["error"] = reason
                self.db.save_task(task)
                continue
            task["usage"]["steps_started"] += 1
            self.db.save_task(task)
            await self._run_step(task, step)
            self._continue_pilot(task, step)
            self.db.save_task(task)
        return bool(task.get("cancel_requested")) or self._shutting_down

    def _continue_pilot(self, task: dict[str, Any], step: dict[str, Any]) -> None:
        """A pilot run that paused on a risky action becomes an approval-gated next step.

        The device classified the action (confirm or strong). The continuation uses the
        matching capability, so normal policy sends it to a human, a strong one needs a
        biometric permit, and the device refuses it if the tiers don't match.
        """
        if step.get("capability") not in ("pilot.task", "pilot.approved", "pilot.approved_strong"):
            return
        out = step.get("result") if step.get("status") == "succeeded" else None
        if not isinstance(out, dict):
            return
        step["pilot_status"] = out.get("status")
        if out.get("status") in ("refused", "failed"):
            step.update(status="failed", error=str(out.get("summary") or "the pilot could not do that"))
            return
        if out.get("status") != "needs_approval" or not isinstance(out.get("pending"), dict):
            return
        pending = out["pending"]
        tier = pending.get("tier")
        cap = {"confirm": "pilot.approved", "strong": "pilot.approved_strong"}.get(str(tier))
        if cap is None:
            return
        if len(task["steps"]) >= task["budget"]["max_steps"]:
            step["error"] = "paused for approval, but the task has no step budget left"
            return
        try:
            args = validate_args(cap, {"request": step["args"]["request"],
                                       "max_actions": step["args"].get("max_actions", 20),
                                       "max_seconds": step["args"].get("max_seconds", 180),
                                       "history": list(out.get("history") or [])[-30:],
                                       "approved": pending})
        except ValueError as exc:
            step["error"] = f"could not continue the pilot task: {exc}"
            return
        n = sum(1 for s in task["steps"] if s.get("capability", "").startswith("pilot.approved")) + 1
        task["steps"].append({
            **{k: step[k] for k in ("device", "device_id") if k in step},
            "id": f"{step['id']}a{n}"[:32], "capability": cap, "args": args,
            "depends_on": [step["id"]], "purpose": str(pending.get("prompt", ""))[:500],
            "risk": CATALOG[cap].risk, "status": "pending", "policy": None, "approval_id": None,
            "result": None, "error": None,
            # Chosen by a model that was reading the screen: never covered by a consent grant.
            "input_taint": "tool_output",
        })
        self.db.audit("orchestrator", "pilot.paused_for_approval",
                      {"task_id": task["id"], "step": step["id"], "tier": tier,
                       "label": str(pending.get("label", ""))[:120]})

    def _conclude(self, task: dict[str, Any]) -> None:
        if task.get("budget_exceeded"):
            self._finish(task, "budget_exceeded", task["budget_exceeded"])
            return
        statuses = [s["status"] for s in task["steps"]]
        stopped = (task.get("planning") or {}).get("stopped")
        if statuses and all(s == "succeeded" for s in statuses) and stopped:
            # Every executed step worked, but the planner could not finish the request.
            self._finish(task, "partial", stopped)
        elif statuses and all(s == "succeeded" for s in statuses):
            self._finish(task, "completed")
        elif any(s == "succeeded" for s in statuses):
            self._finish(task, "partial", stopped)
        elif any(s == "cancelled" for s in statuses):
            self._finish(task, "cancelled", "cancelled by operator")
        else:
            self._finish(task, "failed", "no step succeeded" + (f"; {stopped}" if stopped else ""))

    async def _run_step(self, task: dict[str, Any], step: dict[str, Any]) -> None:
        state = self.db.control_state()
        if not state["dispatch_enabled"]:
            step.update(status="cancelled", error="emergency stop is active; dispatch fenced")
            task["cancel_requested"] = True
            return
        lease = self.db.get_task_lease(task["id"])
        if lease is None or lease["owner_id"] != self.instance_id or lease["lease_until"] <= time.time():
            step.update(status="interrupted", error="this process no longer owns the task lease")
            return
        target_type = step.get("target_type", "device")
        host_device_id = step.get("host_device_id")
        if target_type == "agent":
            agent = self.db.get_agent(step["agent_id"])
            host = self.db.get_device(agent["host_device_id"]) if agent else None
            if agent is None or agent["status"] != "active" or host is None or host["status"] != "active":
                step.update(status="failed", error="agent or its host device is no longer active")
                return
            policy_name, tags = agent["name"], host["tags"]
            target_id = agent["id"]
            host_device_id = host["id"]
        else:
            dev = self.db.get_device(step["device_id"])
            if dev is None or dev["status"] != "active":
                step.update(status="failed", error="device no longer active")
                return
            policy_name, tags = dev["name"], dev["tags"]
            target_id = dev["id"]
            host_device_id = dev["id"]
        source_taint = task.get("source_taint", "owner")
        if step.get("input_taint") in GRANT_BLOCKING_TAINTS:
            source_taint = step["input_taint"]
        step["source_taint"] = source_taint
        # A step resumed after a restart already used its grant once; do not spend it again.
        decision, grant_id = self._authorize(
            target_type=target_type, target_id=target_id, capability=step["capability"],
            args=step["args"], risk=step["risk"], target_name=policy_name,
            tags=tags, consume_grant=not step.get("grant_id"), source_taint=source_taint)
        step["policy"] = {"effect": decision.effect, "rule": decision.rule, "reason": decision.reason}
        step["grant_id"] = grant_id
        self.db.audit("policy", "decision", {"task_id": task["id"], "step": step["id"],
                                             "target_type": target_type, "target_id": target_id,
                                             "capability": step["capability"], "args": step["args"],
                                             "grant_id": grant_id, **step["policy"]})
        if grant_id:
            self.db.audit("policy", "grant.consumed", {"task_id": task["id"],
                          "step": step["id"], "grant_id": grant_id})
        if decision.effect == "deny":
            step.update(status="denied", error=f"denied by policy rule '{decision.rule}'")
            return
        if decision.effect == "confirm" and not await self._await_approval(
                task, step, target_id, policy_name, decision.reason):
            step.update(status="denied", error=step["error"] or "approval was not granted")
            return
        step["status"] = "running"
        self.db.save_task(task)
        capability = step["capability"]
        timeout = STEP_TIMEOUT_S.get(capability, DEFAULT_STEP_TIMEOUT_S)
        max_attempts = self.max_attempts if capability in IDEMPOTENT_CAPABILITIES else 1
        prior_attempts = len(self.db.list_attempts(task["id"], step["id"]))
        last_error: str | None = None
        final_attempt = prior_attempts
        for attempt_no in range(prior_attempts + 1, prior_attempts + max_attempts + 1):
            final_attempt = attempt_no
            current = self.db.get_task(task["id"])
            if (current and current.get("cancel_requested")) or task["id"] in self._cancel_requested:
                step.update(status="cancelled", error="cancelled by operator")
                return
            reason = self._budget_reason(task, check_attempts=True)
            if reason:
                self._mark_budget_exceeded(task, reason)
                step.update(status="failed", error=reason, attempts=final_attempt - 1)
                return
            task["usage"]["dispatch_attempts"] += 1
            self.db.save_task(task)
            state = self.db.control_state()
            lease = self.db.get_task_lease(task["id"])
            if not state["dispatch_enabled"]:
                step.update(status="cancelled", error="emergency stop activated before dispatch")
                task["cancel_requested"] = True
                return
            if lease is None or lease["owner_id"] != self.instance_id or lease["lease_until"] <= time.time():
                step.update(status="interrupted", error="task lease lost before dispatch")
                return
            elapsed = time.time() - (task.get("execution_started_at") or time.time())
            remaining = max(0.1, task["budget"]["max_duration_s"] - elapsed)
            attempt_timeout = min(timeout, remaining)
            semaphore = self._target_semaphore(f"{target_type}:{target_id}")
            async with semaphore:
                idempotency_key = f"{task['id']}:{step['id']}:{attempt_no}"
                attempt = self.db.create_attempt(
                    task["id"], step["id"], attempt_no, target_type, target_id,
                    idempotency_key, {"capability": capability, "args": step["args"]})
                self.db.start_attempt(attempt["id"])
                context = {"task_id": task["id"], "step_id": step["id"], "attempt": attempt_no,
                           "idempotency_key": idempotency_key,
                           "policy_effect": decision.effect, "policy_rule": decision.rule,
                           "approval_id": step.get("approval_id"), "grant_id": grant_id,
                           "device_id": host_device_id,
                           "stop_generation": state["stop_generation"],
                           "lease_generation": lease["generation"]}
                if target_type == "agent":
                    try:
                        result = await self.hub.dispatch_agent(
                            target_id, capability, step["args"], attempt_timeout, context)
                    except asyncio.CancelledError:
                        try:
                            await self.hub.cancel_target(target_type, target_id)
                        except Exception:
                            pass
                        self.db.finish_attempt(attempt["id"], "interrupted",
                                               {"error": "cancelled by operator"})
                        raise
                else:
                    try:
                        result = await self.hub.dispatch(
                            target_id, capability, step["args"], attempt_timeout, context)
                    except asyncio.CancelledError:
                        try:
                            await self.hub.cancel_target(target_type, target_id)
                        except Exception:
                            pass
                        self.db.finish_attempt(attempt["id"], "interrupted",
                                               {"error": "cancelled by operator"})
                        raise
            if result.get("ok"):
                reason = self._budget_reason(task)
                if reason:
                    self._mark_budget_exceeded(task, reason)
                    self.db.finish_attempt(attempt["id"], "budget_exceeded", {"error": reason})
                    step.update(status="failed", error=reason, attempts=attempt_no)
                    return
                result_bytes = len(json.dumps(result.get("output"), default=str).encode())
                if task["usage"]["result_bytes"] + result_bytes > task["budget"]["max_result_bytes"]:
                    reason = (f"task exceeded its {task['budget']['max_result_bytes']} "
                              "result-byte budget")
                    self._mark_budget_exceeded(task, reason)
                    self.db.finish_attempt(attempt["id"], "budget_exceeded", {"error": reason})
                    step.update(status="failed", error=reason, attempts=attempt_no)
                    return
                task["usage"]["result_bytes"] += result_bytes
                self.db.finish_attempt(attempt["id"], "succeeded", result)
                step.update(status="succeeded", result=result.get("output"), attempts=attempt_no)
                return
            last_error = str(result.get("error"))
            self.db.finish_attempt(attempt["id"], "failed", result)
            reason = self._budget_reason(task)
            if reason:
                self._mark_budget_exceeded(task, reason)
                step.update(status="failed", error=reason, attempts=attempt_no)
                return
            transient = any(m in last_error.lower() for m in TRANSIENT_ERROR_MARKERS)
            if attempt_no < max_attempts and capability in IDEMPOTENT_CAPABILITIES and transient:
                self.db.audit("orchestrator", "step.retry",
                              {"task_id": task["id"], "step": step["id"], "attempt": attempt_no,
                               "error": last_error})
                await asyncio.sleep(0.25 * attempt_no)
                continue
            break
        step.update(status="failed", error=last_error, attempts=final_attempt)

    async def _await_approval(self, task: dict[str, Any], step: dict[str, Any],
                              target_id: str, target_name: str, reason: str) -> bool:
        aid = step.get("approval_id")
        approval = self.db.get_approval(aid) if aid else None
        if approval and approval["status"] == "approved":
            task["status"] = "running"
            return True
        if approval and approval["status"] == "denied":
            step["error"] = "approval was denied"
            task["status"] = "running"
            return False
        if not approval or approval["status"] != "pending":
            existing = self.db.get_pending_approval(task["id"], step["id"])
            if existing:
                aid = existing["id"]
            else:
                verdict = assess_step(
                    capability=step["capability"],
                    args=step["args"],
                    declared_risk=step["risk"],
                    target_name=target_name,
                    target_type=step.get("target_type", "device"),
                    source_taint=str(task.get("source_taint", "owner")),
                )
                display_reason = verdict.format_reason(reason)
                aid = self.db.add_approval(task["id"], step["id"], target_id, step["capability"],
                                           step["args"], verdict.tier, display_reason)
                self.db.audit("orchestrator", "approval.requested",
                              {"approval_id": aid, "task_id": task["id"],
                               "risk_tier": verdict.tier,
                               "risk_score": verdict.score,
                               "principles": list(verdict.principles)})
        step.update(status="awaiting_approval", approval_id=aid)
        assert isinstance(aid, str)
        task["status"] = "awaiting_approval"
        self.db.save_task(task)
        # The deadline is anchored to when the approval was requested, so a restart
        # cannot silently extend how long a pending approval stays valid.
        requested = (self.db.get_approval(aid) or {}).get("created_at") or time.time()
        deadline = asyncio.get_running_loop().time() + max(
            0.0, requested + self.approval_timeout_s - time.time())
        try:
            while True:
                current = self.db.get_task(task["id"])
                if ((current and current.get("cancel_requested"))
                        or task["id"] in self._cancel_requested):
                    step["error"] = "cancelled by operator"
                    return False
                approval = self.db.get_approval(aid)
                status = approval["status"] if approval else "expired"
                if status == "approved":
                    return True
                if status == "denied":
                    step["error"] = "approval was denied"
                    return False
                if status == "expired":
                    step["error"] = "approval expired"
                    return False
                if asyncio.get_running_loop().time() >= deadline:
                    self.db.expire_approval(aid)
                    self.db.audit("orchestrator", "approval.expired", {"approval_id": aid})
                    step["error"] = "approval timed out"
                    return False
                # Polling makes decisions durable across processes and restarts.
                await asyncio.sleep(0.2)
        finally:
            task["status"] = "running"
