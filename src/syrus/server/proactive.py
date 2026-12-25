"""Bounded proactive triggers: event-driven runbooks under policy, cooldowns and emergency stop."""
from __future__ import annotations

import fnmatch
import threading
import time
import uuid
from typing import Any

from .db import Database
from .goals import GoalEngine
from .orchestrator import Orchestrator
from .world import EventBus


class ProactiveError(ValueError):
    pass


class ProactiveEngine:
    def __init__(
        self,
        db: Database,
        orch: Orchestrator,
        bus: EventBus,
        goals: GoalEngine | None = None,
    ):
        self.db = db
        self.orch = orch
        self.bus = bus
        self.goals = goals
        self._lock = threading.RLock()
        self._unsubscribe = self.bus.subscribe("*", self._on_event)

    def close(self) -> None:
        self._unsubscribe()

    def create_trigger(
        self,
        name: str,
        event_type: str,
        intent_template: str,
        *,
        subject_pattern: str = "*",
        cooldown_s: int = 60,
        max_fires: int | None = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise ProactiveError("trigger name must be 1..80 characters")
        if not event_type or len(event_type) > 128:
            raise ProactiveError("event_type is required")
        if not intent_template or len(intent_template) > 500:
            raise ProactiveError("intent_template must be 1..500 characters")
        if cooldown_s < 1:
            raise ProactiveError("cooldown_s must be >= 1")
        if max_fires is not None and max_fires < 1:
            raise ProactiveError("max_fires must be >= 1")

        trig = {
            "id": "trig_" + uuid.uuid4().hex[:12],
            "name": name,
            "event_type": event_type,
            "subject_pattern": subject_pattern or "*",
            "intent_template": intent_template,
            "cooldown_s": int(cooldown_s),
            "max_fires": int(max_fires) if max_fires is not None else None,
            "fires": 0,
            "enabled": bool(enabled),
            "last_fired_at": None,
            "created_at": time.time(),
        }
        self.db.save_trigger(trig)
        self.db.audit("user", "proactive.trigger_created", {"trigger_id": trig["id"], "name": name})
        return trig

    def _render_intent(self, template: str, event: dict[str, Any]) -> str:
        return (
            template
            .replace("{subject}", str(event.get("subject", "")))
            .replace("{type}", str(event.get("type", "")))
        )

    def _evaluate(self, trig: dict[str, Any], event: dict[str, Any], now: float) -> tuple[bool, str]:
        if not trig["enabled"]:
            return False, "trigger disabled"
        if self.goals is not None and self.goals.emergency_stop:
            return False, "emergency stop is active"
        if trig["event_type"] != "*" and trig["event_type"] != event.get("type"):
            return False, "event_type mismatch"
        if not fnmatch.fnmatch(str(event.get("subject", "")), trig["subject_pattern"]):
            return False, "subject_pattern mismatch"
        if trig["max_fires"] is not None and trig["fires"] >= trig["max_fires"]:
            return False, "max_fires reached"
        if trig["last_fired_at"] is not None and (now - trig["last_fired_at"]) < trig["cooldown_s"]:
            return False, "cooldown active"
        return True, "matched"

    def dry_run(self, trigger_id: str, event: dict[str, Any]) -> dict[str, Any]:
        trig = self.db.get_trigger(trigger_id)
        if trig is None:
            raise ProactiveError(f"unknown trigger '{trigger_id}'")
        now = time.time()
        ok, reason = self._evaluate(trig, event, now)
        intent = self._render_intent(trig["intent_template"], event) if ok else None
        return {
            "trigger_id": trigger_id,
            "would_fire": ok,
            "reason": reason,
            "rendered_intent": intent,
            "policy_note": "intent will be routed through Orchestrator + PolicyEngine (never auto-granted)",
        }

    def _on_event(self, event: dict[str, Any]) -> None:
        now = time.time()
        with self._lock:
            for trig in self.db.list_triggers(enabled_only=True):
                ok, _ = self._evaluate(trig, event, now)
                if not ok:
                    continue
                intent = self._render_intent(trig["intent_template"], event)
                trig["fires"] += 1
                trig["last_fired_at"] = now
                self.db.save_trigger(trig)
                task = self.orch.submit_intent(intent)
                self.db.audit("proactive", "proactive.triggered", {
                    "trigger_id": trig["id"], "event_id": event.get("id"),
                    "task_id": task["id"], "fires": trig["fires"],
                })
