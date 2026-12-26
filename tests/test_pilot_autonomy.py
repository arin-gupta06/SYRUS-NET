"""Autonomous pilot through the real orchestrator, policy and host adapter."""
from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from syrus.agent.host import HostAdapter, HostError
from syrus.server.db import Database
from syrus.server.fastpath import match_fastpath
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine
from syrus.server.voice import format_approval_prompt

from conftest import FakePlanner

POLICY = PolicyEngine({"default": "deny", "rules": [
    {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
    {"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"}]})

PENDING = {"id": "pa_1", "label": 'click "Post"', "tier": "confirm",
           "prompt": "I'm about to click “Post” in Home / X. Should I?",
           "command": {"verb": "click", "text": "Post"}, "target": "Post", "window": "Home / X"}


class PilotHub:
    """Dispatches into a real HostAdapter whose pilot runner is scripted."""

    def __init__(self, outcomes: list[dict[str, Any]]):
        self.outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []
        self.host = HostAdapter([], {}, pilot_runner=self._runner)

    def _runner(self, **kw: Any) -> dict[str, Any]:
        self.calls.append(kw)
        return self.outcomes.pop(0)

    def is_online(self, device_id: str) -> bool:
        return True

    def is_agent_online(self, agent_id: str) -> bool:
        return True

    async def dispatch(self, device_id, capability, args, timeout=30.0, context=None):
        self.calls.append({"capability": capability, "context": context})
        try:
            return {"ok": True, "output": self.host.execute(capability, args)}
        except HostError as exc:
            return {"ok": False, "error": str(exc)}


def _device(db: Database, hub: PilotHub):
    return db.add_device("laptop", "Windows", "A" * 43 + "=", [], hub.host.capabilities())


async def _wait(db, task_id, status=None, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        t = db.get_task(task_id)
        if t and (t["finished_at"] or (status and t["status"] == status)):
            return t
        await asyncio.sleep(0.01)
    raise AssertionError(db.get_task(task_id))


def _out(status, summary="", pending=None):
    return {"status": status, "summary": summary, "actions": [], "said": [], "pending": pending,
            "history": ['open "x.com" -> opened', 'type "hello" -> typed']}


@pytest.mark.asyncio
async def test_everyday_pilot_task_runs_with_no_approval(data_dir):
    db = Database(data_dir / "p1.db")
    hub = PilotHub([_out("done", "Playing lo-fi on YouTube.")])
    _device(db, hub)
    orch = Orchestrator(db, hub, POLICY, FakePlanner())
    task = orch.submit_direct("laptop", "pilot.task", {"request": "open youtube and play lofi"})
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert db.list_approvals("pending") == [] and done["steps"][0]["approval_id"] is None
    assert hub.calls[0]["capability"] == "pilot.task"


@pytest.mark.asyncio
async def test_risky_step_pauses_for_a_yes_then_the_device_continues(data_dir):
    db = Database(data_dir / "p2.db")
    hub = PilotHub([_out("needs_approval", PENDING["prompt"], PENDING), _out("done", "Posted.")])
    _device(db, hub)
    orch = Orchestrator(db, hub, POLICY, FakePlanner(), approval_timeout_s=5)
    task = orch.submit_direct("laptop", "pilot.task", {"request": "post hello on x"})
    waiting = await _wait(db, task["id"], "awaiting_approval")
    step = waiting["steps"][1]
    assert step["capability"] == "pilot.approved" and step["input_taint"] == "tool_output"
    approval = db.get_approval(step["approval_id"])
    assert format_approval_prompt(approval).startswith("I'm about to click “Post”")
    assert not [c for c in hub.calls if c.get("approved")]              # nothing ran yet
    orch.decide(step["approval_id"], True)
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    cont = [c for c in hub.calls if c.get("approved")]
    assert cont[0]["approved"]["target"] == "Post" and cont[0]["history"][-1] == 'type "hello" -> typed'
    dispatched = [c for c in hub.calls if c.get("capability") == "pilot.approved"][0]
    assert dispatched["context"]["approval_id"] == step["approval_id"]


@pytest.mark.asyncio
async def test_denied_risky_step_never_runs(data_dir):
    db = Database(data_dir / "p3.db")
    hub = PilotHub([_out("needs_approval", "x", PENDING)])
    _device(db, hub)
    orch = Orchestrator(db, hub, POLICY, FakePlanner(), approval_timeout_s=5)
    task = orch.submit_direct("laptop", "pilot.task", {"request": "post hello"})
    waiting = await _wait(db, task["id"], "awaiting_approval")
    orch.decide(waiting["steps"][1]["approval_id"], False)
    done = await _wait(db, task["id"])
    assert done["steps"][1]["status"] == "denied"
    assert not [c for c in hub.calls if c.get("approved")]


@pytest.mark.asyncio
async def test_payment_tier_uses_the_high_risk_capability(data_dir):
    db = Database(data_dir / "p4.db")
    strong = {**PENDING, "tier": "strong", "target": "Pay now", "label": 'click "Pay now"'}
    hub = PilotHub([_out("needs_approval", "x", strong)])
    _device(db, hub)
    orch = Orchestrator(db, hub, POLICY, FakePlanner(), approval_timeout_s=5)
    task = orch.submit_direct("laptop", "pilot.task", {"request": "buy it"})
    waiting = await _wait(db, task["id"], "awaiting_approval")
    assert waiting["steps"][1]["capability"] == "pilot.approved_strong"
    assert waiting["steps"][1]["risk"] == "high"


@pytest.mark.asyncio
async def test_refused_pilot_run_fails_the_step(data_dir):
    db = Database(data_dir / "p5.db")
    hub = PilotHub([_out("refused", "I won't operate this window.")])
    _device(db, hub)
    orch = Orchestrator(db, hub, POLICY, FakePlanner())
    done = await _wait(db, orch.submit_direct("laptop", "pilot.task", {"request": "open my bank"})["id"])
    assert done["status"] == "failed" and "won't operate" in done["steps"][0]["error"]


def test_device_refuses_a_continuation_whose_tier_does_not_match():
    host = HostAdapter([], {}, pilot_runner=lambda **kw: {"status": "done"})
    with pytest.raises(HostError, match="tier"):
        host.execute("pilot.approved", {"request": "pay", "approved": {**PENDING, "tier": "strong"}})
    with pytest.raises(HostError, match="tier"):
        host.execute("pilot.approved_strong", {"request": "post", "approved": PENDING})
    assert host.execute("pilot.approved", {"request": "post", "approved": PENDING}) == {"status": "done"}


@pytest.mark.asyncio
async def test_planner_cannot_propose_an_approved_continuation(data_dir):
    db = Database(data_dir / "p6.db")
    hub = PilotHub([])
    _device(db, hub)
    orch = Orchestrator(db, hub, POLICY, FakePlanner())
    steps, errors = orch.validate_plan({"clarification": None, "steps": [{
        "id": "s1", "device": "laptop", "agent": None, "capability": "pilot.approved",
        "args": {"request": "x", "approved": {**PENDING, "tier": "strong"}},
        "depends_on": [], "purpose": "sneak"}]})
    assert steps == [] and "cannot be planned" in errors[0]


def test_fastpath_routes_screen_requests_to_the_pilot():
    reg = {"devices": [{"name": "laptop", "online": True, "capabilities": [
        {"name": "pilot.task"}, {"name": "system.media"}, {"name": "system.info"}]}]}
    for text in ("open youtube and play lofi", "Pilot: add 12 and 30 in calculator",
                 "type hello in notepad", "go to github.com", "search on youtube for cats"):
        plan = match_fastpath(text, reg)
        assert plan and plan["steps"][0]["capability"] == "pilot.task", text
    assert match_fastpath("Pilot mode: check my mail", reg)["steps"][0]["args"]["request"] == "check my mail"
    assert match_fastpath("pause the music", reg)["steps"][0]["capability"] == "system.media"
    assert match_fastpath("how much ram do I have", reg)["steps"][0]["capability"] == "system.info"
