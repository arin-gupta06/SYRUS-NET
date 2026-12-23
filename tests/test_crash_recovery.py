"""Day 2: crash-safe job state, signed reconciliation and duplicate-execution protection."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from syrus.agent.host import HostError
from syrus.agent.replay import ReplayStore
from syrus.agent.runtime import Agent
from syrus.common import crypto
from syrus.server.db import Database
from syrus.server.hub import Connection, Hub
from syrus.server.orchestrator import Orchestrator

from conftest import FakePlanner
from test_durability import ScriptedHub, _device, _manual_task, _policy, _wait


# ------------------------------------------------------------------ helpers
def _make_agent(tmp_path: Path, db: Database, control) -> tuple[Agent, dict[str, Any]]:
    d = tmp_path / "agent"
    d.mkdir()
    key = crypto.generate_identity()
    device = db.add_device("laptop", "test", crypto.public_b64(key), [], [
        {"name": "system.info", "meta": {}}, {"name": "exec.run", "meta": {"commands": ["hostname"]}}])
    crypto.save_private_key(key, d / "agent_ed25519.pem")
    cfg = {"server": "https://localhost:8443", "device_id": device["id"], "name": "laptop",
           "control_public_key": crypto.public_b64(control), "roots": [],
           "commands": {"hostname": ["hostname"]}}
    (d / "agent.json").write_text(json.dumps(cfg))
    return Agent(d), device


def _signed_job(control, device_id: str, job_id: str, capability: str = "system.info",
                args: dict[str, Any] | None = None) -> dict[str, Any]:
    now = time.time()
    job = {"job_id": job_id, "target_type": "device", "target_id": device_id,
           "device_id": device_id, "capability": capability, "args": args or {},
           "issued_at": now, "expires_at": now + 120}
    job["authorization"] = {"purpose": "syrus-execution-grant", "job_id": job_id,
                            "device_id": device_id, "capability": capability, "args": args or {},
                            "expires_at": job["expires_at"], "policy_effect": "allow",
                            "approval_id": None}
    return {"job": job, "sig": crypto.sign(control, job)}


class LoopbackWS:
    """Delivers hub messages straight to an in-process Agent and its replies back."""

    def __init__(self, hub: Hub, agent: Agent, device: dict[str, Any],
                 tamper: Callable[[dict[str, Any]], dict[str, Any]] | None = None):
        self.hub, self.agent, self.device, self.tamper = hub, agent, device, tamper
        self.conn: Connection | None = None
        self.sent: list[dict[str, Any]] = []

    async def send_json(self, msg: dict[str, Any]) -> None:
        self.sent.append(msg)
        if msg["type"] != "job_status_request":
            return
        reply = self.agent.job_status(msg["job_id"], msg["nonce"])
        if self.tamper:
            reply = self.tamper(reply)
        asyncio.get_running_loop().call_soon(
            self.hub._handle_job_status, self.conn, self.device["id"], self.device["public_key"], reply)


def _connect(hub: Hub, ws: LoopbackWS) -> None:
    conn = Connection(ws, ws.device["id"])  # type: ignore[arg-type]
    ws.conn = conn
    hub.conns[ws.device["id"]] = conn


def _record(db: Database, msg: dict[str, Any], idem: str | None = None) -> None:
    db.record_job(msg["job"], msg["sig"], idem, None, None)


@pytest.fixture
def world(tmp_path):
    db = Database(tmp_path / "recovery.db")
    control = crypto.generate_identity()
    agent, device = _make_agent(tmp_path, db, control)
    hub = Hub(db, control)
    return db, control, agent, device, hub


# ----------------------------------------------------- agent journal + hub
@pytest.mark.asyncio
async def test_result_survives_lost_session_and_is_reconciled_without_rerun(world):
    db, control, agent, device, hub = world
    msg = _signed_job(control, device["id"], "job_lost1")
    _record(db, msg)
    job = agent._check_job(msg)
    body, _ = await agent._run_job(job)          # ran, but the session died before sending
    assert body["ok"] is True
    ws = LoopbackWS(hub, agent, device)
    _connect(hub, ws)
    outcome = await hub.reconcile_job("job_lost1", timeout=5)
    assert outcome["state"] == "done"
    assert outcome["result"]["ok"] is True
    assert outcome["result"]["output"] == body["output"]
    assert db.get_job("job_lost1")["status"] == "succeeded"
    assert not any(m["type"] == "job" for m in ws.sent)   # nothing was re-dispatched


@pytest.mark.asyncio
async def test_never_received_job_is_tombstoned_and_can_never_run_later(world):
    db, control, agent, device, hub = world
    msg = _signed_job(control, device["id"], "job_never1")
    _record(db, msg)
    _connect(hub, LoopbackWS(hub, agent, device))
    outcome = await hub.reconcile_job("job_never1", timeout=5)
    assert outcome == {"state": "not_received"}
    assert db.get_job("job_never1")["status"] == "not_received"
    # If the original job message ever turned up now, the agent must refuse it.
    with pytest.raises(HostError, match="replay"):
        agent._check_job(msg)
    with pytest.raises(HostError, match="replay"):
        Agent(agent.dir)._check_job(msg)        # also after an agent restart


@pytest.mark.asyncio
async def test_job_accepted_before_agent_crash_is_reported_interrupted(world):
    db, control, agent, device, hub = world
    msg = _signed_job(control, device["id"], "job_crash1")
    _record(db, msg)
    agent._check_job(msg)                       # accepted, then the agent process died
    restarted = Agent(agent.dir)
    _connect(hub, LoopbackWS(hub, restarted, device))
    outcome = await hub.reconcile_job("job_crash1", timeout=5)
    assert outcome == {"state": "interrupted"}
    assert db.get_job("job_crash1")["status"] == "unknown"


@pytest.mark.asyncio
async def test_running_job_is_polled_until_it_finishes(world):
    db, control, agent, device, hub = world
    msg = _signed_job(control, device["id"], "job_slow1")
    _record(db, msg)
    job = agent._check_job(msg)
    agent._running.add(job["job_id"])
    _connect(hub, LoopbackWS(hub, agent, device))

    async def finish_later():
        await asyncio.sleep(1.5)
        agent._running.discard(job["job_id"])
        body = {"job_id": job["job_id"], "device_id": device["id"], "ok": True,
                "output": {"late": True}, "error": None}
        agent.replay.record_result(job["job_id"], body, crypto.sign(agent.key, body))

    finisher = asyncio.create_task(finish_later())
    outcome = await hub.reconcile_job("job_slow1", timeout=10)
    await finisher
    assert outcome["state"] == "done"
    assert outcome["result"]["output"] == {"late": True}


def _forge_status(reply: dict[str, Any]) -> dict[str, Any]:
    return {**reply, "state": "not_received", "sig": crypto.sign(crypto.generate_identity(), {})}


def _tamper_output(reply: dict[str, Any]) -> dict[str, Any]:
    if reply.get("result"):
        reply = {**reply, "result": {**reply["result"], "output": {"forged": True}}}
    return reply


def _wrong_nonce(reply: dict[str, Any]) -> dict[str, Any]:
    return {**reply, "nonce": "not-the-nonce-we-sent"}


@pytest.mark.asyncio
@pytest.mark.parametrize("tamper,expected", [
    (_forge_status, "invalid"), (_tamper_output, "invalid"), (_wrong_nonce, "timeout")])
async def test_forged_or_unbound_status_replies_are_rejected(world, tamper, expected):
    db, control, agent, device, hub = world
    msg = _signed_job(control, device["id"], "job_forge1")
    _record(db, msg)
    job = agent._check_job(msg)
    await agent._run_job(job)
    _connect(hub, LoopbackWS(hub, agent, device, tamper=tamper))
    outcome = await hub.reconcile_job("job_forge1", timeout=1.5)
    assert outcome["state"] == expected
    assert db.get_job("job_forge1")["status"] == "unknown"


def test_signed_job_is_written_ahead_and_redacted(tmp_path):
    db = Database(tmp_path / "jobs.db")
    now = time.time()
    job = {"job_id": "job_w1", "target_type": "device", "target_id": "dev_1",
           "capability": "exec.run", "args": {"token": "ghp_" + "a" * 36},
           "issued_at": now, "expires_at": now + 60}
    db.record_job(job, "sig==", "tsk:s1:1", "tsk", "s1")
    stored = db.get_job_for_attempt("tsk:s1:1")
    assert stored["status"] == "dispatched"
    assert stored["job_hash"] == crypto.sha256_hex(crypto.canonical(job))
    assert "ghp_" not in json.dumps(stored["job"])
    assert db.finish_job("job_w1", "succeeded", {"ok": True}) is True
    assert db.finish_job("job_w1", "failed", {"ok": False}) is False   # outcome recorded once
    assert db.get_job("job_w1")["status"] == "succeeded"


def test_journal_refuses_not_received_after_evicting_history(tmp_path, monkeypatch):
    from syrus.agent import replay as replay_mod
    monkeypatch.setattr(replay_mod, "MAX_RECORDS", 3)
    store = ReplayStore(tmp_path / "replay.json")
    for i in range(5):
        assert store.check_and_add(f"job_{i}", time.time() + 100)
    # job_0 was evicted; the store must not claim it was never received.
    assert store.tombstone("job_0") is False
    assert ReplayStore(tmp_path / "replay.json").tombstone("job_0") is False  # persisted


@pytest.mark.asyncio
async def test_not_received_for_an_old_job_is_not_trusted(world):
    db, control, agent, device, hub = world
    msg = _signed_job(control, device["id"], "job_old1")
    msg["job"]["issued_at"] = time.time() - 13 * 3600
    _record(db, msg)
    _connect(hub, LoopbackWS(hub, agent, device))
    outcome = await hub.reconcile_job("job_old1", timeout=5)
    assert outcome == {"state": "stale"}
    assert db.get_job("job_old1")["status"] == "unknown"


def test_legacy_replay_file_still_blocks_replays(tmp_path):
    path = tmp_path / "replay.json"
    path.write_text(json.dumps({"job_old": time.time() + 100}))
    store = ReplayStore(path)
    assert store.check_and_add("job_old", time.time() + 100) is False
    assert store.tombstone("job_old") is False       # cannot be reported "not received"
    assert store.check_and_add("job_new", time.time() + 100) is True


# ---------------------------------------------------------- orchestrator
class ReconcilingHub(ScriptedHub):
    def __init__(self, outcome: dict[str, Any], **kw):
        super().__init__(**kw)
        self.outcome = outcome
        self.reconciled: list[str] = []

    async def reconcile_job(self, job_id: str, timeout: float = 90.0) -> dict[str, Any]:
        self.reconciled.append(job_id)
        return self.outcome


def _in_flight_write(db: Database, device_id: str, *, with_job: bool = True,
                     attempt_status: str = "running") -> str:
    task = _manual_task(db, "exec.run", "running", "running", risk="high", task_id="tsk_w",
                        device_id=device_id)
    aid = db.add_approval("tsk_w", "s1", device_id, "exec.run", {}, "high", "test")
    db.decide_approval(aid, "approved")
    task["steps"][0]["approval_id"] = aid
    db.save_task(task)
    attempt = db.create_attempt("tsk_w", "s1", 1, "device", device_id, "tsk_w:s1:1",
                                {"capability": "exec.run", "args": {}})
    db.start_attempt(attempt["id"])
    if attempt_status != "running":
        db.finish_attempt(attempt["id"], attempt_status, {"ok": True, "output": {"adopted": 1}})
    if with_job:
        now = time.time()
        db.record_job({"job_id": "job_w", "target_type": "device", "target_id": device_id,
                       "capability": "exec.run", "args": {}, "issued_at": now,
                       "expires_at": now + 60}, "sig", "tsk_w:s1:1", "tsk_w", "s1")
    return aid


@pytest.mark.asyncio
async def test_recovered_step_adopts_signed_device_result_without_rerun(data_dir):
    db = Database(data_dir / "r1.db")
    device = _device(db)
    _in_flight_write(db, device["id"])
    hub = ReconcilingHub({"state": "done", "result": {"ok": True, "output": {"stdout": "x"}}})
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    assert await orch.recover() == ["tsk_w"]
    done = await _wait(db, "tsk_w")
    assert done["status"] == "completed"
    assert done["steps"][0]["result"] == {"stdout": "x"}
    assert hub.reconciled == ["job_w"] and hub.calls == []
    assert [a["status"] for a in db.list_attempts(task_id="tsk_w")] == ["succeeded"]


@pytest.mark.asyncio
async def test_never_received_step_runs_once_with_its_original_approval(data_dir):
    db = Database(data_dir / "r2.db")
    device = _device(db)
    approval_id = _in_flight_write(db, device["id"])
    hub = ReconcilingHub({"state": "not_received"})
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    await orch.recover()
    done = await _wait(db, "tsk_w")
    assert done["status"] == "completed"
    assert len(hub.calls) == 1
    assert hub.calls[0]["context"]["approval_id"] == approval_id
    assert len(db.list_approvals_for_task("tsk_w")) == 1          # no second approval needed
    assert [a["status"] for a in db.list_attempts(task_id="tsk_w")] == ["interrupted", "succeeded"]


@pytest.mark.asyncio
async def test_unconfirmable_outcome_is_unknown_and_never_rerun(data_dir):
    db = Database(data_dir / "r3.db")
    device = _device(db)
    _in_flight_write(db, device["id"])
    hub = ReconcilingHub({"state": "interrupted"})
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    await orch.recover()
    done = await _wait(db, "tsk_w")
    assert done["steps"][0]["status"] == "unknown"
    assert hub.calls == []
    assert db.list_attempts(task_id="tsk_w")[0]["status"] == "unknown"


@pytest.mark.asyncio
async def test_job_never_written_ahead_is_rerun_without_asking_device(data_dir):
    db = Database(data_dir / "r4.db")
    device = _device(db)
    _in_flight_write(db, device["id"], with_job=False)
    hub = ReconcilingHub({"state": "done", "result": {"ok": True}})
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    await orch.recover()
    done = await _wait(db, "tsk_w")
    assert done["status"] == "completed"
    assert hub.reconciled == [] and len(hub.calls) == 1


@pytest.mark.asyncio
async def test_finished_attempt_with_stale_step_is_adopted(data_dir):
    db = Database(data_dir / "r5.db")
    device = _device(db)
    _in_flight_write(db, device["id"], attempt_status="succeeded")
    hub = ReconcilingHub({"state": "interrupted"})
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    await orch.recover()
    done = await _wait(db, "tsk_w")
    assert done["status"] == "completed"
    assert done["steps"][0]["result"] == {"adopted": 1}
    assert hub.calls == [] and hub.reconciled == []


@pytest.mark.asyncio
async def test_restart_does_not_extend_a_pending_approval(data_dir):
    db = Database(data_dir / "r6.db")
    _device(db)
    orch1 = Orchestrator(db, ScriptedHub(), _policy(), FakePlanner(), approval_timeout_s=30)
    task = orch1.submit_direct("laptop", "exec.run", {"command_id": "hostname"})
    waiting = await _wait(db, task["id"], "awaiting_approval")
    await orch1.shutdown()
    approval_id = waiting["steps"][0]["approval_id"]
    db._exec("UPDATE approvals SET created_at=? WHERE id=?", (time.time() - 60, approval_id))

    hub2 = ScriptedHub()
    orch2 = Orchestrator(db, hub2, _policy(), FakePlanner(), approval_timeout_s=30)
    await orch2.recover()
    done = await _wait(db, task["id"])
    assert done["steps"][0]["status"] == "denied"
    assert "timed out" in done["steps"][0]["error"]
    assert db.get_approval(approval_id)["status"] == "expired"
    assert hub2.calls == []
