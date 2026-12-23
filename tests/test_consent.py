from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.server.app import create_app
from syrus.server.consent import ConstraintError, constraints_match, select_grant, validate_constraints
from syrus.server.db import Database
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine

from conftest import FakeHub, FakePlanner


def _policy(default: str = "deny") -> PolicyEngine:
    return PolicyEngine({"default": default, "rules": [
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
        {"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"},
    ]})


def _device(db: Database, name="laptop"):
    return db.add_device(name, "test", "A" * 43 + "=", [], [
        {"name": "system.info", "meta": {}},
        {"name": "fs.read", "meta": {"roots": ["C:\\tmp"]}},
        {"name": "exec.run", "meta": {"commands": ["hostname"]}},
    ])


async def _wait(db: Database, task_id: str, status: str | None = None, timeout=3.0):
    import asyncio
    end = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < end:
        task = db.get_task(task_id)
        if task and (task["finished_at"] or (status and task["status"] == status)):
            return task
        await asyncio.sleep(0.01)
    raise AssertionError(f"task did not reach {status or 'completion'}: {db.get_task(task_id)}")


def test_constraint_validation_and_matching():
    with pytest.raises(ConstraintError):
        validate_constraints({"unknown_key": 1})
    with pytest.raises(ConstraintError):
        validate_constraints({"max_args_bytes": True})
    constraints = {"path_prefix": "D:/Shared", "args_equal": {"max_bytes": 100},
                   "max_args_bytes": 1024}
    assert constraints_match(constraints, {"path": "D:/Shared/a.txt", "max_bytes": 100})
    assert not constraints_match(constraints, {"path": "D:/Shared/../Private/a", "max_bytes": 100})
    assert not constraints_match(constraints, {"path": "D:/Shared/a.txt", "max_bytes": 200})
    assert constraints_match({"tool": "system_get_telemetry"}, {"tool": "system_get_telemetry"})
    assert not constraints_match({"tool": "system_get_telemetry"}, {"tool": "system_execute_shell"})


def test_select_grant_excludes_high_risk_and_wrong_subject():
    grants = [{"id": "g1", "subject_type": "device", "subject_id": "dev_1",
               "capability": "fs.read", "constraints": {}}]
    assert select_grant(grants, subject_type="device", subject_id="dev_1",
                        capability="fs.read", args={}, risk="medium") is not None
    assert select_grant(grants, subject_type="device", subject_id="dev_1",
                        capability="fs.read", args={}, risk="high") is None
    assert select_grant(grants, subject_type="device", subject_id="dev_2",
                        capability="fs.read", args={}, risk="medium") is None


@pytest.mark.asyncio
async def test_grant_auto_authorizes_medium_risk_without_consuming_on_dry_run(data_dir):
    db = Database(data_dir / "grant.db")
    device = _device(db)
    grant = db.create_consent_grant(
        "device", device["id"], "fs.read", {"path_prefix": "C:/tmp"}, "read reports",
        "test", time.time() + 3600, max_uses=1)
    hub = FakeHub()
    orch = Orchestrator(db, hub, _policy(), FakePlanner())

    preview = orch.dry_run_target("device", "laptop", "fs.read", {"path": "C:/tmp/a.txt"})
    assert preview["valid"] is True
    assert preview["requires_approval"] is False
    assert preview["would_use_grant"] is True
    assert preview["steps"][0]["grant_id"] == grant["id"]
    assert hub.calls == []
    assert db.get_consent_grant(grant["id"])["uses"] == 0

    task = orch.submit_direct("laptop", "fs.read", {"path": "C:/tmp/a.txt"})
    done = await _wait(db, task["id"])
    assert done["status"] == "completed"
    assert hub.calls[0]["context"]["policy_effect"] == "grant"
    assert hub.calls[0]["context"]["grant_id"] == grant["id"]
    assert db.get_consent_grant(grant["id"])["uses"] == 1

    # max_uses is exhausted: the next call needs fresh approval and does not run.
    task2 = orch.submit_direct("laptop", "fs.read", {"path": "C:/tmp/a.txt"})
    waiting = await _wait(db, task2["id"], "awaiting_approval")
    assert waiting["steps"][0]["status"] == "awaiting_approval"
    assert len(hub.calls) == 1


@pytest.mark.asyncio
async def test_grant_cannot_override_deny(data_dir):
    db = Database(data_dir / "deny.db")
    device = _device(db)
    db.create_consent_grant("device", device["id"], "fs.read", {}, "test", "test",
                            time.time() + 3600, None)
    hub = FakeHub()
    orch = Orchestrator(db, hub, PolicyEngine({"default": "deny", "rules": []}), FakePlanner())
    preview = orch.dry_run_target("device", "laptop", "fs.read", {"path": "C:/tmp/a.txt"})
    assert preview["requires_approval"] is False
    assert preview["would_use_grant"] is False
    assert preview["steps"][0]["policy"]["effect"] == "deny"
    task = orch.submit_direct("laptop", "fs.read", {"path": "C:/tmp/a.txt"})
    done = await _wait(db, task["id"])
    assert done["status"] == "failed"
    assert hub.calls == []


@pytest.mark.asyncio
async def test_high_risk_grant_never_replaces_approval(data_dir):
    db = Database(data_dir / "high.db")
    device = _device(db)
    db.create_consent_grant("device", device["id"], "exec.run", {"command_id": "hostname"},
                            "test", "test", time.time() + 3600, None)
    hub = FakeHub()
    orch = Orchestrator(db, hub, _policy(), FakePlanner())
    preview = orch.dry_run_target("device", "laptop", "exec.run", {"command_id": "hostname"})
    assert preview["requires_approval"] is True
    assert preview["would_use_grant"] is False
    task = orch.submit_direct("laptop", "exec.run", {"command_id": "hostname"})
    await _wait(db, task["id"], "awaiting_approval")
    assert hub.calls == []


def test_grant_api_crud_and_high_risk_rejection(data_dir):
    app = create_app(data_dir, planner=FakePlanner())
    token = (data_dir / "admin_token").read_text().strip()
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(app, base_url="https://testserver") as client:
        key = __import__("syrus.common.crypto", fromlist=["crypto"]).generate_identity()
        device = app.state.db.add_device("laptop", "test", "A" * 43 + "=", [], [
            {"name": "fs.read", "meta": {}}, {"name": "exec.run", "meta": {}}])
        body = {"subject_type": "device", "subject": "laptop", "capability": "fs.read",
                "constraints": {"path_prefix": "C:/tmp"}, "purpose": "read reports",
                "ttl_s": 3600, "max_uses": 5}
        r = client.post("/v1/grants", json=body, headers=headers)
        assert r.status_code == 201, r.text
        grant = r.json()
        assert client.get("/v1/grants", headers=headers).json()[0]["id"] == grant["id"]
        bad = {**body, "capability": "exec.run", "constraints": {}}
        assert client.post("/v1/grants", json=bad, headers=headers).status_code == 400
        bad = {**body, "constraints": {"unknown": 1}}
        assert client.post("/v1/grants", json=bad, headers=headers).status_code == 400
        assert client.post(f"/v1/grants/{grant['id']}/revoke", json={}, headers=headers).json()["was_active"]
        assert client.get("/v1/grants", headers=headers).json() == []
        assert client.get("/v1/grants", params={"all": True}, headers=headers).json()[0]["id"] == grant["id"]


def test_dry_run_unknown_target_and_capability(data_dir):
    db = Database(data_dir / "dry.db")
    orch = Orchestrator(db, FakeHub(), _policy(), FakePlanner())
    result = orch.dry_run_target("device", "ghost", "system.info", {})
    assert result["valid"] is False
    assert any("not a registered active device" in e for e in result["errors"])
