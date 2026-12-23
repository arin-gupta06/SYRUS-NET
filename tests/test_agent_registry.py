from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.common import crypto
from syrus.server.app import create_app

from conftest import FakeHub, FakePlanner


@pytest.fixture
def app(data_dir: Path):
    return create_app(data_dir, planner=FakePlanner())


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture
def admin(data_dir: Path):
    return {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}


def _host(app, name="eera-host"):
    key = crypto.generate_identity()
    host = app.state.db.add_device(name, "test", crypto.public_b64(key), ["eera"],
                                  [{"name": "system.info", "meta": {}}])
    return host


def _token(client, admin, host_name="eera-host", caps=None):
    body = {"name": "eera", "host_device": host_name,
            "capabilities": caps or [{"name": "eera.status", "meta": {}},
                                     {"name": "eera.task.submit", "meta": {}}]}
    return client.post("/v1/admin/agent-tokens", json=body, headers=admin).json()["token"]


def _enroll(client, token, key):
    pub = crypto.public_b64(key)
    return client.post("/v1/agents/enroll", json={
        "token": token, "public_key": pub,
        "proof": crypto.sign(key, {"purpose": "syrus-agent-enroll", "public_key": pub}),
        "capabilities": [{"name": "eera.status", "meta": {}},
                         {"name": "eera.task.submit", "meta": {}},
                         {"name": "eera.mcp.call", "meta": {}},
                         {"name": "invented.agent", "meta": {}}]})


def test_agent_enrollment_filters_capabilities_to_token_allowlist(client, admin, app):
    _host(app)
    key = crypto.generate_identity()
    r = _enroll(client, _token(client, admin), key)
    assert r.status_code == 200, r.text
    agents = client.get("/v1/agents", headers=admin).json()
    assert agents[0]["name"] == "eera"
    assert {c["name"] for c in agents[0]["capabilities"]} == {"eera.status", "eera.task.submit"}
    assert agents[0]["online"] is False


def test_agent_websocket_authentication_and_revocation(client, admin, app):
    _host(app)
    key = crypto.generate_identity()
    agent = _enroll(client, _token(client, admin), key).json()
    with client.websocket_connect("/v1/agents/ws") as ws:
        challenge = ws.receive_json()
        proof = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": challenge["nonce"],
                                  "agent_id": agent["agent_id"]})
        ws.send_json({"type": "hello", "agent_id": agent["agent_id"], "signature": proof,
                      "capabilities": [{"name": "eera.status", "meta": {}}]})
        assert ws.receive_json()["type"] == "ready"
        assert client.get("/v1/agents", headers=admin).json()[0]["online"] is True
    assert client.post("/v1/agents/eera/revoke", headers=admin).json()["revoked"] is True
    assert client.get("/v1/agents", headers=admin).json()[0]["status"] == "revoked"
    with client.websocket_connect("/v1/agents/ws") as ws:
        challenge = ws.receive_json()
        proof = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": challenge["nonce"],
                                  "agent_id": agent["agent_id"]})
        ws.send_json({"type": "hello", "agent_id": agent["agent_id"], "signature": proof,
                      "capabilities": []})
        assert ws.receive_json()["type"] == "error"


def test_agent_token_is_single_use_and_bound_to_host(client, admin, app):
    _host(app)
    token = _token(client, admin)
    assert _enroll(client, token, crypto.generate_identity()).status_code == 200
    assert _enroll(client, token, crypto.generate_identity()).status_code == 403


def test_revoking_host_disconnects_agents(client, admin, app):
    _host(app)
    key = crypto.generate_identity()
    agent = _enroll(client, _token(client, admin), key).json()
    with client.websocket_connect("/v1/agents/ws") as ws:
        challenge = ws.receive_json()
        proof = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": challenge["nonce"],
                                  "agent_id": agent["agent_id"]})
        ws.send_json({"type": "hello", "agent_id": agent["agent_id"], "signature": proof,
                      "capabilities": [{"name": "eera.status", "meta": {}}]})
        assert ws.receive_json()["type"] == "ready"
        assert client.get("/v1/agents", headers=admin).json()[0]["online"] is True
        assert client.post("/v1/devices/eera-host/revoke", headers=admin).json()["revoked"] is True
        assert client.get("/v1/agents", headers=admin).json()[0]["online"] is False
    assert client.get("/v1/audit/verify", headers=admin).json()["ok"]


@pytest.mark.asyncio
async def test_planned_agent_step_uses_agent_dispatch(client, admin, app, data_dir):
    _host(app)
    key = crypto.generate_identity()
    agent = _enroll(client, _token(client, admin), key).json()
    hub = FakeHub()
    db = app.state.db
    from syrus.server.orchestrator import Orchestrator
    from syrus.server.policy import PolicyEngine
    planner = FakePlanner([{"clarification": None, "steps": [{
        "id": "s1", "device": None, "agent": "eera", "capability": "eera.status",
        "args": {}, "depends_on": [], "purpose": "ask Eera"}]}])
    orch = Orchestrator(db, hub, PolicyEngine({"default": "deny", "rules": [
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"}]}), planner)
    task = orch.submit_intent("ask Eera for status")
    import asyncio
    for _ in range(200):
        current = db.get_task(task["id"])
        if current and current["finished_at"]:
            break
        await asyncio.sleep(0.005)
    assert current["status"] == "completed"
    assert hub.calls[0]["agent_id"] == agent["agent_id"]
    assert hub.calls[0]["context"]["device_id"] == agent["host_device_id"]
    assert current["steps"][0]["device"] == "eera"
