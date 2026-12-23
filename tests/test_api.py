from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.common import crypto
from syrus.server.app import create_app, hash_token

from conftest import FakePlanner


@pytest.fixture
def client(data_dir: Path):
    app = create_app(data_dir, planner=FakePlanner())
    with TestClient(app) as c:
        yield c


@pytest.fixture
def admin(data_dir: Path):
    token = (data_dir / "admin_token").read_text().strip()
    return {"Authorization": f"Bearer {token}"}


def _enroll(client: TestClient, token: str, name: str, key=None, proof_key=None):
    key = key or crypto.generate_identity()
    pub = crypto.public_b64(key)
    body = {"token": token, "name": name, "os": "test", "public_key": pub,
            "proof": crypto.sign(proof_key or key, {"purpose": "syrus-enroll", "name": name, "public_key": pub}),
            "capabilities": [{"name": "system.info", "meta": {}},
                             {"name": "system.info", "meta": {"duplicate": True}},
                             {"name": "invented.capability", "meta": {}}]}
    return client.post("/v1/enroll", json=body)


def test_admin_api_requires_token(client, admin):
    assert client.get("/v1/health").status_code == 200
    assert client.get("/v1/devices").status_code == 401
    assert client.get("/v1/devices", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/v1/devices", headers=admin).status_code == 200


def test_single_use_enrollment_and_deduplicated_capabilities(client, admin, data_dir):
    token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["test"]},
                        headers=admin).json()["token"]
    first = _enroll(client, token, "laptop")
    assert first.status_code == 200
    assert _enroll(client, token, "laptop2").status_code == 403
    devices = client.get("/v1/devices", headers=admin).json()
    assert len(devices[0]["capabilities"]) == 1
    assert devices[0]["capabilities"][0]["name"] == "system.info"
    assert client.get("/v1/audit/verify", headers=admin).json()["ok"]


def test_bad_key_proof_does_not_consume_token(client, admin):
    token = client.post("/v1/admin/enrollment-tokens", json={}, headers=admin).json()["token"]
    assert _enroll(client, token, "bad", proof_key=crypto.generate_identity()).status_code == 400
    assert _enroll(client, token, "good").status_code == 200


def test_forged_agent_websocket_is_rejected(client, admin):
    token = client.post("/v1/admin/enrollment-tokens", json={}, headers=admin).json()["token"]
    assert _enroll(client, token, "laptop").status_code == 200
    device = client.get("/v1/devices", headers=admin).json()[0]
    attacker = crypto.generate_identity()
    with client.websocket_connect("/v1/agent/ws") as ws:
        challenge = ws.receive_json()
        proof = crypto.sign(attacker, {"purpose": "syrus-agent-hello", "nonce": challenge["nonce"],
                                       "device_id": device["id"]})
        ws.send_json({"type": "hello", "device_id": device["id"], "signature": proof,
                      "capabilities": [{"name": "exec.run", "meta": {"commands": ["format"]}}]})
        assert ws.receive_json()["type"] == "error"


def test_health_does_not_expose_secret(client):
    body = client.get("/v1/health").json()
    assert body["ok"] is True
    assert "token" not in str(body).lower()
