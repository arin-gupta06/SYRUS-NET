"""Day 8: full Eera lifecycle integration test (enroll -> approval -> dispatch -> host revoke)."""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from syrus.common import crypto
from syrus.server.app import create_app

from conftest import FakePlanner


def _poll_until(fn, timeout: float = 3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = fn()
        if val:
            return val
        time.sleep(0.01)
    raise AssertionError("timed out waiting for condition")


def test_eera_full_lifecycle_enroll_approve_dispatch_and_host_revoke(data_dir):
    plan = {
        "clarification": None,
        "steps": [{
            "id": "s1",
            "device": None,
            "agent": "eera",
            "capability": "eera.task.submit",
            "args": {"objective": "summarize unread alerts"},
            "depends_on": [],
            "purpose": "delegate objective to Eera",
        }],
        "needs_followup": False,
    }
    app = create_app(data_dir, planner=FakePlanner([plan]))
    control_pub = crypto.public_b64(app.state.hub.key.public_key())

    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}

        # 1. Enroll the host device.
        host_token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["eera"]}, headers=admin).json()["token"]
        host_key = crypto.generate_identity()
        host_pub = crypto.public_b64(host_key)
        host_res = client.post("/v1/enroll", json={
            "name": "eera-host",
            "os": "windows",
            "token": host_token,
            "public_key": host_pub,
            "proof": crypto.sign(host_key, {"purpose": "syrus-enroll", "name": "eera-host", "public_key": host_pub}),
            "capabilities": [{"name": "system.info", "meta": {}}],
        })
        assert host_res.status_code == 200, host_res.text

        # 2. Issue single-use Eera agent token bound to eera-host and enroll Eera.
        agent_token = client.post("/v1/admin/agent-tokens", json={
            "name": "eera",
            "host_device": "eera-host",
            "capabilities": [
                {"name": "eera.status", "meta": {}},
                {"name": "eera.task.submit", "meta": {}},
            ],
        }, headers=admin).json()["token"]
        eera_key = crypto.generate_identity()
        eera_pub = crypto.public_b64(eera_key)
        eera_res = client.post("/v1/agents/enroll", json={
            "token": agent_token,
            "public_key": eera_pub,
            "proof": crypto.sign(eera_key, {"purpose": "syrus-agent-enroll", "public_key": eera_pub}),
            "capabilities": [
                {"name": "eera.status", "meta": {}},
                {"name": "eera.task.submit", "meta": {}},
            ],
        })
        assert eera_res.status_code == 200, eera_res.text
        agent = eera_res.json()

        # 3. Connect Eera over WebSocket with signed challenge.
        with client.websocket_connect("/v1/agents/ws") as ws:
            challenge = ws.receive_json()
            hello_sig = crypto.sign(eera_key, {
                "purpose": "syrus-agent-hello",
                "nonce": challenge["nonce"],
                "agent_id": agent["agent_id"],
            })
            ws.send_json({
                "type": "hello",
                "agent_id": agent["agent_id"],
                "signature": hello_sig,
                "capabilities": [
                    {"name": "eera.status", "meta": {}},
                    {"name": "eera.task.submit", "meta": {}},
                ],
            })
            assert ws.receive_json()["type"] == "ready"
            assert client.get("/v1/agents", headers=admin).json()[0]["online"] is True

            # 4. Submit an intent -> high-risk eera.task.submit pauses for human approval.
            task = client.post("/v1/tasks", json={"intent": "ask eera to summarize alerts"}, headers=admin).json()
            pending = _poll_until(lambda: client.get("/v1/approvals", headers=admin).json())
            assert len(pending) == 1
            approval_id = pending[0]["id"]
            assert client.get(f"/v1/tasks/{task['id']}", headers=admin).json()["status"] == "awaiting_approval"

            # 5. Approve -> Hub dispatches signed job to Eera -> Eera verifies & returns signed result.
            approve_res = client.post(f"/v1/approvals/{approval_id}/approve", headers=admin)
            assert approve_res.status_code == 200, approve_res.text

            job_msg = ws.receive_json()
            assert job_msg["type"] == "job"
            job = job_msg["job"]
            assert crypto.verify(control_pub, job, job_msg["sig"])
            assert job["capability"] == "eera.task.submit"
            assert job["authorization"]["approval_id"] == approval_id

            output = {"accepted": True, "summary": "2 alerts reviewed"}
            res_body = {
                "job_id": job["job_id"],
                "agent_id": agent["agent_id"],
                "device_id": agent["host_device_id"],
                "ok": True,
                "output": output,
                "error": None,
            }
            ws.send_json({
                "type": "result",
                "job_id": job["job_id"],
                "device_id": agent["host_device_id"],
                "ok": True,
                "output": output,
                "error": None,
                "sig": crypto.sign(eera_key, res_body),
            })

            done_task = _poll_until(
                lambda: t if (t := client.get(f"/v1/tasks/{task['id']}", headers=admin).json())["finished_at"] else None
            )
            assert done_task["status"] == "completed"
            assert done_task["steps"][0]["result"] == output

            # 6. Revoke the host device -> Eera is disconnected immediately and cannot reconnect.
            rev = client.post("/v1/devices/eera-host/revoke", headers=admin)
            assert rev.status_code == 200 and rev.json()["revoked"] is True
            assert client.get("/v1/agents", headers=admin).json()[0]["online"] is False

        with client.websocket_connect("/v1/agents/ws") as ws_blocked:
            ch2 = ws_blocked.receive_json()
            sig2 = crypto.sign(eera_key, {
                "purpose": "syrus-agent-hello",
                "nonce": ch2["nonce"],
                "agent_id": agent["agent_id"],
            })
            ws_blocked.send_json({
                "type": "hello",
                "agent_id": agent["agent_id"],
                "signature": sig2,
                "capabilities": [],
            })
            assert ws_blocked.receive_json()["type"] == "error"

        assert client.get("/v1/audit/verify", headers=admin).json()["ok"] is True
