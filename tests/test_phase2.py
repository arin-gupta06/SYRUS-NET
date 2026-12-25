"""Phase 2 tests: Goal Engine, Proactive Triggers + Emergency Stop, Voice & Signed Biometric Permits."""
from __future__ import annotations

import secrets
import time

from fastapi.testclient import TestClient

from syrus.common import crypto
from syrus.server.app import create_app
from syrus.server.voice import BIOMETRIC_PERMIT_PURPOSE, approval_plan_hash

from conftest import FakePlanner


def _poll_until(fn, timeout: float = 3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = fn()
        if val:
            return val
        time.sleep(0.01)
    raise AssertionError("timed out waiting for condition")


def _enroll_device(client: TestClient, admin: dict[str, str], name: str = "dev1"):
    token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["test"]}, headers=admin).json()["token"]
    key = crypto.generate_identity()
    pub = crypto.public_b64(key)
    res = client.post("/v1/enroll", json={
        "name": name, "os": "windows", "token": token, "public_key": pub,
        "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": name, "public_key": pub}),
        "capabilities": [{"name": "system.info", "meta": {}}, {"name": "exec.run", "meta": {"commands": ["hostname"]}}],
    })
    assert res.status_code == 200, res.text
    return res.json()["device_id"], key


def test_goal_engine_lifecycle_budgets_and_emergency_stop(data_dir):
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "system.info",
        "args": {}, "depends_on": [], "purpose": "inspect",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan, plan]))

    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        dev_id, key = _enroll_device(client, admin, "dev1")

        with client.websocket_connect("/v1/agent/ws") as ws:
            ch = ws.receive_json()
            sig = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": ch["nonce"], "device_id": dev_id})
            ws.send_json({"type": "hello", "device_id": dev_id, "signature": sig,
                          "capabilities": [{"name": "system.info", "meta": {}}]})
            assert ws.receive_json()["type"] == "ready"

            # Create a bounded goal with max_tasks=1
            g = client.post("/v1/goals", json={
                "objective": "check dev1 health",
                "autonomy": "bounded",
                "max_tasks": 1,
                "max_steps": 5,
            }, headers=admin).json()
            assert g["status"] == "active"
            assert g["spent_tasks"] == 1

            job = ws.receive_json()["job"]
            body = {"job_id": job["job_id"], "device_id": dev_id, "ok": True,
                    "output": {"cpu": 10}, "error": None}
            ws.send_json({"type": "result", **body, "sig": crypto.sign(key, body)})

            synced = _poll_until(
                lambda: r if (r := client.get(f"/v1/goals/{g['id']}", headers=admin).json())["status"] == "completed" else None
            )
            assert synced["spent_steps"] == 1
            assert synced["result_refs"][0]["status"] == "completed"

        # Manual goal + pause/resume + budget exhaustion
        g2 = client.post("/v1/goals", json={
            "objective": "manual check", "autonomy": "manual", "max_tasks": 1, "auto_start": False,
        }, headers=admin).json()
        assert g2["status"] == "draft"
        assert client.post(f"/v1/goals/{g2['id']}/pause", headers=admin).json()["status"] == "paused"
        assert client.post(f"/v1/goals/{g2['id']}/resume", headers=admin).json()["status"] == "active"

        # Emergency stop halts active goals and blocks new ones without a model
        stop = client.post("/v1/admin/emergency-stop", headers=admin).json()
        assert stop["emergency_stop"] is True
        assert g2["id"] in stop["stopped_goals"]
        assert client.post("/v1/goals", json={"objective": "blocked"}, headers=admin).status_code == 400
        assert client.post("/v1/admin/emergency-stop/clear", headers=admin).json()["emergency_stop"] is False


def test_proactive_trigger_dry_run_cooldown_and_policy_gate(data_dir):
    # Triggered intent proposes high-risk exec.run -> must still wait for human approval!
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "exec.run",
        "args": {"command_id": "hostname"}, "depends_on": [], "purpose": "run",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan]))

    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        _enroll_device(client, admin, "dev1")

        trig = client.post("/v1/proactive/triggers", json={
            "name": "disk-alert",
            "event_type": "disk.low",
            "subject_pattern": "device:*",
            "intent_template": "run hostname on {subject}",
            "cooldown_s": 60,
            "max_fires": 1,
        }, headers=admin).json()

        # Dry-run checks match without executing
        dr = client.post(f"/v1/proactive/triggers/{trig['id']}/dry-run", json={
            "type": "disk.low", "subject": "device:dev1",
        }, headers=admin).json()
        assert dr["would_fire"] is True
        assert dr["rendered_intent"] == "run hostname on device:dev1"

        # Publish matching event -> creates task that pauses at approval gate
        ev = client.post("/v1/world/events", json={
            "type": "disk.low", "subject": "device:dev1", "data": {"free_gb": 2},
        }, headers=admin)
        assert ev.status_code == 201
        pending = _poll_until(lambda: client.get("/v1/approvals", headers=admin).json())
        assert len(pending) == 1
        assert pending[0]["capability"] == "exec.run"

        # Cooldown/max_fires prevents immediate re-fire
        dr2 = client.post(f"/v1/proactive/triggers/{trig['id']}/dry-run", json={
            "type": "disk.low", "subject": "device:dev1",
        }, headers=admin).json()
        assert dr2["would_fire"] is False


def test_voice_permits_and_signed_biometric_permit(data_dir):
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "exec.run",
        "args": {"command_id": "hostname"}, "depends_on": [], "purpose": "run",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan, plan]))

    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        dev_id, key = _enroll_device(client, admin, "dev1")

        # Task 1: voice explain, ambiguous/replay rejection, and biometric requirement on high-risk
        client.post("/v1/tasks", json={"intent": "run hostname"}, headers=admin)
        pending = _poll_until(lambda: client.get("/v1/approvals", headers=admin).json())
        apr1 = pending[0]
        aid1 = apr1["id"]

        ch = client.post("/v1/voice/challenges", json={"approval_id": aid1}, headers=admin).json()

        # Explain does not consume challenge
        exp = client.post("/v1/voice/permits", json={
            "challenge_id": ch["challenge_id"], "nonce": ch["nonce"], "transcript": "explain this",
        }, headers=admin)
        assert exp.status_code == 200 and exp.json()["action"] == "explain"

        # Ambiguous / unrelated / bad nonce rejected
        assert client.post("/v1/voice/permits", json={
            "challenge_id": ch["challenge_id"], "nonce": ch["nonce"], "transcript": "allow and deny",
        }, headers=admin).status_code == 400
        assert client.post("/v1/voice/permits", json={
            "challenge_id": ch["challenge_id"], "nonce": "wrong", "transcript": "allow once",
        }, headers=admin).status_code == 400

        # High-risk requires signed biometric permit when flag is true
        assert client.post("/v1/voice/permits", json={
            "challenge_id": ch["challenge_id"], "nonce": ch["nonce"], "transcript": "allow once",
        }, headers=admin).status_code == 400

        # Forged biometric signature rejected
        plan_hash = approval_plan_hash(apr1)
        nonce = secrets.token_urlsafe(12)
        exp_ts = time.time() + 60
        wrong_key = crypto.generate_identity()
        payload = {"purpose": BIOMETRIC_PERMIT_PURPOSE, "approval_id": aid1,
                   "plan_hash": plan_hash, "nonce": nonce, "expires_at": exp_ts}
        assert client.post(f"/v1/approvals/{aid1}/signed-approve", json={
            "device_id": dev_id, "nonce": nonce, "plan_hash": plan_hash, "expires_at": exp_ts,
            "signature": crypto.sign(wrong_key, payload),
        }, headers=admin).status_code == 400

        # Valid signed biometric permit approves
        ok = client.post(f"/v1/approvals/{aid1}/signed-approve", json={
            "device_id": dev_id, "nonce": nonce, "plan_hash": plan_hash, "expires_at": exp_ts,
            "signature": crypto.sign(key, payload),
        }, headers=admin)
        assert ok.status_code == 200, ok.text
        assert ok.json()["ok"] is True

        # Task 2: voice deny + replay rejection
        client.post("/v1/tasks", json={"intent": "run hostname again"}, headers=admin)
        apr2 = _poll_until(lambda: [a for a in client.get("/v1/approvals", headers=admin).json() if a["id"] != aid1])[0]
        ch2 = client.post("/v1/voice/challenges", json={"approval_id": apr2["id"]}, headers=admin).json()
        deny = client.post("/v1/voice/permits", json={
            "challenge_id": ch2["challenge_id"], "nonce": ch2["nonce"], "transcript": "deny",
        }, headers=admin)
        assert deny.status_code == 200 and deny.json()["approved"] is False
        # Replay of consumed challenge is rejected
        assert client.post("/v1/voice/permits", json={
            "challenge_id": ch2["challenge_id"], "nonce": ch2["nonce"], "transcript": "allow once",
        }, headers=admin).status_code == 400
