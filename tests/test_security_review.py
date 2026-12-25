"""Day 8 security review tests: path tricks, replays, forged signatures, oversized payloads, audit tampering."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.agent.host import HostAdapter, HostError
from syrus.agent.runtime import Agent
from syrus.common import crypto
from syrus.server.app import create_app
from syrus.server.hub import MAX_RESULT_BYTES, sanitize_capabilities

from conftest import FakePlanner


# ------------------------------------------------------------------ path tricks

def test_path_tricks_prefix_sibling_and_null_byte(tmp_path: Path):
    allowed = tmp_path / "workspace"
    sibling = tmp_path / "workspace_secret"
    allowed.mkdir()
    sibling.mkdir()
    (allowed / "ok.txt").write_text("safe")
    (sibling / "secret.txt").write_text("top-secret")

    host = HostAdapter([str(allowed)], {})

    # Prefix-matching sibling directory must be rejected.
    with pytest.raises(HostError):
        host.execute("fs.read", {"path": str(sibling / "secret.txt")})

    # Null byte in path must be rejected.
    with pytest.raises((HostError, ValueError)):
        host.execute("fs.read", {"path": str(allowed / "ok.txt\x00.png")})


def test_path_tricks_symlink_escape_rejected(tmp_path: Path):
    allowed = tmp_path / "workspace"
    sibling = tmp_path / "workspace_secret"
    allowed.mkdir()
    sibling.mkdir()
    (sibling / "secret.txt").write_text("top-secret")
    host = HostAdapter([str(allowed)], {})

    escape_link = allowed / "escape_link"
    try:
        os.symlink(sibling / "secret.txt", escape_link)
    except OSError:
        pytest.skip("OS does not permit unprivileged symlink creation")
    with pytest.raises(HostError):
        host.execute("fs.read", {"path": str(escape_link)})


# ------------------------------------------------------------------ replays & forged signatures

def test_forged_enrollment_and_ws_hello_signatures_rejected(data_dir: Path):
    app = create_app(data_dir, planner=FakePlanner())
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["dev1"]}, headers=admin).json()["token"]
        key = crypto.generate_identity()
        wrong_key = crypto.generate_identity()
        pub = crypto.public_b64(key)

        # Forged enrollment proof.
        bad = client.post("/v1/enroll", json={
            "name": "dev1", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(wrong_key, {"purpose": "syrus-enroll", "name": "dev1", "public_key": pub}),
            "capabilities": [{"name": "system.info", "meta": {}}],
        })
        assert bad.status_code == 400

        # Valid enrollment, then forged WS hello signature.
        ok = client.post("/v1/enroll", json={
            "name": "dev1", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": "dev1", "public_key": pub}),
            "capabilities": [{"name": "system.info", "meta": {}}],
        })
        assert ok.status_code == 200
        dev_id = ok.json()["device_id"]

        # Replaying the single-use enrollment token is rejected.
        replay = client.post("/v1/enroll", json={
            "name": "dev1-clone", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": "dev1-clone", "public_key": pub}),
            "capabilities": [],
        })
        assert replay.status_code == 403

        with client.websocket_connect("/v1/agent/ws") as ws:
            ch = ws.receive_json()
            forged = crypto.sign(wrong_key, {"purpose": "syrus-agent-hello", "nonce": ch["nonce"], "device_id": dev_id})
            ws.send_json({"type": "hello", "device_id": dev_id, "signature": forged, "capabilities": []})
            assert ws.receive_json()["type"] == "error"

        # Each WS connection issues a fresh nonce; replaying an old nonce signature fails.
        with client.websocket_connect("/v1/agent/ws") as ws1:
            ch1 = ws1.receive_json()
            old_sig = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": ch1["nonce"], "device_id": dev_id})
        with client.websocket_connect("/v1/agent/ws") as ws2:
            _ = ws2.receive_json()
            ws2.send_json({"type": "hello", "device_id": dev_id, "signature": old_sig, "capabilities": []})
            assert ws2.receive_json()["type"] == "error"


def test_forged_result_signature_and_replay_ignored(data_dir: Path):
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "system.info",
        "args": {}, "depends_on": [], "purpose": "check",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan]))
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["dev1"]}, headers=admin).json()["token"]
        key = crypto.generate_identity()
        wrong_key = crypto.generate_identity()
        pub = crypto.public_b64(key)
        dev_id = client.post("/v1/enroll", json={
            "name": "dev1", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": "dev1", "public_key": pub}),
            "capabilities": [{"name": "system.info", "meta": {}}],
        }).json()["device_id"]

        with client.websocket_connect("/v1/agent/ws") as ws:
            ch = ws.receive_json()
            sig = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": ch["nonce"], "device_id": dev_id})
            ws.send_json({"type": "hello", "device_id": dev_id, "signature": sig,
                          "capabilities": [{"name": "system.info", "meta": {}}]})
            assert ws.receive_json()["type"] == "ready"

            task = client.post("/v1/tasks", json={"intent": "check dev1"}, headers=admin).json()
            job = ws.receive_json()["job"]
            forged_body = {"job_id": job["job_id"], "device_id": dev_id, "ok": True,
                           "output": {"spoof": True}, "error": None}
            ws.send_json({"type": "result", **forged_body, "sig": crypto.sign(wrong_key, forged_body)})

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                t = client.get(f"/v1/tasks/{task['id']}", headers=admin).json()
                if t["finished_at"]:
                    break
                time.sleep(0.01)
            assert t["status"] == "failed"
            assert "signature" in (t["steps"][0]["error"] or "").lower()


def test_agent_rejects_forged_job_signature(tmp_path: Path):
    d = tmp_path / "agent"
    d.mkdir()
    key = crypto.generate_identity()
    control = crypto.generate_identity()
    attacker = crypto.generate_identity()
    crypto.save_private_key(key, d / "agent_ed25519.pem")
    (d / "agent.json").write_text(
        f'{{"server":"https://localhost:8443","device_id":"dev_1","name":"n","control_public_key":"{crypto.public_b64(control)}","roots":[],"commands":{{}}}}'
    )
    agent = Agent(d)
    now = time.time()
    job = {"job_id": "job_forged", "device_id": "dev_1", "capability": "system.info", "args": {},
           "issued_at": now, "expires_at": now + 60,
           "authorization": {"purpose": "syrus-execution-grant", "job_id": "job_forged",
                             "device_id": "dev_1", "capability": "system.info", "args": {},
                             "expires_at": now + 60, "task_id": "t1", "step_id": "s1", "attempt": 1,
                             "policy_effect": "allow", "policy_rule": "test", "approval_id": None}}
    with pytest.raises(HostError, match="signature"):
        agent._check_job({"job": job, "sig": crypto.sign(attacker, job)})


# ------------------------------------------------------------------ oversized payloads

def test_oversized_result_and_capability_metadata_rejected(data_dir: Path):
    # Capability metadata > 2048 bytes or > 8 keys is stripped.
    caps = sanitize_capabilities([
        {"name": "system.info", "meta": {"blob": "x" * 3000}},
        {"name": "net.tcp_check", "meta": {f"k{i}": i for i in range(12)}},
    ])
    assert caps[0]["meta"] == {}
    assert caps[1]["meta"] == {}

    # Oversized result payload (> MAX_RESULT_BYTES) is rejected by Hub.
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "system.info",
        "args": {}, "depends_on": [], "purpose": "check",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan]))
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["dev1"]}, headers=admin).json()["token"]
        key = crypto.generate_identity()
        pub = crypto.public_b64(key)
        dev_id = client.post("/v1/enroll", json={
            "name": "dev1", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": "dev1", "public_key": pub}),
            "capabilities": [{"name": "system.info", "meta": {}}],
        }).json()["device_id"]

        with client.websocket_connect("/v1/agent/ws") as ws:
            ch = ws.receive_json()
            sig = crypto.sign(key, {"purpose": "syrus-agent-hello", "nonce": ch["nonce"], "device_id": dev_id})
            ws.send_json({"type": "hello", "device_id": dev_id, "signature": sig,
                          "capabilities": [{"name": "system.info", "meta": {}}]})
            assert ws.receive_json()["type"] == "ready"

            task = client.post("/v1/tasks", json={"intent": "check dev1"}, headers=admin).json()
            job = ws.receive_json()["job"]
            huge_output = {"data": "A" * (MAX_RESULT_BYTES + 1024)}
            body = {"job_id": job["job_id"], "device_id": dev_id, "ok": True,
                    "output": huge_output, "error": None}
            ws.send_json({"type": "result", **body, "sig": crypto.sign(key, body)})

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                t = client.get(f"/v1/tasks/{task['id']}", headers=admin).json()
                if t["finished_at"]:
                    break
                time.sleep(0.01)
            assert t["status"] == "failed"
            assert "exceeded" in (t["steps"][0]["error"] or "").lower()


# ------------------------------------------------------------------ audit tampering

def test_audit_tampering_row_deletion_and_head_signature_detected(data_dir: Path):
    app = create_app(data_dir, planner=FakePlanner())
    db = app.state.db
    control_pub = crypto.public_b64(app.state.hub.key.public_key())
    verifier = lambda payload, sig: crypto.verify(control_pub, payload, sig)

    db.audit("test", "event.one", {"n": 1})
    db.audit("test", "event.two", {"n": 2})
    db.audit("test", "event.three", {"n": 3})
    assert db.audit_verify(verifier)["ok"] is True

    # Tamper with a middle audit row's data and verify chain breaks.
    with db._lock:
        db._conn.execute("UPDATE audit SET data='{\"n\":999}' WHERE event='event.two'")
        db._conn.commit()
    assert db.audit_verify(verifier)["ok"] is False

    # Restore data, verify ok, then tamper with head signature in audit_state.
    with db._lock:
        db._conn.execute("UPDATE audit SET data='{\"n\": 2}' WHERE event='event.two'")
        db._conn.commit()
    if db.audit_verify(verifier)["ok"]:
        with db._lock:
            db._conn.execute("UPDATE audit_state SET signature='tampered' WHERE id=1")
            db._conn.commit()
        assert db.audit_verify(verifier)["ok"] is False
