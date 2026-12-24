"""Day 6: verified snapshot/import, standby promotion and epoch fencing."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from syrus.agent.host import HostError
from syrus.agent.runtime import Agent, StaleControlPlane
from syrus.common import crypto
from syrus.common.security import owner_only_violations
from syrus.server import failover
from syrus.server.app import create_app
from syrus.server.db import Database

from conftest import FakePlanner

PASS = "correct horse battery staple"


def _control(data_dir: Path):
    return crypto.load_private_key(data_dir / "control_ed25519.pem")


def _populate(data_dir: Path) -> dict[str, str]:
    key = _control(data_dir)
    db = Database(data_dir / "syrus.db", audit_signer=lambda p: crypto.sign(key, p))
    laptop = db.add_device("laptop", "test", crypto.public_b64(crypto.generate_identity()), [], [])
    lost = db.add_device("lost-phone", "test", crypto.public_b64(crypto.generate_identity()), [], [])
    db.revoke_device(lost["id"])
    db.audit("user", "device.revoked", {"device_id": lost["id"]})
    agent = db.add_agent("eera", laptop["id"], crypto.public_b64(crypto.generate_identity()), [])
    approval = db.add_approval("tsk_1", "s1", laptop["id"], "exec.run", {"command_id": "x"}, "high", "t")
    db.close()
    return {"laptop": laptop["id"], "lost": lost["id"], "agent": agent["id"], "approval": approval}


def test_snapshot_roundtrip_preserves_registry_revocations_approvals_and_audit(data_dir, tmp_path):
    ids = _populate(data_dir)
    snap = tmp_path / "snap.syrus"
    info = failover.export_snapshot(data_dir, snap, PASS)
    assert info["counts"] == {"devices": 2, "agents": 1, "revoked_devices": 1, "pending_approvals": 1}
    assert owner_only_violations(snap) == []
    assert b"BEGIN PRIVATE KEY" not in snap.read_bytes()          # encrypted at rest

    standby = tmp_path / "standby"
    result = failover.import_snapshot(snap, standby, PASS, extra_hosts=["standby.lan"], port=9555)
    assert result["role"] == "standby" and result["epoch"] == 1
    db = Database(standby / "syrus.db")
    assert db.get_device(ids["lost"])["status"] == "revoked"
    assert db.get_agent(ids["agent"])["host_device_id"] == ids["laptop"]       # Eera binding kept
    assert db.get_approval(ids["approval"])["status"] == "pending"
    pub = crypto.public_b64(_control(standby))
    assert pub == crypto.public_b64(_control(data_dir))                       # same identity
    assert db.audit_verify(lambda p, s: crypto.verify(pub, p, s))["ok"]
    db.close()
    cfg = json.loads((standby / "config.json").read_text())
    assert cfg["role"] == "standby" and cfg["port"] == 9555 and "standby.lan" in cfg["hosts"]
    assert (standby / "tls" / "ca.pem").read_bytes() == (data_dir / "tls" / "ca.pem").read_bytes()
    for secret in ("admin_token", "control_ed25519.pem", "tls/ca.key", "tls/server.key"):
        assert owner_only_violations(standby / secret) == [], secret


def test_bad_passphrase_tampering_and_short_passphrases_are_rejected(data_dir, tmp_path):
    snap = tmp_path / "snap.syrus"
    with pytest.raises(failover.SnapshotError, match="at least"):
        failover.export_snapshot(data_dir, snap, "short")
    failover.export_snapshot(data_dir, snap, PASS)
    with pytest.raises(failover.SnapshotError, match="wrong passphrase"):
        failover.read_snapshot(snap, "not the right passphrase")
    wrapper = json.loads(snap.read_text())
    raw = bytearray(base64.b64decode(wrapper["ciphertext"]))
    raw[100] ^= 1
    wrapper["ciphertext"] = base64.b64encode(bytes(raw)).decode()
    bad = tmp_path / "bad.syrus"
    bad.write_text(json.dumps(wrapper))
    with pytest.raises(failover.SnapshotError, match="modified"):
        failover.read_snapshot(bad, PASS)


def _reencrypt(snap: Path, out: Path, mutate) -> None:
    """Decrypt with the right passphrase, change the inner archive, encrypt again.

    Models someone who knows the passphrase but not the control key."""
    wrapper = json.loads(snap.read_text())
    header = {k: wrapper[k] for k in ("format", "kdf", "n", "r", "p", "salt", "nonce")}
    key = failover._derive(PASS, base64.b64decode(header["salt"]))
    nonce = base64.b64decode(header["nonce"])
    plain = AESGCM(key).decrypt(nonce, base64.b64decode(wrapper["ciphertext"]), crypto.canonical(header))
    with zipfile.ZipFile(io.BytesIO(plain)) as z:
        files = {n: z.read(n) for n in z.namelist()}
    mutate(files)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    ct = AESGCM(key).encrypt(nonce, buf.getvalue(), crypto.canonical(header))
    out.write_text(json.dumps({**header, "ciphertext": base64.b64encode(ct).decode()}))


def test_manifest_signature_and_file_hashes_are_enforced(data_dir, tmp_path):
    snap = tmp_path / "snap.syrus"
    failover.export_snapshot(data_dir, snap, PASS)

    def swap_db(files):
        files["syrus.db"] = files["syrus.db"] + b"\0"

    def edit_manifest(files):
        m = json.loads(files["manifest.json"])
        m["epoch"] = 99
        files["manifest.json"] = json.dumps(m).encode()

    def resign_with_other_key(files):
        m = json.loads(files["manifest.json"])
        files["manifest.sig"] = crypto.sign(crypto.generate_identity(), m).encode()

    for mutate, msg in ((swap_db, "manifest hash"), (edit_manifest, "signature"),
                        (resign_with_other_key, "signature")):
        bad = tmp_path / f"{mutate.__name__}.syrus"
        _reencrypt(snap, bad, mutate)
        with pytest.raises(failover.SnapshotError, match=msg):
            failover.read_snapshot(bad, PASS)


def test_import_refuses_existing_control_plane_and_cleans_up_only_its_own_files(data_dir, tmp_path):
    snap = tmp_path / "snap.syrus"
    failover.export_snapshot(data_dir, snap, PASS)
    with pytest.raises(failover.SnapshotError, match="already holds"):
        failover.import_snapshot(snap, data_dir, PASS)
    target = tmp_path / "standby"
    target.mkdir()
    (target / "unrelated.txt").write_text("keep me")
    with pytest.raises(failover.SnapshotError):
        failover.import_snapshot(snap, target, "wrong passphrase!!")
    assert (target / "unrelated.txt").read_text() == "keep me"


def test_promote_and_demote_change_role_and_raise_epoch_monotonically(data_dir):
    assert failover.promote(data_dir)["epoch"] == 2
    assert failover.demote(data_dir) == {"role": "standby", "epoch": 2}
    assert failover.promote(data_dir)["epoch"] == 3
    key = _control(data_dir)
    db = Database(data_dir / "syrus.db")
    events = [e["event"] for e in db.audit_list(20)]
    assert events.count("control.promoted") == 2 and "control.demoted" in events
    assert db.audit_verify(lambda p, s: crypto.verify(crypto.public_b64(key), p, s))["ok"]
    db.close()


def test_standby_is_read_only_and_refuses_device_sessions(data_dir):
    failover.demote(data_dir)
    app = create_app(data_dir, planner=FakePlanner())
    admin = {"Authorization": "Bearer " + (data_dir / "admin_token").read_text().strip()}
    with TestClient(app) as client:
        assert client.get("/v1/control").json()["role"] == "standby"
        assert client.get("/v1/devices", headers=admin).status_code == 200
        r = client.post("/v1/tasks/direct", headers=admin,
                        json={"device": "laptop", "capability": "system.info", "args": {}})
        assert r.status_code == 503 and "promote" in r.json()["detail"]
        assert client.post("/v1/admin/enrollment-tokens", headers=admin, json={}).status_code == 503
        assert client.post("/v1/session", headers=admin).status_code == 200      # sign-in still works
        with client.websocket_connect("/v1/agent/ws") as ws:
            assert ws.receive_json()["error"] == "standby control plane"


# ------------------------------------------------------------- agent fencing
def _agent(tmp_path: Path, control) -> Agent:
    d = tmp_path / "agent"
    d.mkdir()
    crypto.save_private_key(crypto.generate_identity(), d / "agent_ed25519.pem")
    (d / "agent.json").write_text(json.dumps({
        "server": "https://localhost:8443", "device_id": "dev_test", "name": "t",
        "control_public_key": crypto.public_b64(control), "roots": [], "commands": {}}))
    return Agent(d)


def _challenge(control, epoch: int, nonce: str = "n1", sign_with=None) -> dict:
    statement = failover.epoch_statement(epoch, nonce)
    return {"type": "challenge", "nonce": nonce, "epoch": epoch,
            "epoch_sig": crypto.sign(sign_with or control, statement)}


def _job(control, epoch: int | None, job_id: str) -> dict:
    now = time.time()
    job = {"job_id": job_id, "device_id": "dev_test", "capability": "system.info", "args": {},
           "issued_at": now, "expires_at": now + 60}
    if epoch is not None:
        job["epoch"] = epoch
    job["authorization"] = {"purpose": "syrus-execution-grant", "job_id": job_id, "device_id": "dev_test",
                            "capability": "system.info", "args": {}, "expires_at": job["expires_at"],
                            "policy_effect": "allow"}
    return {"job": job, "sig": crypto.sign(control, job)}


def test_agent_follows_the_newest_epoch_and_fences_the_old_primary(tmp_path):
    control = crypto.generate_identity()
    agent = _agent(tmp_path, control)
    agent._check_session_epoch(_challenge(control, 1))
    assert agent._check_job(_job(control, None, "job_legacy"))      # pre-epoch jobs count as epoch 1
    agent._check_session_epoch(_challenge(control, 2))              # talked to the promoted standby
    assert agent.known_epoch == 2
    with pytest.raises(StaleControlPlane):
        agent._check_session_epoch(_challenge(control, 1))          # old primary is refused
    with pytest.raises(HostError, match="superseded"):
        agent._check_job(_job(control, 1, "job_old"))               # and so are its jobs
    with pytest.raises(HostError, match="superseded"):
        agent._check_job(_job(control, None, "job_old2"))
    assert agent._check_job(_job(control, 2, "job_new"))
    assert Agent(agent.dir).known_epoch == 2                        # survives an agent restart
    assert agent._check_job(_job(control, 3, "job_newer"))          # a signed newer job raises it
    assert agent.known_epoch == 3


def test_forged_epoch_claims_are_rejected(tmp_path):
    control = crypto.generate_identity()
    agent = _agent(tmp_path, control)
    with pytest.raises(ConnectionError, match="signature"):
        agent._check_session_epoch(_challenge(control, 50, sign_with=crypto.generate_identity()))
    with pytest.raises(ConnectionError, match="signature"):
        agent._check_session_epoch({**_challenge(control, 50), "nonce": "replayed-other-nonce"})
    with pytest.raises(ConnectionError, match="invalid epoch"):
        agent._check_session_epoch({"type": "challenge", "nonce": "n", "epoch": True})
    assert agent.known_epoch == 0
