from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from syrus.agent.host import HostError
from syrus.agent.runtime import Agent
from syrus.common import crypto


def _agent(tmp_path: Path):
    d = tmp_path / "agent"
    d.mkdir()
    key = crypto.generate_identity()
    control = crypto.generate_identity()
    crypto.save_private_key(key, d / "agent_ed25519.pem")
    cfg = {"server": "https://localhost:8443", "device_id": "dev_test", "name": "test",
           "control_public_key": crypto.public_b64(control), "roots": [], "commands": {}}
    (d / "agent.json").write_text(json.dumps(cfg))
    return d, key, control


def _job(key, control, capability="system.info", args=None, policy="allow", approval=None, **overrides):
    now = time.time()
    job = {"job_id": "job_test1", "device_id": "dev_test", "capability": capability, "args": args or {},
           "issued_at": now, "expires_at": now + 120}
    job["authorization"] = {"purpose": "syrus-execution-grant", "job_id": job["job_id"],
                            "device_id": "dev_test", "capability": capability, "args": args or {},
                            "expires_at": job["expires_at"], "task_id": "tsk_test", "step_id": "s1",
                            "attempt": 1, "policy_effect": policy, "policy_rule": "test",
                            "approval_id": approval}
    job.update(overrides)
    return {"job": job, "sig": crypto.sign(control, job)}


def test_valid_job_and_replay_protection_survives_restart(tmp_path):
    d, key, control = _agent(tmp_path)
    agent = Agent(d)
    msg = _job(key, control)
    assert agent._check_job(msg)["job_id"] == "job_test1"
    with pytest.raises(HostError, match="replay"):
        agent._check_job(msg)
    restarted = Agent(d)
    with pytest.raises(HostError, match="replay"):
        restarted._check_job(msg)
    assert (d / "replay.json").exists()


def test_tampered_or_wrong_device_job_rejected(tmp_path):
    d, key, control = _agent(tmp_path)
    agent = Agent(d)
    msg = _job(key, control)
    msg["job"]["capability"] = "exec.run"
    with pytest.raises(HostError, match="signature"):
        agent._check_job(msg)
    with pytest.raises(HostError, match="different device"):
        agent._check_job(_job(key, control, device_id="dev_other"))
    with pytest.raises(HostError, match="expired"):
        agent._check_job(_job(key, control, expires_at=time.time() - 1))


def test_grant_must_match_and_include_required_approval(tmp_path):
    d, key, control = _agent(tmp_path)
    agent = Agent(d)
    msg = _job(key, control)
    msg["job"]["authorization"]["args"] = {"different": True}
    # Re-sign the job so only the semantic binding check can reject it.
    msg["sig"] = crypto.sign(control, msg["job"])
    with pytest.raises(HostError, match="does not match"):
        agent._check_job(msg)

    msg = _job(key, control, capability="exec.run", args={"command_id": "hostname"}, policy="confirm")
    with pytest.raises(HostError, match="no approval"):
        agent._check_job(msg)
    msg = _job(key, control, capability="exec.run", args={"command_id": "hostname"}, policy="confirm",
               approval="apr_123")
    assert agent._check_job(msg)["capability"] == "exec.run"


def test_missing_grant_rejected(tmp_path):
    d, key, control = _agent(tmp_path)
    agent = Agent(d)
    msg = _job(key, control)
    del msg["job"]["authorization"]
    msg["sig"] = crypto.sign(control, msg["job"])
    with pytest.raises(HostError, match="missing its execution authorization"):
        agent._check_job(msg)
