from __future__ import annotations

import time
from pathlib import Path

import pytest

from syrus.common.redaction import redact_text, redact_value
from syrus.server.db import Database
from syrus.server.orchestrator import Orchestrator
from syrus.server.policy import PolicyEngine

from conftest import FakeHub, FakePlanner


def test_secret_redaction_patterns():
    token = "ghp_" + "a" * 36
    assert token not in redact_text(f"token={token}")
    assert "[REDACTED_SECRET]" in redact_text(f"Authorization: Bearer {'b' * 30}")
    private = "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----"
    assert "abc123" not in redact_text(private)
    obj = redact_value({"api_key": "short", "nested": {"password": "hunter2"}, "safe": "hello"})
    assert obj["api_key"] == "[REDACTED_SECRET]"
    assert obj["nested"]["password"] == "[REDACTED_SECRET]"
    assert obj["safe"] == "hello"


def test_audit_and_task_storage_are_redacted(tmp_path):
    db = Database(tmp_path / "redact.db")
    secret = "ghp_" + "c" * 36
    db.audit("test", "secret.event", {"token": secret, "note": f"value {secret}"})
    row = db.audit_list(1)[0]
    assert row["data"]["token"] == "[REDACTED_SECRET]"
    assert secret not in row["data"]["note"]
    assert db.audit_verify()["ok"] is True

    db.save_task({"id": "tsk_secret", "kind": "direct", "intent": f"use {secret}",
                  "status": "completed", "created_at": time.time(), "finished_at": time.time(),
                  "steps": [{"id": "s1", "result": {"api_key": "abc", "text": secret}}]})
    task = db.get_task("tsk_secret")
    assert secret not in task["intent"]
    assert task["steps"][0]["result"]["api_key"] == "[REDACTED_SECRET]"
    assert secret not in task["steps"][0]["result"]["text"]


def _policy() -> PolicyEngine:
    return PolicyEngine({"default": "deny", "rules": [
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
        {"name": "confirm", "match": {"risk": ["medium", "high"]}, "effect": "confirm"},
    ]})


def _device(db: Database):
    return db.add_device("laptop", "test", "A" * 43 + "=", [], [
        {"name": "system.info", "meta": {}}, {"name": "fs.read", "meta": {"roots": ["C:\\tmp"]}}])


def _grant(db: Database, device_id: str):
    return db.create_consent_grant("device", device_id, "fs.read", {"path_prefix": "C:/tmp"},
                                   "read reports", "test", time.time() + 3600, None)


def test_untrusted_content_cannot_use_grant_without_approval(data_dir):
    db = Database(data_dir / "taint.db")
    device = _device(db)
    _grant(db, device["id"])
    orch = Orchestrator(db, FakeHub(), _policy(), FakePlanner())

    owner = orch.dry_run_target("device", "laptop", "fs.read", {"path": "C:/tmp/a"}, "owner")
    assert owner["would_use_grant"] is True
    assert owner["requires_approval"] is False

    for taint in ("untrusted", "external", "tool_output", "model"):
        preview = orch.dry_run_target("device", "laptop", "fs.read", {"path": "C:/tmp/a"}, taint)
        assert preview["would_use_grant"] is False
        assert preview["requires_approval"] is True


@pytest.mark.asyncio
async def test_model_proposed_medium_risk_waits_for_approval(data_dir):
    db = Database(data_dir / "model_taint.db")
    device = _device(db)
    _grant(db, device["id"])
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "laptop", "agent": None, "capability": "fs.read",
        "args": {"path": "C:/tmp/a"}, "depends_on": [], "purpose": "read"}]}
    hub = FakeHub()
    orch = Orchestrator(db, hub, _policy(), FakePlanner([plan]))
    task = orch.submit_intent("read the file")
    import asyncio
    end = asyncio.get_running_loop().time() + 3
    while asyncio.get_running_loop().time() < end:
        current = db.get_task(task["id"])
        if current and (current["status"] == "awaiting_approval" or current["finished_at"]):
            break
        await asyncio.sleep(0.01)
    assert current["status"] == "awaiting_approval"
    assert current["source_taint"] == "model"
    assert hub.calls == []
