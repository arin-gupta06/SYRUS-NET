from __future__ import annotations

import time
import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.server.app import create_app
from syrus.server.db import Database
from syrus.server.world import EventBus, WorldError, WorldModel

from conftest import FakeHub, FakePlanner


def test_facts_are_expiring_and_source_scoped(tmp_path):
    db = Database(tmp_path / "world.db")
    world = WorldModel(db)
    system = world.observe("device:laptop", "presence", {"online": True}, source="system", ttl_s=60)
    external = world.observe("device:laptop", "presence", {"online": False}, source="external",
                             confidence=0.4, ttl_s=60)
    assert system["id"] != external["id"]
    assert len(world.facts("device:laptop", "presence")) == 2
    assert world.get("device:laptop", "presence", source="system")["value"] == {"online": True}
    assert world.get("device:laptop", "presence", source="external")["value"] == {"online": False}
    trusted = world.facts("device:laptop", "presence", trusted_only=True)
    assert len(trusted) == 1 and trusted[0]["source"] == "system"

    world.observe("device:laptop", "telemetry", {"cpu": 4}, source="system", ttl_s=1)
    time.sleep(1.05)
    assert world.get("device:laptop", "telemetry") is None
    assert world.purge_expired() >= 1


def test_fact_validation_and_redaction(tmp_path):
    db = Database(tmp_path / "world2.db")
    world = WorldModel(db)
    with pytest.raises(WorldError):
        world.observe("bad subject", "presence", {})
    with pytest.raises(WorldError):
        world.observe("device:x", "presence", {}, source="attacker")
    with pytest.raises(WorldError):
        world.observe("device:x", "presence", {}, sensitivity="secret")
    fact = world.observe("device:x", "credential_note", {"api_key": "abc", "text": "ghp_" + "a" * 36},
                         source="owner", sensitivity="sensitive", ttl_s=60)
    assert fact["value"]["api_key"] == "[REDACTED_SECRET]"
    stored = world.get("device:x", "credential_note", source="owner")
    assert stored["value"]["api_key"] == "[REDACTED_SECRET]"
    assert "ghp_" not in stored["value"]["text"]


def test_events_are_persistent_and_subscribers_are_isolated(tmp_path):
    db = Database(tmp_path / "events.db")
    world = WorldModel(db)
    bus = EventBus(world)
    seen = []
    unsubscribe = bus.subscribe("test.event", lambda event: seen.append(event["data"]["n"]))

    def bad_subscriber(event):
        raise RuntimeError("subscriber failure must not break publish")

    bus.subscribe("test.event", bad_subscriber)
    bus.publish("test.event", "test:1", {"n": 1}, source="system")
    assert seen == [1]
    events = world.events(subject="test:1")
    assert len(events) == 1 and events[0]["data"] == {"n": 1}
    unsubscribe()
    bus.publish("test.event", "test:1", {"n": 2})
    assert seen == [1]
    reopened = WorldModel(db)
    assert len(reopened.events(subject="test:1")) == 2


def test_world_api(data_dir):
    app = create_app(data_dir, planner=FakePlanner())
    token = (data_dir / "admin_token").read_text().strip()
    headers = {"Authorization": f"Bearer {token}"}
    with TestClient(app, base_url="https://testserver") as client:
        r = client.post("/v1/world/facts", headers=headers, json={
            "subject": "user:owner", "predicate": "preference",
            "value": {"theme": "dark"}, "sensitivity": "personal", "ttl_s": 3600})
        assert r.status_code == 201, r.text
        fact = r.json()
        assert fact["source"] == "owner"
        assert client.get("/v1/world", headers=headers).json()["count"] >= 1
        assert client.get("/v1/world/facts", headers=headers,
                          params={"subject": "user:owner"}).json()[0]["id"] == fact["id"]
        assert client.get("/v1/events", headers=headers).json()[0]["type"] == "world.fact_asserted"
        assert client.delete(f"/v1/world/facts/{fact['id']}", headers=headers).json()["removed"]
        assert client.get("/v1/world/facts", headers=headers,
                          params={"subject": "user:owner"}).json() == []


@pytest.mark.asyncio
async def test_task_facts_reach_world(data_dir):
    from syrus.server.db import Database
    from syrus.server.world import WorldModel
    from syrus.server.orchestrator import Orchestrator
    from syrus.server.policy import PolicyEngine

    db = Database(data_dir / "taskworld.db")
    world = WorldModel(db)
    db.add_device("laptop", "test", "A" * 43 + "=", [], [{"name": "system.info", "meta": {}}])
    orch = Orchestrator(db, FakeHub(), PolicyEngine({"default": "deny", "rules": [
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"}]}), FakePlanner(), world=world)
    task = orch.submit_direct("laptop", "system.info", {})
    done = None
    for _ in range(200):
        done = db.get_task(task["id"])
        if done and done["finished_at"]:
            break
        await asyncio.sleep(0.005)
    assert done is not None and done["finished_at"]
    status = world.get(f"task:{task['id']}", "status")
    assert status is not None
    assert status["value"]["status"] == done["status"]


@pytest.mark.asyncio
async def test_hub_world_presence_and_telemetry(data_dir):
    from syrus.server.db import Database
    from syrus.server.world import WorldModel
    from syrus.server.hub import Hub
    from syrus.common import crypto

    db = Database(data_dir / "hubworld.db")
    world = WorldModel(db)
    hub = Hub(db, crypto.generate_identity(), world=world)
    assert hub.world is world
    # World updates are best-effort and must not break dispatch when no connection exists.
    result = await hub.dispatch("missing", "system.info", {})
    assert result["ok"] is False
    assert world.get("device:missing", "presence") is None
