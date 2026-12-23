from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from syrus.server.models import (
    HttpOllamaClient,
    ModelBroker,
    ModelRegistry,
    ModelUnavailable,
)


CONFIG = {
    "roles": {
        "planner": ["qwen3:8b", "deepseek-r1:8b", "cloud:latest"],
        "coder": ["qwen2.5-coder:latest", "qwen3:8b"],
        "embedding": ["nomic-embed-text:latest"],
    },
    "models": {
        "qwen3:8b": {"roles": ["planner"], "local": True, "enabled": True},
        "deepseek-r1:8b": {"roles": ["planner"], "local": True, "enabled": False},
        "qwen2.5-coder:latest": {"roles": ["coder"], "local": True, "enabled": True},
        "nomic-embed-text:latest": {"roles": ["embedding"], "local": True, "enabled": True},
        "cloud:latest": {"roles": ["planner"], "local": False, "enabled": True},
    },
}


def _registry(tmp_path: Path) -> ModelRegistry:
    path = tmp_path / "models.json"
    path.write_text(json.dumps(CONFIG))
    return ModelRegistry.from_file(path)


def _installed() -> list[dict[str, Any]]:
    return [
        {"name": "qwen3:8b", "digest": "abc", "size": 5_000_000_000,
         "details": {"context_length": 40960}, "capabilities": ["completion", "tools"]},
        {"name": "deepseek-r1:8b", "digest": "def", "size": 5_000_000_000,
         "details": {"context_length": 32768}, "capabilities": ["completion"]},
        {"name": "qwen2.5-coder:latest", "digest": "ghi", "size": 4_700_000_000,
         "details": {"context_length": 32768}, "capabilities": ["completion"]},
        {"name": "nomic-embed-text:latest", "digest": "jkl", "size": 274_000_000,
         "details": {"context_length": 2048}, "capabilities": ["embedding"]},
        {"name": "cloud:latest", "digest": "mno", "size": 0, "remote_host": "https://ollama.com",
         "details": {"context_length": 131072}, "capabilities": ["completion", "tools"]},
        {"name": "surprise:latest", "digest": "pqr", "size": 1_000_000_000,
         "details": {}, "capabilities": ["completion"]},
    ]


class FakeOllama:
    def __init__(self, installed=None, responses=None, embedding=None):
        self.installed = installed or []
        self.responses = list(responses or [])
        self.embedding = embedding or [0.1, 0.2]
        self.chat_calls: list[dict[str, Any]] = []
        self.embed_calls: list[tuple[str, str]] = []

    async def list_models(self):
        return self.installed

    async def chat(self, model, messages, *, json_schema=None, think=False, options=None):
        self.chat_calls.append({"model": model, "messages": messages, "schema": json_schema,
                                "think": think, "options": options})
        if not self.responses:
            raise AssertionError("no fake response configured")
        return {"message": {"content": self.responses.pop(0)}}

    async def embed(self, model, text):
        self.embed_calls.append((model, text))
        return self.embedding


def test_sync_marks_availability_and_disables_unknown_models(tmp_path):
    registry = _registry(tmp_path)
    registry.sync(_installed())
    assert registry.models["qwen3:8b"].available is True
    assert registry.models["qwen3:8b"].digest == "abc"
    assert registry.models["deepseek-r1:8b"].available is True
    assert registry.models["deepseek-r1:8b"].enabled is False
    assert registry.models["surprise:latest"].enabled is False
    assert registry.models["surprise:latest"].available is True


def test_resolve_prefers_enabled_local_and_does_not_fallback_to_remote(tmp_path):
    registry = _registry(tmp_path)
    registry.sync(_installed())
    assert registry.resolve("planner").name == "qwen3:8b"
    # Remove the local planner and ensure a remote candidate is not silently used.
    registry.models.pop("qwen3:8b")
    with pytest.raises(ModelUnavailable, match="remote models are disabled"):
        registry.resolve("planner")
    assert registry.resolve("planner", allow_remote=True).name == "cloud:latest"


def test_unknown_models_are_not_enabled_by_default(tmp_path):
    registry = _registry(tmp_path)
    registry.sync(_installed())
    assert registry.models["surprise:latest"].enabled is False
    with pytest.raises(ModelUnavailable):
        registry.resolve("surprise-role")


@pytest.mark.asyncio
async def test_broker_routes_roles_and_uses_local_planner(tmp_path):
    registry = _registry(tmp_path)
    ollama = FakeOllama(_installed(), responses=[json.dumps({"clarification": None, "steps": []})])
    broker = ModelBroker(registry, ollama)
    plan = await broker.plan("do something", {"devices": []})
    assert plan == {"clarification": None, "steps": []}
    assert ollama.chat_calls[0]["model"] == "qwen3:8b"
    assert ollama.chat_calls[0]["think"] is False

    ollama.responses.append("patch")
    result = await broker.generate("coder", "write a function")
    assert result["model"] == "qwen2.5-coder:latest"
    assert result["content"] == "patch"

    result = await broker.embed("remember this")
    assert result["model"] == "nomic-embed-text:latest"
    assert ollama.embed_calls == [("nomic-embed-text:latest", "remember this")]


@pytest.mark.asyncio
async def test_broker_refuses_remote_without_global_and_per_call_permission(tmp_path):
    registry = _registry(tmp_path)
    registry.role_candidates["planner"] = ["cloud:latest"]
    registry.models = {"cloud:latest": registry.models["cloud:latest"]}
    ollama = FakeOllama(_installed(), responses=["ok"])
    local_only = ModelBroker(registry, ollama, allow_remote=False)
    with pytest.raises(ModelUnavailable, match="remote models are disabled"):
        await local_only.generate("planner", "public question", allow_remote=True)

    remote_allowed = ModelBroker(registry, ollama, allow_remote=True)
    with pytest.raises(ModelUnavailable, match="remote models are disabled"):
        await remote_allowed.generate("planner", "private question", allow_remote=False)
    result = await remote_allowed.generate("planner", "public question", allow_remote=True)
    assert result["model"] == "cloud:latest"


@pytest.mark.asyncio
async def test_broker_audit_does_not_store_prompt(tmp_path, data_dir):
    from syrus.server.db import Database

    registry = _registry(tmp_path)
    ollama = FakeOllama(_installed(), responses=[json.dumps({"clarification": "no", "steps": []})])
    db = Database(data_dir / "audit.db")
    broker = ModelBroker(registry, ollama, db=db)
    await broker.plan("secret intent", {"devices": []})
    event = db.audit_list(1)[0]
    assert event["event"] == "model.selected"
    assert event["data"]["model"] == "qwen3:8b"
    assert "secret intent" not in json.dumps(event["data"])
    assert len(event["data"]["prompt_sha256"]) == 64


def test_http_client_is_constructed_without_network_access():
    client = HttpOllamaClient("http://127.0.0.1:11434")
    assert client.base_url == "http://127.0.0.1:11434"
