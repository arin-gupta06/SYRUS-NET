"""Model registry and Ollama broker for role-based, local-first model serving.

Models are workers, never authorities. Selection is constrained by role, install
availability, enablement and the local-only data policy. Every model result is
validated by the orchestrator before it can affect a device or agent.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import httpx

from ..common.crypto import sha256_hex, canonical
from .db import Database
from .planner import PLAN_SCHEMA, PlannerError, parse_plan_content


class ModelError(RuntimeError):
    pass


class ModelUnavailable(ModelError):
    pass


@dataclass(frozen=True)
class ModelSpec:
    name: str
    roles: tuple[str, ...] = ()
    local: bool = True
    enabled: bool = True
    available: bool = False
    digest: str | None = None
    size_bytes: int | None = None
    context_length: int | None = None
    capabilities: tuple[str, ...] = ()
    remote_host: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "name": self.name, "roles": list(self.roles), "local": self.local,
            "enabled": self.enabled, "available": self.available, "digest": self.digest,
            "size_bytes": self.size_bytes, "context_length": self.context_length,
            "capabilities": list(self.capabilities), "remote_host": self.remote_host,
        }


@dataclass
class ModelRegistry:
    role_candidates: dict[str, list[str]] = field(default_factory=dict)
    models: dict[str, ModelSpec] = field(default_factory=dict)

    @classmethod
    def from_file(cls, path: Path) -> "ModelRegistry":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        models: dict[str, ModelSpec] = {}
        for name, spec in (raw.get("models") or {}).items():
            if not isinstance(spec, dict):
                continue
            models[name] = ModelSpec(
                name=name,
                roles=tuple(spec.get("roles", [])),
                local=bool(spec.get("local", True)),
                enabled=bool(spec.get("enabled", True)),
                context_length=spec.get("context_length"),
            )
        roles = {role: list(names) for role, names in (raw.get("roles") or {}).items()
                 if isinstance(names, list)}
        return cls(role_candidates=roles, models=models)

    def sync(self, installed: list[dict[str, Any]]) -> None:
        """Refresh runtime availability from Ollama /api/tags data."""
        seen: set[str] = set()
        for item in installed:
            name = item.get("name")
            if not isinstance(name, str):
                continue
            seen.add(name)
            old = self.models.get(name)
            details = item.get("details") or {}
            remote_host = item.get("remote_host")
            self.models[name] = ModelSpec(
                name=name,
                roles=old.roles if old else (),
                local=(old.local if old else True) and remote_host is None,
                enabled=old.enabled if old else False,  # unknown models are opt-in
                available=True,
                digest=item.get("digest"),
                size_bytes=item.get("size"),
                context_length=details.get("context_length") or (old.context_length if old else None),
                capabilities=tuple(item.get("capabilities") or ()),
                remote_host=remote_host,
            )
        for name, spec in list(self.models.items()):
            if name not in seen:
                self.models[name] = ModelSpec(
                    name=spec.name, roles=spec.roles, local=spec.local, enabled=spec.enabled,
                    available=False, digest=spec.digest, size_bytes=spec.size_bytes,
                    context_length=spec.context_length, capabilities=spec.capabilities,
                    remote_host=spec.remote_host,
                )

    def candidates(self, role: str) -> list[str]:
        names = list(self.role_candidates.get(role, []))
        # Also honor roles declared on individual models.
        names += [name for name, spec in self.models.items()
                  if role in spec.roles and name not in names]
        return names

    def resolve(self, role: str, *, allow_remote: bool = False,
                require_available: bool = True) -> ModelSpec:
        reasons: list[str] = []
        for name in self.candidates(role):
            spec = self.models.get(name)
            if spec is None:
                continue
            if not spec.enabled:
                reasons.append(f"{name} disabled")
                continue
            if require_available and not spec.available:
                reasons.append(f"{name} not installed/reachable")
                continue
            if not spec.local and not allow_remote:
                reasons.append(f"{name} is remote and remote models are disabled")
                continue
            return spec
        detail = "; ".join(reasons) if reasons else "no candidates configured"
        raise ModelUnavailable(f"no usable model for role '{role}': {detail}")

    def public(self) -> dict[str, Any]:
        return {
            "roles": self.role_candidates,
            "models": [spec.public() for spec in self.models.values()],
        }


class OllamaClientLike(Protocol):
    async def list_models(self) -> list[dict[str, Any]]: ...

    async def chat(self, model: str, messages: list[dict[str, str]], *, json_schema: Any = None,
                   think: bool = False, options: dict[str, Any] | None = None) -> dict[str, Any]: ...

    async def embed(self, model: str, text: str) -> list[float]: ...


class HttpOllamaClient:
    def __init__(self, base_url: str = "http://127.0.0.1:11434", timeout_s: float = 240.0):
        self.base_url = base_url.rstrip("/")
        self.timeout_s = timeout_s

    async def list_models(self) -> list[dict[str, Any]]:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.get(f"{self.base_url}/api/tags")
                r.raise_for_status()
                return r.json().get("models", [])
        except httpx.HTTPError as exc:
            raise ModelUnavailable(f"cannot reach Ollama at {self.base_url}: {exc}") from exc

    async def chat(self, model: str, messages: list[dict[str, str]], *, json_schema: Any = None,
                   think: bool = False, options: dict[str, Any] | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": model, "messages": messages, "stream": False, "think": think,
            "options": options or {"temperature": 0, "num_ctx": 8192},
        }
        if json_schema is not None:
            body["format"] = json_schema
        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                r = await client.post(f"{self.base_url}/api/chat", json=body)
                r.raise_for_status()
                return r.json()
        except httpx.HTTPError as exc:
            raise ModelUnavailable(f"model server unreachable or failed ({self.base_url}): {exc}") from exc

    async def embed(self, model: str, text: str) -> list[float]:
        try:
            async with httpx.AsyncClient(timeout=self.timeout_s) as client:
                r = await client.post(f"{self.base_url}/api/embed", json={"model": model, "input": text})
                r.raise_for_status()
                data = r.json()
                embeddings = data.get("embeddings")
                if not isinstance(embeddings, list) or not embeddings:
                    raise ModelError("Ollama returned no embedding")
                return embeddings[0]
        except httpx.HTTPError as exc:
            raise ModelUnavailable(f"embedding server unreachable or failed: {exc}") from exc


class ModelBroker:
    """Planner-compatible front end that chooses a model for each role."""

    def __init__(self, registry: ModelRegistry, client: OllamaClientLike,
                 db: Database | None = None, allow_remote: bool = False):
        self.registry = registry
        self.client = client
        self.db = db
        self.allow_remote = allow_remote
        self._refreshed = False

    async def refresh(self) -> dict[str, Any]:
        installed = await self.client.list_models()
        self.registry.sync(installed)
        self._refreshed = True
        return self.registry.public()

    async def _ensure_refreshed(self) -> None:
        if not self._refreshed:
            await self.refresh()

    def _audit_selection(self, role: str, spec: ModelSpec, prompt: str) -> None:
        if self.db is None:
            return
        self.db.audit("model-router", "model.selected", {
            "role": role, "model": spec.name, "digest": spec.digest,
            "local": spec.local, "prompt_sha256": sha256_hex(canonical(prompt)),
        })

    async def select(self, role: str, *, allow_remote: bool = False) -> ModelSpec:
        await self._ensure_refreshed()
        return self.registry.resolve(role, allow_remote=allow_remote and self.allow_remote)

    async def plan(self, intent: str, devices: list[dict[str, Any]] | dict[str, Any],
                   feedback: str | None = None,
                   previous_plan: dict[str, Any] | None = None) -> dict[str, Any]:
        from .planner import SYSTEM_PROMPT, relevant_capabilities

        spec = await self.select("planner", allow_remote=False)
        registry = devices if isinstance(devices, dict) else {"devices": devices}
        registry = {**registry, "capabilities": relevant_capabilities(registry)}
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT + "\n\nREGISTRY:\n" + json.dumps(
                registry, separators=(",", ":"))},
            {"role": "user", "content": intent},
        ]
        if previous_plan is not None:
            messages.append({"role": "assistant", "content": json.dumps(previous_plan)})
        if feedback:
            messages.append({"role": "user", "content":
                             "Your previous plan was rejected by the validator:\n" + feedback +
                             "\nReturn a corrected plan using only valid devices, capabilities and arguments."})
        self._audit_selection("planner", spec, intent)
        response = await self.client.chat(
            spec.name, messages, json_schema=PLAN_SCHEMA,
            think=False, options={"temperature": 0, "num_ctx": 8192})
        try:
            content = response["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ModelError("model response did not contain message content") from exc
        return parse_plan_content(content)

    async def generate(self, role: str, prompt: str, *, system: str | None = None,
                       json_schema: Any = None, allow_remote: bool = False) -> dict[str, Any]:
        """Generate an artifact for a role; the caller must validate the result."""
        spec = await self.select(role, allow_remote=allow_remote)
        messages = ([{"role": "system", "content": system}] if system else []) + [
            {"role": "user", "content": prompt}]
        self._audit_selection(role, spec, prompt)
        response = await self.client.chat(spec.name, messages, json_schema=json_schema,
                                          think=False, options={"temperature": 0})
        try:
            content = response["message"]["content"]
        except (KeyError, TypeError) as exc:
            raise ModelError("model response did not contain message content") from exc
        return {"model": spec.name, "digest": spec.digest, "local": spec.local, "content": content}

    async def embed(self, text: str, *, allow_remote: bool = False) -> dict[str, Any]:
        spec = await self.select("embedding", allow_remote=allow_remote)
        self._audit_selection("embedding", spec, text)
        return {"model": spec.name, "digest": spec.digest, "embedding": await self.client.embed(spec.name, text)}
