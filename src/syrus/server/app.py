"""FastAPI control-plane application."""
from __future__ import annotations

import json
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response, WebSocket
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from ..common import crypto
from ..common.bluetooth import PresenceMonitor, discover_bluetooth
from ..common.capabilities import CATALOG, catalog_for_prompt
from ..common.discovery import discover_lan
from ..common.security import secure_path
from .consent import ConstraintError, validate_constraints
from .db import Database
from .goals import GoalEngine, GoalError
from .hub import Hub, sanitize_capabilities
from .memory import MemoryError, MemoryStore
from .models import HttpOllamaClient, ModelBroker, ModelRegistry
from ..common.wireguard import OverlayError, WireGuardAdapter, validate_public_key
from .orchestrator import Orchestrator, PlannerLike
from .orientation import OrientationBuilder, QdrantLocalIndex
from .overlay import Overlay
from .planner import Planner
from .policy import PolicyEngine
from .proactive import ProactiveEngine, ProactiveError
from .resilience import MetricsRegistry
from .scheduler import Scheduler, SchedulerError
from .ui import SESSION_COOKIE, add_ui, lookup_session
from .voice import VoicePermitError, VoicePermitService, format_approval_prompt
from .world import EventBus, WorldError, WorldModel

ENROLL_PURPOSE = "syrus-enroll"
MAX_TOKEN_TTL_S = 24 * 3600


class EnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
    os: str = Field(max_length=100)
    public_key: str = Field(max_length=100)
    proof: str = Field(max_length=200)
    capabilities: list[dict[str, Any]] = []
    # Optional WireGuard public key; when present it is covered by the proof signature.
    wg_public_key: str | None = Field(default=None, max_length=60)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tags: list[str] = []
    ttl_s: int = Field(default=900, ge=60, le=MAX_TOKEN_TTL_S)


class IntentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    intent: str = Field(min_length=3, max_length=2000)
    source_taint: str = Field(default="model", pattern=r"^(owner|trusted|model|untrusted|external|tool_output)$")
    context: list[dict[str, str]] | None = Field(default=None, max_length=8)


class DirectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    device: str
    capability: str
    args: dict[str, Any] = {}
    budget: dict[str, Any] | None = None
    source_taint: str = Field(default="owner", pattern=r"^(owner|trusted|model|untrusted|external|tool_output)$")


class AgentDirectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent: str
    capability: str
    args: dict[str, Any] = {}
    budget: dict[str, Any] | None = None
    source_taint: str = Field(default="owner", pattern=r"^(owner|trusted|model|untrusted|external|tool_output)$")


class GrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject_type: str = Field(pattern=r"^(device|agent)$")
    subject: str = Field(min_length=1, max_length=63)
    capability: str = Field(min_length=1, max_length=64)
    constraints: dict[str, Any] = {}
    purpose: str = Field(min_length=3, max_length=300)
    ttl_s: int = Field(default=3600, ge=60, le=30 * 24 * 3600)
    max_uses: int | None = Field(default=None, ge=1, le=100000)


class PlanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    plan: dict[str, Any]


class WorldFactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=128)
    predicate: str = Field(min_length=1, max_length=128)
    value: Any
    sensitivity: str = Field(default="personal", pattern=r"^(public|internal|personal|sensitive)$")
    ttl_s: int = Field(default=3600, ge=1, le=30 * 24 * 3600)
    provenance: dict[str, Any] = {}


class AgentTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
    host_device: str
    capabilities: list[dict[str, Any]] = []
    ttl_s: int = Field(default=900, ge=60, le=MAX_TOKEN_TTL_S)


class AgentEnrollRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=10, max_length=200)
    public_key: str = Field(max_length=100)
    proof: str = Field(max_length=200)
    capabilities: list[dict[str, Any]] = []


def hash_token(token: str) -> str:
    return crypto.sha256_hex(token.encode())


def create_app(data_dir: Path, planner: PlannerLike | None = None, approval_timeout_s: float = 300.0,
               overlay_adapter: WireGuardAdapter | None = None) -> FastAPI:
    data_dir = Path(data_dir)
    cfg = json.loads((data_dir / "config.json").read_text())
    admin_token = (data_dir / "admin_token").read_text().strip()
    control_key = crypto.load_private_key(data_dir / "control_ed25519.pem")
    control_pub = crypto.public_b64(control_key)

    data_protected = secure_path(data_dir)
    db = Database(data_dir / "syrus.db",
                  audit_signer=lambda payload: crypto.sign(control_key, payload))
    world = WorldModel(db)
    policy = PolicyEngine.load(data_dir / "policy.yaml")
    overlay = Overlay.load(data_dir, db, overlay_adapter)
    role, epoch = str(cfg.get("role", "primary")), int(cfg.get("epoch", 1))
    hub = Hub(db, control_key, world=world,
              session_guard=overlay.session_violation if overlay else None,
              epoch=epoch, active=role == "primary")
    model_broker: ModelBroker | None = None
    if planner is None:
        registry_name = cfg.get("model_registry", "models.json")
        registry_path = data_dir / registry_name
        if registry_path.exists():
            registry = ModelRegistry.from_file(registry_path)
            model_broker = ModelBroker(
                registry, HttpOllamaClient(cfg["ollama_url"]),
                db=db, allow_remote=bool(cfg.get("allow_remote_models", False)))
            planner = model_broker
        else:
            planner = Planner(cfg["ollama_url"], cfg["model"])
    assert planner is not None
    index = None
    try:
        index = QdrantLocalIndex(data_dir / "memory_index")
    except Exception as exc:
        db.audit("orientation", "vector_index.unavailable", {"error": type(exc).__name__})
    embedder = (lambda text: model_broker.embed(text, allow_remote=False)) if model_broker else None
    orientation = OrientationBuilder(db, embedder=embedder, index=index)
    orch = Orchestrator(db, hub, policy, planner,
                        approval_timeout_s=float(cfg.get("approval_timeout_s", approval_timeout_s)),
                        max_attempts=int(cfg.get("max_attempts", 3)),
                        max_target_concurrency=int(cfg.get("max_target_concurrency", 1)),
                        world=world, orientation=orientation)
    bus = EventBus(world)
    memory = MemoryStore(db)
    goals = GoalEngine(db, orch, world=world, bus=bus, memory=memory)
    proactive = ProactiveEngine(db, orch, bus, goals=goals)
    scheduler = Scheduler(
        db, bus, goals,
        poll_interval_s=float(cfg.get("scheduler_poll_interval_s", 1.0)),
        breaker_threshold=int(cfg.get("scheduler_breaker_threshold", 3)))
    voice = VoicePermitService(db, orch)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if model_broker is not None:
            try:
                await model_broker.refresh()
            except Exception as exc:
                db.audit("model-router", "refresh_failed", {"error": str(exc)[:300]})
        # A standby keeps restored tasks and approvals untouched until it is promoted.
        recovered = await orch.recover() if hub.active else []
        replayed_goals = goals.start() if hub.active else 0
        replayed_events = proactive.start() if hub.active else 0
        scheduler_result = scheduler.start() if hub.active else {}
        db.audit("server", "server.started", {"recovered_tasks": recovered,
                                               "replayed_goals": replayed_goals,
                                               "replayed_events": replayed_events,
                                               "scheduler": scheduler_result,
                                               "data_protected": data_protected,
                                               "role": role, "epoch": epoch})
        bus.publish("server.started", "system:control", {"recovered_tasks": recovered,
                                                           "replayed_goals": replayed_goals,
                                                           "replayed_events": replayed_events},
                    source="system", sensitivity="internal")
        yield
        await scheduler.close()
        proactive.close()
        goals.close()
        bus.close()
        await orch.shutdown()
        if index is not None:
            index.client.close()
        db.audit("server", "server.stopped", {})
        db.close()

    app = FastAPI(title="SYRUS-NET control plane", version="0.1.0", lifespan=lifespan)
    app.state.db, app.state.hub, app.state.orch = db, hub, orch
    app.state.world, app.state.bus = world, bus
    app.state.goals, app.state.proactive, app.state.scheduler, app.state.voice = (
        goals, proactive, scheduler, voice)
    app.state.memory = memory
    app.state.orientation = orientation
    metrics = MetricsRegistry()
    app.state.metrics = metrics
    presence = PresenceMonitor()
    app.state.presence = presence

    @app.middleware("http")
    async def standby_is_read_only(request: Request, call_next):
        # On a standby only reads and dashboard sign-in/out are allowed, so its copy of
        # the state cannot diverge from the primary's before promotion.
        if (not hub.active and request.method in ("POST", "PUT", "PATCH", "DELETE")
                and request.url.path not in ("/v1/session", "/v1/session/local", "/v1/session/logout")):
            return JSONResponse({"detail": "this control plane is a standby; promote it first "
                                           "(syrus failover promote)", "role": role, "epoch": epoch},
                                status_code=503)
        return await call_next(request)

    @app.get("/v1/control")
    async def control_status():
        return {"role": role, "epoch": epoch, "control_public_key": control_pub}

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "role": role, "epoch": epoch}

    @app.get("/readyz")
    async def readyz():
        db_ok = True
        try:
            db.list_devices()
        except Exception:
            db_ok = False
        breaker = getattr(planner, "breaker", None)
        planner_state = breaker.snapshot() if breaker is not None else {"name": "planner", "state": "unknown"}
        online_devices = len([d for d in db.list_devices() if hub.is_online(d["id"])]) if db_ok else 0
        ready = db_ok and hub.active
        body = {
            "ready": ready,
            "role": role,
            "epoch": epoch,
            "database": "ok" if db_ok else "error",
            "planner": planner_state,
            "online_devices": online_devices,
        }
        return JSONResponse(body, status_code=200 if ready else 503)

    def admin(request: Request, authorization: str | None = Header(default=None)) -> None:
        supplied = (authorization or "").removeprefix("Bearer ").strip()
        if supplied and secrets.compare_digest(supplied.encode(), admin_token.encode()):
            return
        if request.url.path == "/v1/session":
            raise HTTPException(401, "invalid admin token")
        sid = request.cookies.get(SESSION_COOKIE)
        session = lookup_session(sid) if sid else None
        if session is None:
            raise HTTPException(401, "invalid admin token")
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            csrf = request.headers.get("X-CSRF-Token", "")
            if not csrf or not secrets.compare_digest(csrf.encode(), session["csrf"].encode()):
                raise HTTPException(403, "invalid CSRF token")

    @app.get("/metrics", dependencies=[Depends(admin)])
    async def prometheus_metrics():
        devices = db.list_devices()
        online = sum(1 for d in devices if hub.is_online(d["id"]))
        pending_approvals = len(db.list_approvals(status="pending"))
        metrics.set_gauge("syrus_devices_total", float(len(devices)),
                          help_text="Total enrolled devices")
        metrics.set_gauge("syrus_devices_online", float(online),
                          help_text="Currently connected devices")
        metrics.set_gauge("syrus_approvals_pending", float(pending_approvals),
                          help_text="Pending human approvals")
        metrics.set_gauge("syrus_control_active", 1.0 if hub.active else 0.0,
                          help_text="1 if this control plane is primary, 0 if standby")
        breaker = getattr(planner, "breaker", None)
        if breaker is not None:
            snap = breaker.snapshot()
            state_val = {"closed": 0.0, "half_open": 1.0, "open": 2.0}.get(snap["state"], -1.0)
            metrics.set_gauge("syrus_planner_breaker_state", state_val,
                              help_text="0=closed, 1=half_open, 2=open")
            metrics.set_gauge("syrus_planner_breaker_failures_total", float(snap["total_failures"]),
                              help_text="Total planner failures observed by circuit breaker")
            metrics.set_gauge("syrus_planner_breaker_trips_total", float(snap["total_trips"]),
                              help_text="Total times planner circuit breaker tripped open")
        return PlainTextResponse(metrics.render_prometheus(),
                                 media_type="text/plain; version=0.0.4; charset=utf-8")

    # ------------------------------------------------------------ device-facing
    @app.post("/v1/enroll")
    async def enroll(req: EnrollRequest):
        proof_body = {"purpose": ENROLL_PURPOSE, "name": req.name, "public_key": req.public_key}
        if req.wg_public_key is not None:
            proof_body["wg_public_key"] = req.wg_public_key
        if not crypto.verify(req.public_key, proof_body, req.proof):
            raise HTTPException(400, "proof of key possession failed")
        if req.wg_public_key is not None:
            if overlay is None:
                raise HTTPException(400, "this control plane has no WireGuard overlay configured")
            try:
                validate_public_key(req.wg_public_key)
            except OverlayError as exc:
                raise HTTPException(400, str(exc)) from exc
            if db.find_overlay_peer_by_key(req.wg_public_key) or req.wg_public_key == overlay.public_key:
                raise HTTPException(409, "this WireGuard key is already registered")
        elif overlay is not None and overlay.cfg.get("require_overlay"):
            raise HTTPException(400, "this control plane requires a WireGuard key at enrollment")
        if db.find_device(req.name):
            raise HTTPException(409, "a device with that name already exists")
        tags = db.consume_token(hash_token(req.token))
        if tags is None:
            db.audit("server", "enroll.rejected", {"name": req.name})
            raise HTTPException(403, "enrollment token is invalid, expired or already used")
        dev = db.add_device(req.name, req.os, req.public_key, tags, sanitize_capabilities(req.capabilities))
        db.audit("server", "device.enrolled", {"device_id": dev["id"], "name": dev["name"], "tags": tags,
                                               "fingerprint": crypto.fingerprint(req.public_key)})
        resp: dict[str, Any] = {"device_id": dev["id"], "tags": tags, "control_public_key": control_pub}
        if req.wg_public_key is not None and overlay is not None:
            resp["overlay"] = overlay.add_peer(dev, req.wg_public_key)
        return resp

    @app.websocket("/v1/agent/ws")
    async def agent_ws(ws: WebSocket):
        await hub.handle_agent(ws)

    @app.websocket("/v1/agents/ws")
    async def eera_agent_ws(ws: WebSocket):
        await hub.handle_eera_agent(ws)

    @app.post("/v1/agents/enroll")
    async def enroll_agent(req: AgentEnrollRequest):
        if not crypto.verify(req.public_key, {"purpose": "syrus-agent-enroll",
                                              "public_key": req.public_key}, req.proof):
            raise HTTPException(400, "proof of key possession failed")
        token = db.consume_agent_token(hash_token(req.token))
        if token is None:
            raise HTTPException(403, "agent enrollment token is invalid, expired or already used")
        if db.find_agent(token["name"]):
            raise HTTPException(409, "an agent with that name already exists")
        host = db.get_device(token["host_device_id"])
        if host is None:
            raise HTTPException(400, "host device no longer exists")
        allowed = {c["name"] for c in json.loads(token["capabilities"])}
        offered = [c for c in sanitize_capabilities(req.capabilities) if c["name"] in allowed]
        agent = db.add_agent(token["name"], host["id"], req.public_key, offered)
        db.audit("server", "agent.enrolled", {"agent_id": agent["id"], "name": agent["name"],
                                               "host_device_id": host["id"],
                                               "fingerprint": crypto.fingerprint(req.public_key)})
        return {"agent_id": agent["id"], "name": agent["name"], "host_device_id": host["id"],
                "control_public_key": control_pub}

    # -------------------------------------------------------------- admin-facing
    @app.get("/v1/health")
    async def health():
        return {"ok": True, "time": time.time()}

    @app.post("/v1/admin/enrollment-tokens", dependencies=[Depends(admin)])
    async def new_token(req: TokenRequest):
        token = "syr_" + secrets.token_urlsafe(32)
        db.add_token(hash_token(token), req.tags, time.time() + req.ttl_s)
        db.audit("user", "enroll.token_created", {"tags": req.tags, "ttl_s": req.ttl_s})
        return {"token": token, "expires_in_s": req.ttl_s}

    @app.post("/v1/admin/agent-tokens", dependencies=[Depends(admin)])
    async def new_agent_token(req: AgentTokenRequest):
        host = db.find_device(req.host_device)
        if host is None or host["status"] != "active":
            raise HTTPException(400, "host device must be a registered active device")
        if db.find_agent(req.name):
            raise HTTPException(409, "an agent with that name already exists")
        token = "agt_" + secrets.token_urlsafe(32)
        db.add_agent_token(hash_token(token), req.name, host["id"],
                           sanitize_capabilities(req.capabilities), time.time() + req.ttl_s)
        db.audit("user", "agent.token_created", {"name": req.name, "host_device_id": host["id"]})
        return {"token": token, "expires_in_s": req.ttl_s}

    @app.get("/v1/agents", dependencies=[Depends(admin)])
    async def agents():
        return [{**{k: v for k, v in a.items() if k != "public_key"},
                 "fingerprint": crypto.fingerprint(a["public_key"]),
                 "online": hub.is_agent_online(a["id"])} for a in db.list_agents()]

    @app.post("/v1/agents/{ref}/revoke", dependencies=[Depends(admin)])
    async def revoke_agent(ref: str):
        agent = db.find_agent(ref)
        if agent is None:
            raise HTTPException(404, "no such agent")
        changed = db.revoke_agent(agent["id"])
        await hub.disconnect_agent(agent["id"], "agent revoked")
        db.audit("user", "agent.revoked", {"agent_id": agent["id"], "name": agent["name"]})
        return {"revoked": True, "was_active": changed}

    @app.get("/v1/devices", dependencies=[Depends(admin)])
    async def devices():
        return [{**{k: v for k, v in d.items() if k != "public_key"},
                 "fingerprint": crypto.fingerprint(d["public_key"]), "online": hub.is_online(d["id"])}
                for d in db.list_devices()]

    @app.post("/v1/devices/{ref}/revoke", dependencies=[Depends(admin)])
    async def revoke(ref: str):
        dev = db.find_device(ref)
        if dev is None:
            raise HTTPException(404, "no such device")
        changed = db.revoke_device(dev["id"])
        await hub.disconnect(dev["id"], "device revoked")
        if overlay is not None:
            overlay.remove_peer(dev["id"])
        for agent in db.list_agents():
            if agent["host_device_id"] == dev["id"] and agent["status"] == "active":
                await hub.disconnect_agent(agent["id"], "host device revoked")
                db.audit("user", "agent.disconnected", {"agent_id": agent["id"],
                                                         "reason": "host device revoked"})
        db.audit("user", "device.revoked", {"device_id": dev["id"], "name": dev["name"]})
        return {"revoked": True, "was_active": changed}

    @app.get("/v1/overlay", dependencies=[Depends(admin)])
    async def overlay_status():
        if overlay is None:
            return {"configured": False}
        return {"configured": True, **overlay.status()}

    @app.post("/v1/overlay/sync", dependencies=[Depends(admin)])
    async def overlay_sync():
        if overlay is None:
            raise HTTPException(400, "no WireGuard overlay configured")
        result = overlay.sync()
        db.audit("user", "overlay.synced", {"applied": result.applied, "detail": result.detail})
        return vars(result)

    @app.get("/v1/capabilities", dependencies=[Depends(admin)])
    async def capabilities():
        return catalog_for_prompt()

    @app.get("/v1/models", dependencies=[Depends(admin)])
    async def models():
        if model_broker is None:
            return {"registry": None, "allow_remote": False,
                    "note": "using legacy single-model planner"}
        return {"registry": model_broker.registry.public(),
                "allow_remote": model_broker.allow_remote}

    @app.post("/v1/models/refresh", dependencies=[Depends(admin)])
    async def refresh_models():
        if model_broker is None:
            raise HTTPException(400, "model registry is not configured")
        try:
            registry = await model_broker.refresh()
        except Exception as exc:
            raise HTTPException(503, str(exc)) from exc
        db.audit("user", "models.refreshed", {"available": [
            m["name"] for m in registry["models"] if m["available"]]})
        return {"registry": registry, "allow_remote": model_broker.allow_remote}

    @app.get("/v1/world", dependencies=[Depends(admin)])
    async def world_snapshot(subject: str | None = None, trusted_only: bool = False):
        facts = world.facts(subject=subject, trusted_only=trusted_only)
        grouped: dict[str, list[dict[str, Any]]] = {}
        for fact in facts:
            grouped.setdefault(fact["subject"], []).append(fact)
        return {"facts": grouped, "count": len(facts),
                "subjects": len(grouped)}

    @app.get("/v1/world/facts", dependencies=[Depends(admin)])
    async def world_facts(subject: str | None = None, predicate: str | None = None,
                          source: str | None = None, trusted_only: bool = False):
        return world.facts(subject=subject, predicate=predicate, source=source,
                           trusted_only=trusted_only)

    @app.post("/v1/world/facts", dependencies=[Depends(admin)], status_code=201)
    async def create_world_fact(req: WorldFactRequest):
        try:
            fact = world.observe(
                req.subject, req.predicate, req.value, source="owner", confidence=1.0,
                ttl_s=req.ttl_s, sensitivity=req.sensitivity,
                provenance={**req.provenance, "via": "api"},
                event_type="world.fact_asserted",
                event_data={"predicate": req.predicate, "sensitivity": req.sensitivity})
        except WorldError as exc:
            raise HTTPException(400, str(exc)) from exc
        db.audit("user", "world.fact_asserted", {"fact_id": fact["id"], "subject": req.subject,
                 "predicate": req.predicate, "sensitivity": req.sensitivity,
                 "expires_at": fact["expires_at"]})
        return fact

    @app.delete("/v1/world/facts/{fact_id}", dependencies=[Depends(admin)])
    async def delete_world_fact(fact_id: str):
        if not world.remove(fact_id):
            raise HTTPException(404, "no such fact")
        db.audit("user", "world.fact_removed", {"fact_id": fact_id})
        return {"removed": True}

    @app.post("/v1/world/purge-expired", dependencies=[Depends(admin)])
    async def purge_world():
        count = world.purge_expired()
        db.audit("user", "world.purged", {"count": count})
        return {"purged": count}

    @app.get("/v1/memory", dependencies=[Depends(admin)])
    async def memories(subject: str | None = None, kind: str | None = None,
                       trusted_only: bool = True, limit: int = 100):
        try:
            return memory.query(subject=subject, kind=kind, trusted_only=trusted_only, limit=limit)
        except MemoryError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/v1/memory/{memory_id}", dependencies=[Depends(admin)])
    async def delete_memory(memory_id: str):
        if not db.delete_memory(memory_id):
            raise HTTPException(404, "no such memory")
        db.audit("user", "memory.deleted", {"memory_id": memory_id})
        return {"deleted": True}

    @app.post("/v1/memory/{memory_id}/promote", dependencies=[Depends(admin)])
    async def promote_memory(memory_id: str, req: dict[str, Any]):
        target_kind = str(req.get("target_kind", "")).strip()
        try:
            promoted = memory.promote(
                memory_id,
                target_kind,
                subject=req.get("subject"),
                summary=req.get("summary"),
                sensitivity=req.get("sensitivity"),
                ttl_s=req.get("ttl_s"),
            )
        except LookupError as exc:
            raise HTTPException(404, str(exc)) from exc
        except MemoryError as exc:
            raise HTTPException(400, str(exc)) from exc
        db.audit("user", "memory.promoted", {
            "source_id": memory_id,
            "promoted_id": promoted["id"],
            "target_kind": target_kind,
        })
        return promoted

    @app.get("/v1/events", dependencies=[Depends(admin)])
    async def events(subject: str | None = None, event_type: str | None = None,
                     limit: int = 100, since: float | None = None):
        return world.events(subject=subject, event_type=event_type,
                            limit=min(max(limit, 1), 1000), since=since)

    @app.post("/v1/tasks", dependencies=[Depends(admin)], status_code=202)
    async def submit_intent(req: IntentRequest):
        try:
            return orch.submit_intent(req.intent, source_taint=req.source_taint, context=req.context)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/tasks/direct", dependencies=[Depends(admin)], status_code=202)
    async def submit_direct(req: DirectRequest):
        try:
            return orch.submit_direct(req.device, req.capability, req.args, req.budget,
                                      req.source_taint)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/tasks/agent", dependencies=[Depends(admin)], status_code=202)
    async def submit_agent_task(req: AgentDirectRequest):
        try:
            return orch.submit_agent(req.agent, req.capability, req.args, req.budget,
                                     req.source_taint)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/tasks/dry-run", dependencies=[Depends(admin)])
    async def dry_run_direct(req: DirectRequest):
        return orch.dry_run_target("device", req.device, req.capability, req.args,
                                   req.source_taint)

    @app.post("/v1/tasks/agent/dry-run", dependencies=[Depends(admin)])
    async def dry_run_agent(req: AgentDirectRequest):
        return orch.dry_run_target("agent", req.agent, req.capability, req.args,
                                   req.source_taint)

    @app.post("/v1/plans/dry-run", dependencies=[Depends(admin)])
    async def dry_run_plan(req: PlanRequest):
        return orch.dry_run_plan(req.plan)

    @app.post("/v1/grants", dependencies=[Depends(admin)], status_code=201)
    async def create_grant(req: GrantRequest):
        cap = CATALOG.get(req.capability)
        if cap is None:
            raise HTTPException(400, f"unknown capability '{req.capability}'")
        if cap.risk in ("high", "critical"):
            raise HTTPException(400, "high-risk capabilities always require fresh approval")
        try:
            constraints = validate_constraints(req.constraints)
        except ConstraintError as exc:
            raise HTTPException(400, str(exc)) from exc
        if req.subject_type == "device":
            subject = db.find_device(req.subject)
            if subject is None or subject["status"] != "active":
                raise HTTPException(400, "subject device is not registered and active")
        else:
            subject = db.find_agent(req.subject)
            if subject is None or subject["status"] != "active":
                raise HTTPException(400, "subject agent is not registered and active")
            host = db.get_device(subject["host_device_id"])
            if host is None or host["status"] != "active":
                raise HTTPException(400, "agent host device is not active")
        offered = {c["name"] for c in subject["capabilities"]}
        if req.capability not in offered:
            raise HTTPException(400, f"subject does not currently offer '{req.capability}'")
        grant = db.create_consent_grant(
            req.subject_type, subject["id"], req.capability, constraints, req.purpose,
            "user", time.time() + req.ttl_s, req.max_uses)
        db.audit("user", "grant.created", {"grant_id": grant["id"],
                 "subject_type": req.subject_type, "subject_id": subject["id"],
                 "capability": req.capability, "constraints": constraints,
                 "purpose": req.purpose, "expires_at": grant["expires_at"],
                 "max_uses": req.max_uses})
        return grant

    @app.get("/v1/grants", dependencies=[Depends(admin)])
    async def grants(all: bool = False):
        return db.list_consent_grants(include_inactive=all)

    @app.post("/v1/grants/{grant_id}/revoke", dependencies=[Depends(admin)])
    async def revoke_grant(grant_id: str):
        if db.get_consent_grant(grant_id) is None:
            raise HTTPException(404, "no such grant")
        changed = db.revoke_consent_grant(grant_id)
        if changed:
            db.audit("user", "grant.revoked", {"grant_id": grant_id})
        return {"revoked": True, "was_active": changed}

    @app.get("/v1/tasks", dependencies=[Depends(admin)])
    async def tasks(limit: int = 50):
        return db.list_tasks(min(max(limit, 1), 200))

    @app.get("/v1/tasks/{task_id}", dependencies=[Depends(admin)])
    async def task(task_id: str):
        t = db.get_task(task_id)
        if t is None:
            raise HTTPException(404, "no such task")
        return t

    @app.post("/v1/tasks/{task_id}/cancel", dependencies=[Depends(admin)])
    async def cancel_task(task_id: str):
        t = db.get_task(task_id)
        if t is None:
            raise HTTPException(404, "no such task")
        if t.get("finished_at"):
            raise HTTPException(409, f"task is already {t['status']}")
        return {"cancel_requested": orch.cancel_task(task_id)}

    @app.get("/v1/tasks/{task_id}/attempts", dependencies=[Depends(admin)])
    async def task_attempts(task_id: str):
        if db.get_task(task_id) is None:
            raise HTTPException(404, "no such task")
        return db.list_attempts(task_id=task_id)

    @app.get("/v1/approvals", dependencies=[Depends(admin)])
    async def approvals(status: str | None = "pending"):
        items = db.list_approvals(None if status == "all" else status)
        for item in items:
            item["plain_prompt"] = format_approval_prompt(item)
        return items

    @app.post("/v1/approvals/{approval_id}/signed-approve", dependencies=[Depends(admin)])
    async def signed_approve(approval_id: str, body: dict[str, Any]):
        try:
            return voice.verify_signed_permit(
                approval_id,
                device_id=str(body.get("device_id", "")),
                nonce=str(body.get("nonce", "")),
                plan_hash=str(body.get("plan_hash", "")),
                expires_at=float(body.get("expires_at", 0)),
                signature=str(body.get("signature", "")),
            )
        except VoicePermitError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/approvals/{approval_id}/{verb}", dependencies=[Depends(admin)])
    async def decide(approval_id: str, verb: str):
        if verb not in ("approve", "deny"):
            raise HTTPException(400, "verb must be approve or deny")
        if not orch.decide(approval_id, verb == "approve"):
            raise HTTPException(404, "no pending approval with that id")
        return {"ok": True}

    # ------------------------------------------------------------- goal engine
    @app.post("/v1/goals", dependencies=[Depends(admin)])
    async def create_goal(body: dict[str, Any]):
        try:
            return goals.create_goal(
                str(body.get("objective", "")),
                autonomy=str(body.get("autonomy", "bounded")),
                max_tasks=int(body.get("max_tasks", 5)),
                max_steps=int(body.get("max_steps", 15)),
                acceptance=body.get("acceptance"),
                auto_start=bool(body.get("auto_start", True)),
            )
        except GoalError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/goals", dependencies=[Depends(admin)])
    async def list_goals(status: str | None = None):
        return db.list_goals(status=status)

    @app.get("/v1/goals/{goal_id}", dependencies=[Depends(admin)])
    async def get_goal(goal_id: str):
        try:
            return goals.sync_goal(goal_id)
        except GoalError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.post("/v1/goals/{goal_id}/advance", dependencies=[Depends(admin)])
    async def advance_goal(goal_id: str, body: dict[str, Any] | None = None):
        try:
            return goals.advance_goal(goal_id, (body or {}).get("intent"))
        except GoalError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/goals/{goal_id}/pause", dependencies=[Depends(admin)])
    async def pause_goal(goal_id: str):
        try:
            return goals.pause_goal(goal_id)
        except GoalError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/goals/{goal_id}/resume", dependencies=[Depends(admin)])
    async def resume_goal(goal_id: str):
        try:
            return goals.resume_goal(goal_id)
        except GoalError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/goals/{goal_id}/cancel", dependencies=[Depends(admin)])
    async def cancel_goal(goal_id: str):
        try:
            return goals.cancel_goal(goal_id)
        except GoalError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/admin/emergency-stop", dependencies=[Depends(admin)])
    async def emergency_stop_status():
        state = db.control_state()
        return {**state, "emergency_stop": not state["dispatch_enabled"]}

    @app.post("/v1/admin/emergency-stop", dependencies=[Depends(admin)])
    async def emergency_stop(body: dict[str, Any] | None = None):
        return goals.stop_all(reason=str((body or {}).get("reason", "owner emergency stop"))[:500])

    @app.post("/v1/admin/emergency-stop/clear", dependencies=[Depends(admin)])
    async def clear_emergency_stop():
        result = goals.clear_emergency_stop()
        result["resumed_proactive"] = proactive.resume_pending()
        scheduler.wake()
        result["scheduler_woken"] = True
        return result

    # ------------------------------------------------------------ schedules
    @app.post("/v1/schedules", dependencies=[Depends(admin)], status_code=201)
    async def create_schedule(body: dict[str, Any]):
        try:
            return scheduler.create_schedule(
                name=str(body.get("name", "")), objective=str(body.get("objective", "")),
                run_at=body.get("run_at"), interval_s=body.get("interval_s"),
                daily_at=body.get("daily_at"),
                timezone_name=body.get("timezone") or body.get("timezone_name"),
                start_at=body.get("start_at"), end_at=body.get("end_at"),
                max_runs=body.get("max_runs"), catch_up_s=body.get("catch_up_s", 3600),
                breaker_threshold=body.get("breaker_threshold"),
                goal_options=body.get("goal_options"), enabled=body.get("enabled", True))
        except (SchedulerError, TypeError, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/schedules", dependencies=[Depends(admin)])
    async def list_schedules():
        return db.list_schedules()

    @app.get("/v1/schedules/{schedule_id}", dependencies=[Depends(admin)])
    async def get_schedule(schedule_id: str):
        schedule = db.get_schedule(schedule_id)
        if schedule is None:
            raise HTTPException(404, "unknown schedule")
        return schedule

    @app.patch("/v1/schedules/{schedule_id}", dependencies=[Depends(admin)])
    async def update_schedule(schedule_id: str, body: dict[str, Any]):
        try:
            return scheduler.update(schedule_id, body)
        except SchedulerError as exc:
            if db.get_schedule(schedule_id) is None:
                raise HTTPException(404, str(exc)) from exc
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/schedules/{schedule_id}/pause", dependencies=[Depends(admin)])
    async def pause_schedule(schedule_id: str):
        try:
            return scheduler.pause(schedule_id)
        except SchedulerError as exc:
            raise HTTPException(404 if db.get_schedule(schedule_id) is None else 400, str(exc)) from exc

    @app.post("/v1/schedules/{schedule_id}/resume", dependencies=[Depends(admin)])
    async def resume_schedule(schedule_id: str):
        try:
            return scheduler.resume(schedule_id)
        except SchedulerError as exc:
            raise HTTPException(404 if db.get_schedule(schedule_id) is None else 400, str(exc)) from exc

    @app.delete("/v1/schedules/{schedule_id}", dependencies=[Depends(admin)])
    async def delete_schedule(schedule_id: str):
        if not db.delete_schedule(schedule_id):
            raise HTTPException(404, "unknown schedule")
        return {"deleted": True}

    @app.get("/v1/schedules/{schedule_id}/firings", dependencies=[Depends(admin)])
    async def schedule_firings(schedule_id: str, limit: int = 100):
        if db.get_schedule(schedule_id) is None:
            raise HTTPException(404, "unknown schedule")
        return db.list_schedule_firings(schedule_id, min(max(limit, 1), 500))

    @app.post("/v1/schedules/{schedule_id}/breaker-reset", dependencies=[Depends(admin)])
    async def reset_schedule_breaker(schedule_id: str):
        try:
            return scheduler.reset_breaker(schedule_id)
        except SchedulerError as exc:
            raise HTTPException(404, str(exc)) from exc

    # ------------------------------------------------------ proactive triggers
    @app.post("/v1/proactive/triggers", dependencies=[Depends(admin)])
    async def create_trigger(body: dict[str, Any]):
        try:
            return proactive.create_trigger(
                name=str(body.get("name", "")),
                event_type=str(body.get("event_type", "")),
                intent_template=str(body.get("intent_template", "")),
                subject_pattern=str(body.get("subject_pattern", "*")),
                cooldown_s=int(body.get("cooldown_s", 60)),
                max_fires=body.get("max_fires"),
                enabled=bool(body.get("enabled", True)),
            )
        except ProactiveError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/v1/proactive/triggers", dependencies=[Depends(admin)])
    async def list_triggers():
        return db.list_triggers()

    @app.post("/v1/proactive/triggers/{trigger_id}/dry-run", dependencies=[Depends(admin)])
    async def dry_run_trigger(trigger_id: str, body: dict[str, Any]):
        try:
            return proactive.dry_run(trigger_id, body)
        except ProactiveError as exc:
            raise HTTPException(404, str(exc)) from exc

    @app.delete("/v1/proactive/triggers/{trigger_id}", dependencies=[Depends(admin)])
    async def delete_trigger(trigger_id: str):
        if not db.delete_trigger(trigger_id):
            raise HTTPException(404, "unknown trigger")
        return {"deleted": True}

    @app.post("/v1/world/events", dependencies=[Depends(admin)], status_code=201)
    async def publish_world_event(body: dict[str, Any]):
        try:
            return bus.publish(
                str(body.get("type", "")),
                str(body.get("subject", "")),
                body.get("data") or {},
                source=str(body.get("source", "owner")),
                sensitivity=str(body.get("sensitivity", "internal")),
            )
        except WorldError as exc:
            raise HTTPException(400, str(exc)) from exc

    # ----------------------------------------------------------- voice permits
    @app.post("/v1/voice/challenges", dependencies=[Depends(admin)])
    async def issue_voice_challenge(body: dict[str, Any]):
        try:
            return voice.issue_challenge(str(body.get("approval_id", "")), ttl_s=int(body.get("ttl_s", 60)))
        except VoicePermitError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/voice/permits", dependencies=[Depends(admin)])
    async def submit_voice_permit(body: dict[str, Any]):
        try:
            return voice.submit_transcript(
                str(body.get("challenge_id", "")),
                str(body.get("transcript", "")),
                nonce=str(body.get("nonce", "")),
                require_biometric_for_high_risk=bool(body.get("require_biometric_for_high_risk", True)),
            )
        except VoicePermitError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.post("/v1/voice/tts", dependencies=[Depends(admin)])
    async def voice_tts(body: dict[str, Any]):
        text = str(body.get("text", "")).strip()[:1000]
        if not text:
            return Response(status_code=204)
        try:
            import edge_tts  # type: ignore[import-not-found]
        except ImportError:
            return Response(status_code=204)
        voice_name = str(body.get("voice", "en-GB-RyanNeural"))
        comm = edge_tts.Communicate(text, voice=voice_name, rate="-2%", pitch="-4Hz")
        chunks = bytearray()
        async for msg in comm.stream():
            if msg.get("type") == "audio":
                chunks.extend(msg["data"])
        if not chunks:
            return Response(status_code=204)
        return Response(content=bytes(chunks), media_type="audio/mpeg")

    @app.post("/v1/voice/transcribe", dependencies=[Depends(admin)])
    async def voice_transcribe(body: dict[str, Any]):
        b64 = str(body.get("pcm_f32_b64", ""))
        if not b64 or len(b64) > 4 * 1024 * 1024:
            raise HTTPException(400, "invalid or oversized audio payload")
        try:
            import base64
            import numpy as np
            from faster_whisper import WhisperModel  # type: ignore[import-not-found]
        except ImportError as exc:
            raise HTTPException(501, "faster-whisper not installed; run pip install -e '.[voice]'") from exc
        raw = base64.b64decode(b64)
        audio = np.frombuffer(raw, dtype=np.float32)
        if len(audio) == 0:
            return {"text": ""}
        if getattr(app.state, "_whisper_model", None) is None:
            app.state._whisper_model = WhisperModel("base.en", device="cpu", compute_type="int8")
        segments, _ = app.state._whisper_model.transcribe(audio, beam_size=1, vad_filter=True)
        return {"text": " ".join(s.text.strip() for s in segments).strip()}

    @app.get("/v1/audit", dependencies=[Depends(admin)])
    async def audit(limit: int = 100):
        return db.audit_list(min(max(limit, 1), 1000))

    @app.get("/v1/audit/verify", dependencies=[Depends(admin)])
    async def audit_verify():
        return db.audit_verify(lambda payload, sig: crypto.verify(control_pub, payload, sig))

    @app.get("/v1/audit/anchor", dependencies=[Depends(admin)])
    async def audit_anchor():
        """Export a signed snapshot of the current audit hash-chain head for off-host anchoring."""
        status = db.audit_verify(lambda payload, sig: crypto.verify(control_pub, payload, sig))
        rows = db.audit_list(1)
        head = rows[0] if rows else None
        payload = {
            "purpose": "syrus-audit-anchor",
            "seq": head["seq"] if head else 0,
            "hash": head["hash"] if head else "0" * 64,
            "entries": status.get("entries", 0),
            "verified": bool(status.get("ok", False)),
            "anchored_at": time.time(),
        }
        signature = crypto.sign(control_key, payload)
        return {**payload, "signature": signature, "public_key": control_pub}

    @app.post("/v1/audit/anchor/verify", dependencies=[Depends(admin)])
    async def audit_anchor_verify(anchor: dict[str, Any]):
        """Verify an exported audit anchor signature against this control plane's public key."""
        signature = str(anchor.get("signature", ""))
        public_key = str(anchor.get("public_key", control_pub))
        payload = {k: v for k, v in anchor.items() if k not in ("signature", "public_key")}
        sig_ok = bool(signature) and crypto.verify(public_key, payload, signature)
        key_matches = public_key == control_pub
        return {"valid": sig_ok and key_matches, "signature_ok": sig_ok, "key_matches": key_matches}

    @app.get("/v1/network/discover", dependencies=[Depends(admin)])
    async def network_discover(mdns: bool = False):
        """Read-only agentless LAN/mDNS discovery. Entries are always untrusted observations."""
        result = discover_lan(include_mdns=mdns)
        db.audit("user", "network.discovered", {"count": result["count"], "mdns": mdns})
        return result

    @app.get("/v1/bluetooth/discover", dependencies=[Depends(admin)])
    async def bluetooth_discover(ble: bool = False):
        """Read-only Bluetooth/BLE discovery. Entries are always untrusted observations."""
        result = await discover_bluetooth(include_ble=ble)
        presence.ingest(result["paired"] + result["ble"])
        db.audit("user", "bluetooth.discovered", {
            "count": result["count"],
            "ble": ble,
            "ble_available": result["ble_available"],
        })
        return result

    @app.get("/v1/bluetooth/presence", dependencies=[Depends(admin)])
    async def bluetooth_presence():
        """Soft proximity state for watched Bluetooth beacons (never grants authority)."""
        return presence.status()

    @app.post("/v1/bluetooth/presence/watch", dependencies=[Depends(admin)])
    async def bluetooth_presence_watch(req: dict[str, Any]):
        """Add or remove a watched Bluetooth MAC address for soft proximity awareness."""
        address = str(req.get("address", ""))
        action = str(req.get("action", "watch")).strip().lower()
        if action == "unwatch":
            removed = presence.unwatch(address)
            return {"removed": removed, "status": presence.status()}
        try:
            norm = presence.watch(address, label=str(req.get("label", "owner-device")))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        db.audit("user", "bluetooth.watch_added", {"address": norm})
        return {"watching": norm, "status": presence.status()}

    add_ui(app, admin, local_signin_enabled=bool(cfg.get("local_signin", True)), audit=db.audit)
    return app
