"""Agent connection hub: authenticates device sessions and dispatches signed jobs."""
from __future__ import annotations

import asyncio
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi import WebSocket, WebSocketDisconnect

from ..common import crypto
from ..common.capabilities import CATALOG
from .db import Database

HELLO_PURPOSE = "syrus-agent-hello"
EPOCH_PURPOSE = "syrus-epoch"
JOB_TTL_S = 120
MAX_RESULT_BYTES = 512 * 1024


JOB_STATUS_PURPOSE = "syrus-job-status"
JOB_STATUS_STATES = {"done", "running", "interrupted", "not_received"}
# Must stay well inside the agent's RECORD_RETENTION_S (24 h).
NOT_RECEIVED_TRUST_WINDOW_S = 12 * 3600


@dataclass
class Connection:
    ws: WebSocket
    device_id: str
    pending: dict[str, asyncio.Future] = field(default_factory=dict)
    # nonce -> (job_id, future) for outstanding job-status queries
    status_queries: dict[str, tuple[str, asyncio.Future]] = field(default_factory=dict)


def sanitize_capabilities(raw: Any) -> list[dict[str, Any]]:
    """Keep only capabilities that exist in the catalogue; bound the size of metadata."""
    out: list[dict[str, Any]] = []
    if not isinstance(raw, list):
        return out
    for item in raw:
        if not isinstance(item, dict) or item.get("name") not in CATALOG:
            continue
        if any(c["name"] == item["name"] for c in out):
            continue  # first declaration wins; no duplicate registry entries
        meta = item.get("meta") if isinstance(item.get("meta"), dict) else {}
        if len(json.dumps(meta)) > 2048:
            meta = {}
        if len(meta) > 8 or any(not isinstance(k, str) or len(k) > 64 for k in meta):
            meta = {}
        out.append({"name": item["name"], "meta": meta})
    return out


class Hub:
    def __init__(self, db: Database, control_key: ed25519.Ed25519PrivateKey, world: Any = None,
                 session_guard: Callable[[str, dict[str, Any], str | None], str | None] | None = None,
                 epoch: int = 1, active: bool = True):
        self.db = db
        self.key = control_key
        self.world = world
        # Failover fencing: every challenge and job carries the signed epoch. A standby
        # (active=False) refuses sessions and never dispatches.
        self.epoch = epoch
        self.active = active
        # Extra network-level check after authentication (WireGuard overlay binding).
        self.session_guard = session_guard
        self.conns: dict[str, Connection] = {}
        self.agent_conns: dict[str, Connection] = {}

    def _world(self, subject: str, predicate: str, value: Any, *, ttl_s: int = 300,
               sensitivity: str = "internal", provenance: dict[str, Any] | None = None,
               event_type: str | None = None, event_data: dict[str, Any] | None = None) -> None:
        if self.world is None:
            return
        try:
            self.world.observe(subject, predicate, value, source="system", ttl_s=ttl_s,
                               sensitivity=sensitivity, provenance=provenance or {},
                               event_type=event_type, event_data=event_data)
        except Exception:
            pass  # world-model telemetry must never break the execution path

    def is_online(self, device_id: str) -> bool:
        return device_id in self.conns

    def is_agent_online(self, agent_id: str) -> bool:
        return agent_id in self.agent_conns

    # ----------------------------------------------------------------- dispatch
    async def dispatch(self, device_id: str, capability: str, args: dict[str, Any],
                       timeout: float = 30.0, context: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self._dispatch(self.conns, "device", device_id, capability, args, timeout, context)

    async def dispatch_agent(self, agent_id: str, capability: str, args: dict[str, Any],
                             timeout: float = 30.0, context: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self._dispatch(self.agent_conns, "agent", agent_id, capability, args, timeout, context)

    async def _dispatch(self, conns: dict[str, Connection], target_type: str, target_id: str,
                        capability: str, args: dict[str, Any], timeout: float,
                        context: dict[str, Any] | None) -> dict[str, Any]:
        if not self.active:
            return {"ok": False, "error": "this control plane is a standby and does not dispatch"}
        if not self.db.dispatch_enabled():
            return {"ok": False, "error": "emergency stop is active; dispatch fenced"}
        conn = conns.get(target_id)
        if conn is None:
            return {"ok": False, "error": f"{target_type} offline"}
        now = time.time()
        job_id = "job_" + uuid.uuid4().hex[:12]
        job = {"job_id": job_id, "target_type": target_type, "target_id": target_id,
               f"{target_type}_id": target_id, "capability": capability, "args": args,
               "issued_at": now, "expires_at": now + JOB_TTL_S, "epoch": self.epoch}
        if target_type == "agent":
            agent = self.db.get_agent(target_id)
            job["device_id"] = agent["host_device_id"] if agent else ""
        if context is not None:
            job["authorization"] = {
                "purpose": "syrus-execution-grant", "job_id": job_id,
                "target_type": target_type, "target_id": target_id, "device_id": job["device_id"],
                f"{target_type}_id": target_id,
                "capability": capability, "args": args, "expires_at": now + JOB_TTL_S,
                **context,
            }
        signature = crypto.sign(self.key, job)
        # Write-ahead: the job is durable before it can reach the device, so a crash
        # after this point is reconciled with the device instead of guessed.
        self.db.record_job(job, signature, (context or {}).get("idempotency_key"),
                           (context or {}).get("task_id"), (context or {}).get("step_id"))
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        conn.pending[job["job_id"]] = fut
        self.db.audit("orchestrator", "job.dispatch",
                      {"job_id": job["job_id"], "target_type": target_type, "target_id": target_id,
                       "capability": capability, "args": args})
        self._world(f"{target_type}:{target_id}", "last_job",
                    {"job_id": job_id, "capability": capability, "status": "dispatched", "at": now},
                    ttl_s=JOB_TTL_S, sensitivity="internal",
                    provenance={"task_id": (context or {}).get("task_id")},
                    event_type="job.dispatched",
                    event_data={"job_id": job_id, "capability": capability,
                                "target_type": target_type, "target_id": target_id})
        try:
            if not self.db.dispatch_enabled():
                result = {"ok": False, "error": "emergency stop activated before network send"}
            else:
                await conn.ws.send_json({"type": "job", "job": job, "sig": signature})
                result = await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            result = {"ok": False, "error": f"timed out after {timeout:.0f}s"}
        except Exception as exc:  # connection dropped while sending
            result = {"ok": False, "error": f"dispatch failed: {exc}"}
        finally:
            conn.pending.pop(job["job_id"], None)
        from_device = bool(result.pop("verified", False))
        if from_device:
            self.db.finish_job(job_id, "succeeded" if result.get("ok") else "failed", result)
        else:  # timeout or disconnect: the device may or may not have run it
            self.db.finish_job(job_id, "uncertain", {"error": result.get("error")})
        self.db.audit(f"{target_type}:{target_id}", "job.result",
                      {"job_id": job["job_id"], "ok": result.get("ok"), "error": result.get("error")})
        self._world(f"{target_type}:{target_id}", "last_job",
                    {"job_id": job["job_id"], "capability": capability,
                     "status": "succeeded" if result.get("ok") else "failed",
                     "error": result.get("error"), "at": time.time()},
                    ttl_s=3600, sensitivity="internal",
                    provenance={"task_id": (context or {}).get("task_id")},
                    event_type="job.result",
                    event_data={"job_id": job["job_id"], "ok": bool(result.get("ok")),
                                "error": result.get("error")})
        return result

    async def cancel_target(self, target_type: str, target_id: str) -> None:
        """Best-effort cancellation of in-flight jobs on a target.

        The orchestrator's local cancellation is authoritative. This message lets the
        device/agent stop waiting and avoid reporting a result for a cancelled task.
        """
        conns = self.conns if target_type == "device" else self.agent_conns
        conn = conns.get(target_id)
        if conn is None:
            return
        for job_id in list(conn.pending):
            try:
                await conn.ws.send_json({"type": "cancel", "job_id": job_id})
            except Exception:
                return

    async def disconnect(self, device_id: str, reason: str) -> None:
        await self._disconnect(self.conns, device_id, reason)

    async def disconnect_agent(self, agent_id: str, reason: str) -> None:
        await self._disconnect(self.agent_conns, agent_id, reason)

    async def _disconnect(self, conns: dict[str, Connection], target_id: str, reason: str) -> None:
        conn = conns.pop(target_id, None)
        if conn is None:
            return
        for fut in conn.pending.values():
            if not fut.done():
                fut.set_result({"ok": False, "error": reason})
        for _, fut in conn.status_queries.values():
            if not fut.done():
                fut.set_exception(ConnectionError(reason))
        try:
            await conn.ws.send_json({"type": "bye", "reason": reason})
            await conn.ws.close()
        except Exception:
            pass

    async def handle_agent(self, ws: WebSocket) -> None:
        await self._handle_session(ws, "device")

    async def handle_eera_agent(self, ws: WebSocket) -> None:
        await self._handle_session(ws, "agent")

    async def _handle_session(self, ws: WebSocket, target_type: str) -> None:
        await ws.accept()
        record: dict[str, Any] | None = None
        conns = self.conns if target_type == "device" else self.agent_conns
        try:
            if not self.active:
                await ws.send_json({"type": "error", "error": "standby control plane",
                                    "epoch": self.epoch})
                await ws.close(code=4503)
                return
            nonce = secrets.token_urlsafe(32)
            epoch_sig = crypto.sign(self.key, {"purpose": EPOCH_PURPOSE, "epoch": self.epoch,
                                               "nonce": nonce})
            await ws.send_json({"type": "challenge", "nonce": nonce, "epoch": self.epoch,
                                "epoch_sig": epoch_sig})
            hello = await asyncio.wait_for(ws.receive_json(), 10)
            target_id = str(hello.get(f"{target_type}_id", ""))
            record = (self.db.get_device(target_id) if target_type == "device"
                      else self.db.get_agent(target_id))
            host_active = True
            if target_type == "agent" and record is not None:
                host = self.db.get_device(record["host_device_id"])
                host_active = host is not None and host["status"] == "active"
            ok = (
                hello.get("type") == "hello" and record is not None
                and record["status"] == "active" and host_active
                and crypto.verify(record["public_key"],
                                  {"purpose": HELLO_PURPOSE, "nonce": nonce, f"{target_type}_id": record["id"]},
                                  str(hello.get("signature", "")))
            )
            if not ok:
                self.db.audit("hub", f"{target_type}.auth_failed",
                              {f"{target_type}_id": target_id[:40],
                               "revoked": bool(record and record["status"] == "revoked")})
                await ws.send_json({"type": "error", "error": "authentication failed"})
                await ws.close(code=4401)
                return
            assert record is not None
            if self.session_guard is not None:
                client_host = ws.client.host if ws.client else None
                violation = self.session_guard(target_type, record, client_host)
                if violation:
                    self.db.audit("hub", f"{target_type}.overlay_rejected",
                                  {f"{target_type}_id": record["id"], "client": client_host,
                                   "reason": violation})
                    await ws.send_json({"type": "error", "error": "session must use the overlay"})
                    await ws.close(code=4403)
                    record = None
                    return
            tid = record["id"]
            if tid in conns:
                await self._disconnect(conns, tid, "replaced by a newer session")
            conns[tid] = Connection(ws, tid)
            caps = sanitize_capabilities(hello.get("capabilities"))
            if target_type == "device":
                self.db.update_device_capabilities(tid, caps)
                self.db.touch_device(tid)
            else:
                self.db.update_agent_capabilities(tid, caps)
            self.db.audit(f"{target_type}:{tid}", f"{target_type}.connected", {"name": record["name"]})
            self._world(f"{target_type}:{tid}", "presence",
                        {"online": True, "name": record["name"]}, ttl_s=45,
                        provenance={"event": f"{target_type}.connected"},
                        event_type=f"{target_type}.connected",
                        event_data={"name": record["name"], "target_id": tid})
            self._world(f"{target_type}:{tid}", "capabilities", caps, ttl_s=300,
                        provenance={"event": "capabilities.updated"})
            await ws.send_json({"type": "ready"})

            while True:
                msg = await ws.receive_json()
                kind = msg.get("type")
                if kind == "heartbeat":
                    tel = msg.get("telemetry")
                    if target_type == "device":
                        self.db.touch_device(tid, tel if isinstance(tel, dict) else None)
                    if isinstance(tel, dict):
                        self._world(f"{target_type}:{tid}", "telemetry", tel, ttl_s=45,
                                    provenance={"event": "heartbeat"})
                elif kind == "result":
                    self._handle_result(conns, target_type, tid, record["public_key"], msg)
                elif kind == "job_status" and target_type == "device":
                    self._handle_job_status(conns[tid], tid, record["public_key"], msg)
        except (WebSocketDisconnect, asyncio.TimeoutError):
            pass
        except Exception as exc:
            self.db.audit("hub", f"{target_type}.session_error", {"error": str(exc)[:200]})
        finally:
            if record is not None and conns.get(record["id"]) and conns[record["id"]].ws is ws:
                await self._disconnect(conns, record["id"], f"{target_type} disconnected")
                self.db.audit(f"{target_type}:{record['id']}", f"{target_type}.disconnected", {})
                self._world(f"{target_type}:{record['id']}", "presence",
                            {"online": False, "name": record["name"]}, ttl_s=300,
                            provenance={"event": f"{target_type}.disconnected"},
                            event_type=f"{target_type}.disconnected",
                            event_data={"name": record["name"], "target_id": record["id"]})

    def _handle_result(self, conns: dict[str, Connection], target_type: str, target_id: str,
                       public_key: str, msg: dict[str, Any]) -> None:
        conn = conns.get(target_id)
        job_id = msg.get("job_id")
        body = ({"job_id": job_id, "device_id": target_id, "ok": msg.get("ok"),
                 "output": msg.get("output"), "error": msg.get("error")}
                if target_type == "device" else
                {"job_id": job_id, "agent_id": target_id, "device_id": msg.get("device_id"),
                 "ok": msg.get("ok"), "output": msg.get("output"), "error": msg.get("error")})
        if conn is None or job_id not in conn.pending:
            return  # unknown or already-completed job: ignore replays
        if not crypto.verify(public_key, body, str(msg.get("sig", ""))):
            self.db.audit("hub", "result.bad_signature", {"target_type": target_type,
                          "target_id": target_id, "job_id": job_id})
            result = {"ok": False, "error": "result signature invalid"}
        else:
            try:
                size = len(json.dumps({"output": msg.get("output"), "error": msg.get("error")},
                                      default=str).encode())
            except (TypeError, ValueError):
                size = MAX_RESULT_BYTES + 1
            if size > MAX_RESULT_BYTES:
                result = {"ok": False, "error": f"result exceeded {MAX_RESULT_BYTES} bytes"}
            else:
                result = {"ok": bool(msg.get("ok")), "output": msg.get("output"),
                          "error": str(msg.get("error"))[:1000] if msg.get("error") is not None else None}
            result["verified"] = True
        fut = conn.pending[job_id]
        if not fut.done():
            fut.set_result(result)

    # ------------------------------------------------------------ reconciliation
    async def reconcile_job(self, job_id: str, timeout: float = 90.0) -> dict[str, Any]:
        """Find out what happened to a job that was in flight when the control plane stopped.

        Returns ``{"state": ...}`` where state is ``done`` (with ``result``), ``not_received``
        (the device has never run it and has blocked the id permanently), or a reason the
        outcome is unknown: ``interrupted``, ``timeout``, ``unsupported``, ``invalid``,
        ``unknown_job``. Only signed answers bound to a fresh nonce are accepted.
        """
        record = self.db.get_job(job_id)
        if record is None:
            return {"state": "unknown_job"}
        if record["status"] in ("succeeded", "failed") and record["result"] is not None:
            return {"state": "done", "result": record["result"]}
        if record["target_type"] != "device":
            # Independent agents (Eera) keep their own protocol; they cannot be queried.
            return {"state": "unsupported"}
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        outcome: dict[str, Any] = {"state": "timeout"}
        while loop.time() < deadline:
            conn = self.conns.get(record["target_id"])
            if conn is None:
                await asyncio.sleep(0.5)
                continue
            nonce = secrets.token_urlsafe(24)
            fut: asyncio.Future = loop.create_future()
            conn.status_queries[nonce] = (job_id, fut)
            try:
                await conn.ws.send_json({"type": "job_status_request", "job_id": job_id,
                                         "nonce": nonce})
                reply = await asyncio.wait_for(fut, max(0.1, min(10.0, deadline - loop.time())))
            except Exception:
                await asyncio.sleep(0.5)
                continue
            finally:
                conn.status_queries.pop(nonce, None)
            if reply["state"] == "running":
                await asyncio.sleep(1.0)
                continue
            outcome = reply
            if (reply["state"] == "not_received"
                    and time.time() - record["issued_at"] > NOT_RECEIVED_TRUST_WINDOW_S):
                # The device only keeps job records for a day; past this window its
                # "never received" could mean "forgotten", so do not re-run.
                outcome = {"state": "stale"}
            break
        self._finish_reconciled(job_id, outcome)
        self.db.audit(f"device:{record['target_id']}", "job.reconciled",
                      {"job_id": job_id, "state": outcome["state"],
                       "ok": (outcome.get("result") or {}).get("ok")})
        return outcome

    def _finish_reconciled(self, job_id: str, outcome: dict[str, Any]) -> None:
        state = outcome["state"]
        if state == "done":
            result = outcome["result"]
            self.db.finish_job(job_id, "succeeded" if result.get("ok") else "failed", result)
        elif state == "not_received":
            self.db.finish_job(job_id, "not_received")
        else:
            self.db.finish_job(job_id, "unknown", {"error": state})

    def _handle_job_status(self, conn: Connection, device_id: str, public_key: str,
                           msg: dict[str, Any]) -> None:
        nonce = str(msg.get("nonce", ""))
        query = conn.status_queries.get(nonce)
        if query is None:
            return  # unsolicited or replayed status: ignore
        job_id, fut = query
        if fut.done():
            return
        state = msg.get("state")
        status_body = {"purpose": JOB_STATUS_PURPOSE, "job_id": msg.get("job_id"),
                       "device_id": device_id, "nonce": nonce, "state": state,
                       "ok": msg.get("ok"), "error": msg.get("error")}
        if (msg.get("job_id") != job_id or state not in JOB_STATUS_STATES
                or not crypto.verify(public_key, status_body, str(msg.get("sig", "")))):
            self.db.audit("hub", "job_status.bad_signature", {"device_id": device_id, "job_id": job_id})
            fut.set_result({"state": "invalid"})
            return
        if state != "done":
            fut.set_result({"state": state})
            return
        body = msg.get("result")
        if body is None:  # the device kept the outcome but not the (large) output
            fut.set_result({"state": "done", "result": {
                "ok": bool(msg.get("ok")), "output": None, "output_unavailable": True,
                "error": str(msg.get("error"))[:1000] if msg.get("error") is not None else None}})
            return
        expected = {"job_id", "device_id", "ok", "output", "error"}
        try:
            size = len(json.dumps(body, default=str).encode())
        except (TypeError, ValueError):
            size = MAX_RESULT_BYTES + 1
        if (not isinstance(body, dict) or set(body) != expected or body["job_id"] != job_id
                or body["device_id"] != device_id or size > MAX_RESULT_BYTES
                or bool(body["ok"]) != bool(msg.get("ok"))
                or not crypto.verify(public_key, body, str(msg.get("result_sig", "")))):
            self.db.audit("hub", "job_status.bad_result", {"device_id": device_id, "job_id": job_id})
            fut.set_result({"state": "invalid"})
            return
        fut.set_result({"state": "done", "result": {
            "ok": bool(body["ok"]), "output": body["output"],
            "error": str(body["error"])[:1000] if body["error"] is not None else None}})
