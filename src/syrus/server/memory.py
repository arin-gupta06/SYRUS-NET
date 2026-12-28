"""Governed memory: typed records with provenance and explicit trust.

Memory is evidence, not authority. This store never grants permissions and never turns
arbitrary model/tool text into trusted facts. Phase 1 records compact verified goal
outcomes; semantic and procedural promotion remain explicit future operations.
"""
from __future__ import annotations

import time
from typing import Any

from ..common.crypto import canonical, sha256_hex
from .db import Database

KINDS = {"episodic", "semantic", "procedural"}
TRUST = {"verified", "owner", "untrusted"}
SENSITIVITIES = {"public", "internal", "personal", "sensitive"}


class MemoryError(ValueError):
    pass


class MemoryStore:
    def __init__(self, db: Database):
        self.db = db

    def record(self, kind: str, subject: str, data: dict[str, Any], *, source: str,
               trust: str, sensitivity: str = "internal",
               provenance: dict[str, Any] | None = None, memory_id: str | None = None,
               ttl_s: int | None = None) -> dict[str, Any]:
        if kind not in KINDS or trust not in TRUST or sensitivity not in SENSITIVITIES:
            raise MemoryError("invalid memory kind, trust or sensitivity")
        if not subject or len(subject) > 160 or not isinstance(data, dict) or not isinstance(provenance or {}, dict):
            raise MemoryError("memory subject/data/provenance is invalid")
        if len(canonical(data)) > 16 * 1024 or len(canonical(provenance or {})) > 4096:
            raise MemoryError("memory data or provenance is too large")
        if ttl_s is not None and not 60 <= ttl_s <= 3650 * 24 * 3600:
            raise MemoryError("memory ttl is out of range")
        now = time.time()
        memory = {"id": memory_id or "mem_" + sha256_hex(canonical(
                      [kind, subject, source, provenance or {}, now]))[:24],
                  "kind": kind, "subject": subject, "data": data, "source": source,
                  "trust": trust, "sensitivity": sensitivity, "created_at": now,
                  "expires_at": now + ttl_s if ttl_s else None,
                  "provenance": provenance or {}}
        self.db.save_memory(memory)
        return memory

    def record_goal_outcome(self, goal: dict[str, Any], task_id: str) -> dict[str, Any]:
        """Idempotent episode: criterion verdicts and references, never raw tool output."""
        verification = [{"label": v["criterion"].get("label"),
                         "type": v["criterion"]["type"], "satisfied": v["satisfied"],
                         "reason": v["reason"], "evidence": v.get("evidence")}
                        for v in goal.get("verification", [])]
        return self.record(
            "episodic", f"goal:{goal['id']}",
            {"objective": goal["objective"], "goal_status": goal["status"],
             "task_id": task_id, "verification": verification},
            source="goal_engine", trust="verified", sensitivity="internal",
            provenance={"goal_id": goal["id"], "task_id": task_id,
                        "basis": "deterministic_acceptance"},
            memory_id="mem_goal_" + sha256_hex(canonical([goal["id"], task_id]))[:20])

    def get(self, memory_id: str) -> dict[str, Any] | None:
        for row in self.db.list_memories(None, None, False, 5000):
            if row["id"] == memory_id:
                return row
        return None

    def promote(self, memory_id: str, target_kind: str, *,
                subject: str | None = None,
                summary: dict[str, Any] | None = None,
                sensitivity: str | None = None,
                ttl_s: int | None = None) -> dict[str, Any]:
        """Explicitly promote a trusted/owner memory into durable semantic or procedural memory.

        Untrusted memories can never be promoted directly. Promoted records preserve full
        provenance back to the source episode and remain evidence, never authority.
        """
        if target_kind not in ("semantic", "procedural"):
            raise MemoryError("promotion target must be 'semantic' or 'procedural'")
        source = self.get(memory_id)
        if source is None:
            raise LookupError(f"no such memory: {memory_id}")
        if source.get("trust") not in ("verified", "owner"):
            raise MemoryError("cannot promote untrusted memory; verify it first")
        new_subject = subject or source["subject"]
        new_data = summary if summary is not None else dict(source["data"])
        new_sens = sensitivity or source.get("sensitivity", "internal")
        provenance = {
            "promoted_from": memory_id,
            "source_kind": source["kind"],
            "source_trust": source["trust"],
            "basis": "owner_promotion",
        }
        return self.record(
            target_kind,
            new_subject,
            new_data,
            source="owner",
            trust="owner",
            sensitivity=new_sens,
            provenance=provenance,
            ttl_s=ttl_s,
        )

    def query(self, *, subject: str | None = None, kind: str | None = None,
              trusted_only: bool = True, limit: int = 100) -> list[dict[str, Any]]:
        if kind is not None and kind not in KINDS:
            raise MemoryError("unknown memory kind")
        return self.db.list_memories(subject, kind, trusted_only, min(max(limit, 1), 500))
