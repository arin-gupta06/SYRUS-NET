"""Durable world model: typed, expiring facts with provenance.

Facts from different sources are stored separately. An untrusted observation cannot
overwrite a system fact. Nothing in this module grants authority; it is a view of
state that policy and the goal engine may consult.
"""
from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from typing import Any, Callable

from ..common.crypto import canonical, sha256_hex
from ..common.redaction import redact_value
from .db import Database

log = logging.getLogger("syrus.world")

SOURCES = {"system", "owner", "trusted", "model", "untrusted", "external", "tool_output", "agent"}
SENSITIVITIES = {"public", "internal", "personal", "sensitive"}
_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
MAX_VALUE_BYTES = 64 * 1024
MAX_PROVENANCE_BYTES = 8 * 1024
MAX_TTL_S = 30 * 24 * 3600


class WorldError(ValueError):
    pass


def _validate_token(value: str, label: str) -> None:
    if not isinstance(value, str) or not _TOKEN.match(value):
        raise WorldError(f"{label} must match {_TOKEN.pattern}")


def _json_size(value: Any) -> int:
    return len(canonical(value))


class WorldModel:
    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.RLock()
        self._cache: dict[tuple[str, str, str], dict[str, Any]] = {}
        for fact in self.db.list_facts(include_expired=False, limit=10000):
            self._cache[self._key(fact)] = fact

    @staticmethod
    def _key(fact: dict[str, Any]) -> tuple[str, str, str]:
        return fact["subject"], fact["predicate"], fact["source"]

    def _validate(self, subject: str, predicate: str, source: str, sensitivity: str,
                  confidence: float, ttl_s: int, value: Any, provenance: Any) -> None:
        _validate_token(subject, "subject")
        _validate_token(predicate, "predicate")
        if source not in SOURCES:
            raise WorldError(f"source must be one of {sorted(SOURCES)}")
        if sensitivity not in SENSITIVITIES:
            raise WorldError(f"sensitivity must be one of {sorted(SENSITIVITIES)}")
        if sensitivity == "secret":
            raise WorldError("secret material must not be stored in the world model")
        if not isinstance(confidence, (int, float)) or not 0 <= float(confidence) <= 1:
            raise WorldError("confidence must be between 0 and 1")
        if not isinstance(ttl_s, int) or isinstance(ttl_s, bool) or not 1 <= ttl_s <= MAX_TTL_S:
            raise WorldError(f"ttl_s must be an integer from 1 to {MAX_TTL_S}")
        if _json_size(value) > MAX_VALUE_BYTES:
            raise WorldError("fact value exceeds the size limit")
        if not isinstance(provenance, dict) or _json_size(provenance) > MAX_PROVENANCE_BYTES:
            raise WorldError("provenance must be an object within the size limit")

    def observe(self, subject: str, predicate: str, value: Any, *, source: str = "system",
                confidence: float = 1.0, ttl_s: int = 300, sensitivity: str = "internal",
                provenance: dict[str, Any] | None = None, event_type: str | None = None,
                event_data: dict[str, Any] | None = None) -> dict[str, Any]:
        provenance = provenance or {}
        self._validate(subject, predicate, source, sensitivity, confidence, ttl_s, value, provenance)
        now = time.time()
        fact_id = "fact_" + sha256_hex(canonical([subject, predicate, source]))[:24]
        fact = {
            "id": fact_id, "subject": subject, "predicate": predicate, "value": redact_value(value),
            "source": source, "confidence": float(confidence), "observed_at": now,
            "expires_at": now + ttl_s, "sensitivity": sensitivity,
            "provenance": redact_value(provenance),
        }
        with self._lock:
            self.db.upsert_fact(fact)
            self._cache[self._key(fact)] = fact
        if event_type:
            self.record_event(event_type, subject, event_data or {"predicate": predicate},
                              source=source, sensitivity=sensitivity, ttl_s=ttl_s)
        return dict(fact)

    def record_event(self, event_type: str, subject: str, data: dict[str, Any],
                     *, source: str = "system", sensitivity: str = "internal",
                     ttl_s: int | None = None) -> dict[str, Any]:
        _validate_token(event_type, "event_type")
        _validate_token(subject, "subject")
        if source not in SOURCES:
            raise WorldError(f"source must be one of {sorted(SOURCES)}")
        if sensitivity not in SENSITIVITIES:
            raise WorldError(f"sensitivity must be one of {sorted(SENSITIVITIES)}")
        if not isinstance(data, dict) or _json_size(data) > MAX_VALUE_BYTES:
            raise WorldError("event data must be an object within the size limit")
        now = time.time()
        event = {
            "id": "evt_" + uuid.uuid4().hex[:16], "ts": now, "type": event_type,
            "subject": subject, "data": redact_value(data), "source": source,
            "sensitivity": sensitivity, "expires_at": now + ttl_s if ttl_s else None,
        }
        with self._lock:
            self.db.append_event(event["id"], now, event_type, subject, event["data"], source,
                                 sensitivity, event["expires_at"])
        return event

    def facts(self, subject: str | None = None, predicate: str | None = None,
              source: str | None = None, trusted_only: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            values = list(self._cache.values())
        out = []
        for fact in values:
            if fact["expires_at"] <= now:
                continue
            if subject and fact["subject"] != subject:
                continue
            if predicate and fact["predicate"] != predicate:
                continue
            if source and fact["source"] != source:
                continue
            if trusted_only and fact["source"] not in ("system", "owner", "trusted"):
                continue
            out.append(dict(fact))
        return sorted(out, key=lambda f: f["observed_at"], reverse=True)

    def get(self, subject: str, predicate: str, source: str | None = None) -> dict[str, Any] | None:
        facts = self.facts(subject, predicate, source)
        return facts[0] if facts else None

    def snapshot(self, subject: str | None = None) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        for fact in self.facts(subject=subject):
            out.setdefault(fact["subject"], []).append(fact)
        return out

    def remove(self, fact_id: str) -> bool:
        with self._lock:
            for key, fact in list(self._cache.items()):
                if fact["id"] == fact_id:
                    del self._cache[key]
            return self.db.delete_fact(fact_id)

    def purge_expired(self) -> int:
        now = time.time()
        with self._lock:
            for key, fact in list(self._cache.items()):
                if fact["expires_at"] <= now:
                    del self._cache[key]
            return self.db.purge_expired_facts(now)

    def events(self, subject: str | None = None, event_type: str | None = None,
               limit: int = 100, since: float | None = None) -> list[dict[str, Any]]:
        return self.db.list_events(subject=subject, event_type=event_type, limit=limit, since=since)


class EventBus:
    """Small in-process notification layer backed by the durable world event log."""

    def __init__(self, world: WorldModel):
        self.world = world
        self._subscribers: dict[str, list[Callable[[dict[str, Any]], None]]] = {}
        self._lock = threading.RLock()

    def subscribe(self, event_type: str, callback: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        if event_type != "*":
            _validate_token(event_type, "event_type")
        with self._lock:
            self._subscribers.setdefault(event_type, []).append(callback)

        def unsubscribe() -> None:
            with self._lock:
                callbacks = self._subscribers.get(event_type, [])
                if callback in callbacks:
                    callbacks.remove(callback)
        return unsubscribe

    def publish(self, event_type: str, subject: str, data: dict[str, Any],
                *, source: str = "system", sensitivity: str = "internal",
                ttl_s: int | None = None) -> dict[str, Any]:
        event = self.world.record_event(event_type, subject, data, source=source,
                                        sensitivity=sensitivity, ttl_s=ttl_s)
        with self._lock:
            callbacks = list(self._subscribers.get(event_type, []))
            callbacks += list(self._subscribers.get("*", []))
        for callback in callbacks:
            try:
                callback(event)
            except Exception:
                log.exception("event subscriber failed for %s", event_type)
        return event
