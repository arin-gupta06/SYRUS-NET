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
        self._event_emitter: Callable[..., dict[str, Any]] | None = None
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
            emit = self._event_emitter or self.record_event
            emit(event_type, subject, event_data or {"predicate": predicate},
                 source=source, sensitivity=sensitivity, ttl_s=ttl_s)
        return dict(fact)

    def set_event_emitter(self, emitter: Callable[..., dict[str, Any]] | None) -> None:
        """Route every internal event through the durable bus once it is constructed."""
        with self._lock:
            self._event_emitter = emitter

    def record_event(self, event_type: str, subject: str, data: dict[str, Any],
                     *, source: str = "system", sensitivity: str = "internal",
                     ttl_s: int | None = None, event_id: str | None = None) -> dict[str, Any]:
        _validate_token(event_type, "event_type")
        _validate_token(subject, "subject")
        if source not in SOURCES:
            raise WorldError(f"source must be one of {sorted(SOURCES)}")
        if sensitivity not in SENSITIVITIES:
            raise WorldError(f"sensitivity must be one of {sorted(SENSITIVITIES)}")
        if not isinstance(data, dict) or _json_size(data) > MAX_VALUE_BYTES:
            raise WorldError("event data must be an object within the size limit")
        if event_id is not None:
            _validate_token(event_id, "event_id")
            existing = self.db.get_event(event_id)
            if existing is not None:
                return existing
        now = time.time()
        event = {
            "id": event_id or "evt_" + uuid.uuid4().hex[:16], "ts": now, "type": event_type,
            "subject": subject, "data": redact_value(data), "source": source,
            "sensitivity": sensitivity, "expires_at": now + ttl_s if ttl_s else None,
        }
        with self._lock:
            event["seq"] = self.db.append_event(event["id"], now, event_type, subject, event["data"], source,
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
    """Durable ordered event delivery with optional named consumers.

    Anonymous subscribers are in-process notifications. A named consumer owns a durable
    sequence cursor: events are replayed after restart and acknowledged only after its
    callback returns. Delivery is at-least-once; consumers must make effects idempotent.
    """

    def __init__(self, world: WorldModel):
        self.world = world
        self._subscribers: dict[
            str, list[tuple[Callable[[dict[str, Any]], None], str | None]]
        ] = {}
        self._lock = threading.RLock()
        self._delivering: set[str] = set()
        self.world.set_event_emitter(self.publish)

    def subscribe(self, event_type: str, callback: Callable[[dict[str, Any]], None],
                  *, consumer: str | None = None) -> Callable[[], None]:
        if event_type != "*":
            _validate_token(event_type, "event_type")
        if consumer is not None:
            _validate_token(consumer, "consumer")
        entry = (callback, consumer)
        with self._lock:
            self._subscribers.setdefault(event_type, []).append(entry)

        def unsubscribe() -> None:
            with self._lock:
                entries = self._subscribers.get(event_type, [])
                if entry in entries:
                    entries.remove(entry)
        return unsubscribe

    def _anonymous_callbacks(self, event: dict[str, Any]) -> list[Callable[[dict[str, Any]], None]]:
        with self._lock:
            entries = [*self._subscribers.get(event["type"], []),
                       *self._subscribers.get("*", [])]
        return [cb for cb, consumer in entries if consumer is None]

    def _consumer_callbacks(self, consumer: str, event_type: str
                            ) -> list[Callable[[dict[str, Any]], None]]:
        with self._lock:
            entries = [*self._subscribers.get(event_type, []), *self._subscribers.get("*", [])]
        return [cb for cb, name in entries if name == consumer]

    def _consumers(self) -> set[str]:
        with self._lock:
            return {name for entries in self._subscribers.values() for _, name in entries if name}

    def publish(self, event_type: str, subject: str, data: dict[str, Any],
                *, source: str = "system", sensitivity: str = "internal",
                ttl_s: int | None = None, event_id: str | None = None) -> dict[str, Any]:
        if event_id is not None:
            existing = self.world.db.get_event(event_id)
            if existing is not None:
                return existing
        event = self.world.record_event(event_type, subject, data, source=source,
                                        sensitivity=sensitivity, ttl_s=ttl_s, event_id=event_id)
        for callback in self._anonymous_callbacks(event):
            try:
                callback(event)
            except Exception:
                log.exception("event subscriber failed for %s", event_type)
        # Named consumers always advance from their durable cursor in sequence order.
        for consumer in self._consumers():
            self.replay_consumer(consumer)
        return event

    def replay_consumer(self, consumer: str, batch: int = 500) -> int:
        """Deliver all pending events in order. Returns the number acknowledged."""
        with self._lock:
            if consumer in self._delivering:
                return 0  # a callback published another event; the outer loop will see it
            self._delivering.add(consumer)
        delivered = 0
        try:
            while True:
                offset = self.world.db.consumer_offset(consumer)
                events = self.world.db.list_events_after(offset, batch)
                if not events:
                    return delivered
                for event in events:
                    callbacks = self._consumer_callbacks(consumer, event["type"])
                    try:
                        for callback in callbacks:
                            callback(event)
                    except Exception:
                        log.exception("durable consumer %s failed at event %s", consumer, event["id"])
                        return delivered
                    self.world.db.ack_event(consumer, int(event["seq"]))
                    delivered += 1
                # Loop again even for a short batch: callbacks may have emitted new events
                # while this consumer was marked as delivering.
        finally:
            with self._lock:
                self._delivering.discard(consumer)

    def close(self) -> None:
        self.world.set_event_emitter(None)
