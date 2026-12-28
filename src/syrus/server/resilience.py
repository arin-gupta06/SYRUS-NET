"""Resilience and observability primitives: circuit breaker and Prometheus metrics.

Kept dependency-free and thread-safe so the control plane fails fast with clear
operator-readable errors when Ollama or another dependency is unreachable, while
exposing minimal operational telemetry without leaking secrets or user data.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable


class CircuitOpenError(RuntimeError):
    """Raised when a circuit breaker refuses a call while a dependency cools down."""


class CircuitBreaker:
    """Three-state circuit breaker (closed -> open -> half_open -> closed)."""

    def __init__(self, name: str, *, failure_threshold: int = 3,
                 recovery_timeout_s: float = 30.0,
                 clock: Callable[[], float] = time.monotonic):
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_s < 0:
            raise ValueError("recovery_timeout_s must be >= 0")
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout_s = recovery_timeout_s
        self._clock = clock
        self._lock = threading.Lock()
        self._state = "closed"
        self._consecutive_failures = 0
        self._total_failures = 0
        self._total_trips = 0
        self._opened_at: float | None = None
        self._last_error: str | None = None

    @property
    def state(self) -> str:
        with self._lock:
            self._refresh_locked()
            return self._state

    def _refresh_locked(self) -> None:
        if (self._state == "open" and self._opened_at is not None
                and self._clock() - self._opened_at >= self.recovery_timeout_s):
            self._state = "half_open"

    def allow_request(self) -> bool:
        with self._lock:
            self._refresh_locked()
            return self._state != "open"

    def remaining_cooldown_s(self) -> float:
        with self._lock:
            self._refresh_locked()
            if self._state != "open" or self._opened_at is None:
                return 0.0
            return max(0.0, self.recovery_timeout_s - (self._clock() - self._opened_at))

    def record_success(self) -> None:
        with self._lock:
            self._state = "closed"
            self._consecutive_failures = 0
            self._opened_at = None
            self._last_error = None

    def record_failure(self, error: str | Exception) -> bool:
        """Record a failure. Returns True if this call tripped the breaker open."""
        message = str(error)[:240]
        with self._lock:
            self._consecutive_failures += 1
            self._total_failures += 1
            self._last_error = message
            if self._state == "half_open" or self._consecutive_failures >= self.failure_threshold:
                already_open = self._state == "open"
                self._state = "open"
                self._opened_at = self._clock()
                if not already_open:
                    self._total_trips += 1
                    return True
            return False

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._refresh_locked()
            cooldown = 0.0
            if self._state == "open" and self._opened_at is not None:
                cooldown = max(0.0, self.recovery_timeout_s - (self._clock() - self._opened_at))
            return {
                "name": self.name,
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "total_failures": self._total_failures,
                "total_trips": self._total_trips,
                "cooldown_remaining_s": round(cooldown, 2),
                "last_error": self._last_error,
            }


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels)
    return "{" + inner + "}"


class MetricsRegistry:
    """Minimal thread-safe Prometheus exposition registry (counters & gauges)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._help: dict[str, str] = {}
        self._types: dict[str, str] = {}

    def inc(self, name: str, amount: float = 1.0, *, help_text: str = "",
            labels: dict[str, str] | None = None) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._types.setdefault(name, "counter")
            if help_text:
                self._help.setdefault(name, help_text)
            self._counters[key] = self._counters.get(key, 0.0) + amount

    def set_gauge(self, name: str, value: float, *, help_text: str = "",
                  labels: dict[str, str] | None = None) -> None:
        key = (name, tuple(sorted((labels or {}).items())))
        with self._lock:
            self._types.setdefault(name, "gauge")
            if help_text:
                self._help.setdefault(name, help_text)
            self._gauges[key] = value

    def render_prometheus(self) -> str:
        lines: list[str] = []
        with self._lock:
            names = sorted(self._types)
            for name in names:
                mtype = self._types[name]
                if name in self._help:
                    lines.append(f"# HELP {name} {self._help[name]}")
                lines.append(f"# TYPE {name} {mtype}")
                source = self._counters if mtype == "counter" else self._gauges
                for (mname, labels), value in sorted(source.items()):
                    if mname == name:
                        lines.append(f"{mname}{_format_labels(labels)} {value:g}")
        return "\n".join(lines) + ("\n" if lines else "")

