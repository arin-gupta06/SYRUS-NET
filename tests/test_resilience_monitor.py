"""Tests for CircuitBreaker, MetricsRegistry, /healthz, /readyz, /metrics, and PlanMonitor."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from syrus.common import crypto
from syrus.server.app import create_app
from syrus.server.monitor import assess_step
from syrus.server.planner import Planner, PlannerError
from syrus.server.resilience import CircuitBreaker, MetricsRegistry
from syrus.server.setup import init_data_dir


class FakeClock:
    def __init__(self, start: float = 100.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_circuit_breaker_lifecycle():
    clock = FakeClock()
    cb = CircuitBreaker("ollama", failure_threshold=2, recovery_timeout_s=10.0, clock=clock)
    assert cb.state == "closed"
    assert cb.allow_request()

    assert not cb.record_failure("conn refused 1")
    assert cb.state == "closed"

    assert cb.record_failure("conn refused 2")
    assert cb.state == "open"
    assert not cb.allow_request()
    assert cb.remaining_cooldown_s() == pytest.approx(10.0)

    clock.advance(5.0)
    assert cb.state == "open"
    assert cb.remaining_cooldown_s() == pytest.approx(5.0)

    clock.advance(5.0)
    assert cb.state == "half_open"
    assert cb.allow_request()

    # Failure in half_open immediately re-opens
    assert cb.record_failure("still down")
    assert cb.state == "open"

    clock.advance(10.0)
    assert cb.state == "half_open"
    cb.record_success()
    assert cb.state == "closed"
    snap = cb.snapshot()
    assert snap["total_failures"] == 3
    assert snap["total_trips"] == 2
    assert snap["consecutive_failures"] == 0
    assert snap["last_error"] is None


def test_planner_fast_fails_when_breaker_open(monkeypatch):
    clock = FakeClock()
    cb = CircuitBreaker("ollama", failure_threshold=1, recovery_timeout_s=30.0, clock=clock)
    planner = Planner("http://127.0.0.1:19999", "qwen3:8b", breaker=cb)

    calls = 0

    async def boom(self, *args, **kwargs):
        nonlocal calls
        calls += 1
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx.AsyncClient, "post", boom)

    with pytest.raises(PlannerError, match="cannot reach Ollama"):
        asyncio.run(planner.plan("status", []))
    assert calls == 1
    assert cb.state == "open"

    # Second call fast-fails without touching httpx
    with pytest.raises(PlannerError, match="fast-failing"):
        asyncio.run(planner.plan("status", []))
    assert calls == 1


def test_metrics_registry_prometheus_format():
    reg = MetricsRegistry()
    reg.inc("syrus_tasks_total", help_text="Tasks submitted", labels={"status": "done"})
    reg.inc("syrus_tasks_total", amount=2, labels={"status": "done"})
    reg.set_gauge("syrus_devices_online", 3, help_text="Online devices")
    text = reg.render_prometheus()
    assert "# TYPE syrus_tasks_total counter" in text
    assert 'syrus_tasks_total{status="done"} 3' in text
    assert "# TYPE syrus_devices_online gauge" in text
    assert "syrus_devices_online 3" in text


def test_monitor_risk_escalation_and_rationale():
    low = assess_step(capability="fs.list", args={"path": "C:/safe"}, declared_risk="low", target_name="laptop")
    assert low.tier == "low"
    assert not low.requires_human

    secret = assess_step(
        capability="fs.read",
        args={"path": r"C:\Users\arin\.ssh\id_ed25519"},
        declared_risk="low",
        target_name="laptop",
    )
    assert secret.tier in ("high", "critical")
    assert "least_privilege" in secret.principles
    assert secret.requires_human
    reason = secret.format_reason("owner check required")
    assert "Principles:" in reason
    assert "Policy: owner check required" in reason

    tainted = assess_step(
        capability="pilot.ui.click",
        args={"x": 10, "y": 20},
        declared_risk="medium",
        target_name="laptop",
        source_taint="tool_output",
    )
    assert tainted.tier in ("high", "critical")
    assert "taint_isolation" in tainted.principles
    assert "blast_radius" in tainted.principles


def test_healthz_readyz_and_metrics_endpoints(tmp_path: Path):
    data_dir = tmp_path / "srv"
    init_data_dir(data_dir, extra_hosts=["localhost"], port=9443)
    token = (data_dir / "admin_token").read_text().strip()

    class StubPlanner:
        def __init__(self):
            self.breaker = CircuitBreaker("ollama")

        async def plan(self, intent: str, devices: Any, feedback: str | None = None,
                       previous_plan: dict[str, Any] | None = None, **_: Any) -> dict[str, Any]:
            return {"clarification": "ok", "steps": [], "needs_followup": False}

    app = create_app(data_dir, planner=StubPlanner())
    with TestClient(app) as client:
        h = client.get("/healthz")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        r = client.get("/readyz")
        assert r.status_code == 200
        body = r.json()
        assert body["ready"] is True
        assert body["database"] == "ok"
        assert body["planner"]["state"] == "closed"
        assert body["online_devices"] == 0

        # /metrics requires admin auth
        assert client.get("/metrics").status_code == 401

        m = client.get("/metrics", headers={"Authorization": f"Bearer {token}"})
        assert m.status_code == 200
        assert "syrus_devices_total 0" in m.text
        assert "syrus_planner_breaker_state 0" in m.text
        assert "syrus_control_active 1" in m.text
