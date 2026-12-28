from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from syrus.server.setup import init_data_dir


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    d = tmp_path / "server"
    init_data_dir(d, extra_hosts=["localhost"], port=9443)
    return d


class FakePlanner:
    def __init__(self, responses: list[dict[str, Any]] | None = None):
        self.responses = list(responses or [])
        self.calls: list[dict[str, Any]] = []

    async def plan(self, intent: str, devices: list[dict[str, Any]] | dict[str, Any],
                   feedback: str | None = None,
                   previous_plan: dict[str, Any] | None = None,
                   observations: str | None = None,
                   orientation: str | None = None) -> dict[str, Any]:
        call = {"intent": intent, "devices": devices, "feedback": feedback,
                "previous_plan": previous_plan, "observations": observations,
                "orientation": orientation}
        self.calls.append(call)
        if not self.responses:
            raise AssertionError("planner called more times than expected")
        response = self.responses.pop(0)
        # A response may be a function of the call, to model a planner reacting to results.
        return response(call) if callable(response) else response


class FakeHub:
    def __init__(self, result: dict[str, Any] | None = None, online: bool = True):
        self.result = result or {"ok": True, "output": {"done": True}}
        self.online = online
        self.calls: list[dict[str, Any]] = []

    def is_online(self, device_id: str) -> bool:
        return self.online

    def is_agent_online(self, agent_id: str) -> bool:
        return self.online

    async def dispatch(self, device_id: str, capability: str, args: dict[str, Any],
                       timeout: float = 30.0, context: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append({"device_id": device_id, "capability": capability, "args": args,
                           "timeout": timeout, "context": context})
        return self.result

    async def dispatch_agent(self, agent_id: str, capability: str, args: dict[str, Any],
                             timeout: float = 30.0,
                             context: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append({"agent_id": agent_id, "capability": capability, "args": args,
                           "timeout": timeout, "context": context})
        return self.result
