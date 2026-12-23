"""Day 2 exit gate: hard-kill the real control plane mid-approval and mid-task.

Runs ``syrus serve`` and ``syrus agent run`` as separate processes over TLS. The server
is killed (no graceful shutdown) twice: while a step waits for approval, and while the
approved side-effecting command is executing on the device. After each restart the task
must resume, the command must run exactly once, and ``syrus ctl verify`` must pass.
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

from syrus import cli
from syrus.agent.runtime import enroll
from syrus.server.setup import init_data_dir

CLI = [sys.executable, "-m", "syrus.cli"]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _until(check: Callable[[], Any], timeout: float, what: str) -> Any:
    end = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < end:
        try:
            last = check()
            if last:
                return last
        except (httpx.HTTPError, OSError, ValueError, KeyError):
            pass
        time.sleep(0.2)
    raise AssertionError(f"timed out waiting for {what}; last={last!r}")


class ControlPlane:
    def __init__(self, data: Path, port: int, log: Path):
        self.data, self.port, self.log = data, port, log
        self.proc: subprocess.Popen | None = None
        self.base = f"https://localhost:{port}"
        token = (data / "admin_token").read_text().strip()
        self.http = httpx.Client(base_url=self.base, verify=str(data / "tls" / "ca.pem"),
                                 headers={"Authorization": f"Bearer {token}"}, timeout=10)

    def start(self) -> None:
        out = self.log.open("ab")
        self.proc = subprocess.Popen([*CLI, "serve", "--data-dir", str(self.data)],
                                     stdout=out, stderr=subprocess.STDOUT)
        _until(lambda: self.http.get("/v1/health").status_code == 200, 30, "control plane")

    def kill(self) -> None:
        assert self.proc is not None
        self.proc.kill()                      # hard kill: no shutdown hooks run
        self.proc.wait(timeout=15)

    def get(self, path: str) -> Any:
        r = self.http.get(path)
        r.raise_for_status()
        return r.json()

    def post(self, path: str, body: dict[str, Any] | None = None) -> Any:
        r = self.http.post(path, json=body or {})
        assert r.status_code < 300, r.text
        return r.json()


@pytest.fixture
def network(tmp_path):
    data = tmp_path / "server"
    port = _free_port()
    init_data_dir(data, port=port)
    cp = ControlPlane(data, port, tmp_path / "server.log")
    agent_proc: subprocess.Popen | None = None
    try:
        cp.start()
        marker = tmp_path / "side_effect.txt"
        slow = [sys.executable, "-c",
                "import pathlib, time\n"
                f"p = pathlib.Path({str(marker)!r})\n"
                "with p.open('a') as f: f.write('ran\\n')\n"
                "time.sleep(4)\n"
                "print('side effect complete')"]
        token = cp.post("/v1/admin/enrollment-tokens", {"tags": ["test"]})["token"]
        agent_dir = tmp_path / "agent"
        enroll(cp.base, data / "tls" / "ca.pem", token, "laptop", agent_dir,
               commands={"slow": slow})
        agent_log = (tmp_path / "agent.log").open("ab")
        agent_proc = subprocess.Popen([*CLI, "agent", "--agent-dir", str(agent_dir), "run"],
                                      stdout=agent_log, stderr=subprocess.STDOUT)
        yield cp, marker, tmp_path
    finally:
        if agent_proc is not None:
            agent_proc.kill()
            agent_proc.wait(timeout=15)
        if cp.proc is not None and cp.proc.poll() is None:
            cp.kill()
        cp.http.close()


def _online(cp: ControlPlane) -> bool:
    return any(d["online"] for d in cp.get("/v1/devices"))


def _logs(tmp_path: Path) -> str:
    return "\n".join(f"--- {n}\n" + (tmp_path / n).read_text(errors="replace")[-4000:]
                     for n in ("server.log", "agent.log") if (tmp_path / n).exists())


def test_kill_mid_approval_and_mid_task_then_finish_exactly_once(network):
    cp, marker, tmp_path = network
    try:
        _until(lambda: _online(cp), 30, "agent to connect")
        task_id = cp.post("/v1/tasks/direct", {"device": "laptop", "capability": "exec.run",
                                               "args": {"command_id": "slow"}})["id"]
        waiting = _until(lambda: (t := cp.get(f"/v1/tasks/{task_id}"))["status"] == "awaiting_approval"
                         and t, 20, "approval request")
        approval_id = waiting["steps"][0]["approval_id"]

        # 1) Crash while the step is waiting for a human.
        cp.kill()
        cp.start()
        resumed = _until(lambda: (t := cp.get(f"/v1/tasks/{task_id}"))["status"] == "awaiting_approval"
                         and t, 20, "approval wait to resume")
        assert resumed["steps"][0]["approval_id"] == approval_id
        assert [a["id"] for a in cp.get("/v1/approvals")] == [approval_id]
        _until(lambda: _online(cp), 40, "agent to reconnect")
        cp.post(f"/v1/approvals/{approval_id}/approve")

        # 2) Crash while the approved command is running on the device.
        _until(lambda: marker.exists() and marker.read_text().count("ran") == 1, 30,
               "the command to start")
        cp.kill()
        cp.start()

        done = _until(lambda: (t := cp.get(f"/v1/tasks/{task_id}"))["finished_at"] and t, 90,
                      "task to finish after restart")
        step = done["steps"][0]
        assert done["status"] == "completed", step
        assert "side effect complete" in step["result"]["stdout"]
        time.sleep(1.0)
        assert marker.read_text().count("ran") == 1            # executed exactly once

        audit = cp.get("/v1/audit?limit=1000")
        events = [e["event"] for e in audit]
        reconciled = [e["data"] for e in audit if e["event"] == "job.reconciled"]
        assert [r["state"] for r in reconciled] == ["done"]      # the device's signed answer
        assert reconciled[0]["ok"] is True
        assert "step.reconciled" in events
        assert events.count("task.recovered") == 2
        assert cli.main(["ctl", "--data-dir", str(cp.data), "--server", cp.base, "verify"]) == 0
    except AssertionError as exc:
        raise AssertionError(f"{exc}\n{_logs(tmp_path)}") from exc
