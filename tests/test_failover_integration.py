"""Day 6 exit gate with real processes: primary outage, standby promotion, fenced old primary.

1. A primary and an enrolled agent (which also knows the standby URL) run over TLS.
   A device is revoked and a step is left waiting for approval.
2. An encrypted snapshot is exported and imported on a standby (different port).
3. The primary is hard-killed. The standby is promoted (epoch 2) and started.
4. The agent fails over by itself; the pending approval is approved on the new primary
   and the command runs there.
5. The old primary comes back still believing it is primary (epoch 1). The device
   refuses its session. Revocation is preserved and `syrus ctl verify` passes.
"""
from __future__ import annotations

import asyncio
import os
import ssl
import subprocess
import sys

import pytest
import websockets

from syrus import cli
from syrus.agent.runtime import Agent, StaleControlPlane, enroll
from syrus.common import crypto
from syrus.server import failover
from syrus.server.setup import init_data_dir

from test_restart_integration import CLI, ControlPlane, _free_port, _until

PASS = "integration test passphrase"


def test_primary_outage_promotes_standby_and_fences_the_old_primary(tmp_path):
    primary_dir, standby_dir = tmp_path / "primary", tmp_path / "standby"
    p_port, s_port = _free_port(), _free_port()
    init_data_dir(primary_dir, port=p_port)
    primary = ControlPlane(primary_dir, p_port, tmp_path / "primary.log")
    standby: ControlPlane | None = None
    agent_proc: subprocess.Popen | None = None
    marker = tmp_path / "ran.txt"
    try:
        primary.start()
        cmd = [sys.executable, "-c", f"open({str(marker)!r}, 'a').write('ran\\n'); print('done')"]
        token = primary.post("/v1/admin/enrollment-tokens", {})["token"]
        agent_dir = tmp_path / "agent"
        enroll(primary.base, primary_dir / "tls" / "ca.pem", token, "laptop", agent_dir,
               commands={"mark": cmd})
        assert cli.main(["agent", "--agent-dir", str(agent_dir), "add-standby",
                         f"https://localhost:{s_port}"]) == 0
        # A second device that gets revoked before the snapshot.
        token2 = primary.post("/v1/admin/enrollment-tokens", {})["token"]
        enroll(primary.base, primary_dir / "tls" / "ca.pem", token2, "lost-phone", tmp_path / "agent2")
        primary.post("/v1/devices/lost-phone/revoke")

        agent_proc = subprocess.Popen([*CLI, "agent", "--agent-dir", str(agent_dir), "run"],
                                      stdout=(tmp_path / "agent.log").open("ab"), stderr=subprocess.STDOUT)
        _until(lambda: any(d["online"] for d in primary.get("/v1/devices")), 30, "agent online")
        task_id = primary.post("/v1/tasks/direct", {"device": "laptop", "capability": "exec.run",
                                                    "args": {"command_id": "mark"}})["id"]
        waiting = _until(lambda: (t := primary.get(f"/v1/tasks/{task_id}"))["status"] == "awaiting_approval"
                         and t, 20, "approval request")
        approval_id = waiting["steps"][0]["approval_id"]

        snap = tmp_path / "primary.syrus"
        failover.export_snapshot(primary_dir, snap, PASS)
        failover.import_snapshot(snap, standby_dir, PASS, port=s_port)

        primary.kill()                                   # outage
        failover.promote(standby_dir)                    # operator promotes the standby
        standby = ControlPlane(standby_dir, s_port, tmp_path / "standby.log")
        standby.start()
        assert standby.get("/v1/control")["epoch"] == 2

        _until(lambda: any(d["online"] for d in standby.get("/v1/devices")), 90, "agent fails over")
        assert [a["id"] for a in standby.get("/v1/approvals")] == [approval_id]
        standby.post(f"/v1/approvals/{approval_id}/approve")
        done = _until(lambda: (t := standby.get(f"/v1/tasks/{task_id}"))["finished_at"] and t, 60,
                      "task to finish on the promoted standby")
        assert done["status"] == "completed", done
        assert marker.read_text().count("ran") == 1

        devices = {d["name"]: d["status"] for d in standby.get("/v1/devices")}
        assert devices["lost-phone"] == "revoked"
        assert (agent_dir / "epoch.json").exists() and Agent(agent_dir).known_epoch == 2

        # The old primary returns, still thinking it is primary at epoch 1.
        primary.start()
        assert primary.get("/v1/control") == {**primary.get("/v1/control"), "role": "primary", "epoch": 1}

        async def try_old_primary() -> None:
            agent = Agent(agent_dir)
            ctx = ssl.create_default_context(cafile=str(agent_dir / "ca.pem"))
            async with websockets.connect(f"wss://localhost:{p_port}/v1/agent/ws", ssl=ctx) as ws:
                await agent._session(ws)

        with pytest.raises(StaleControlPlane):
            asyncio.run(try_old_primary())
        assert not any(d["online"] for d in primary.get("/v1/devices") if d["name"] == "laptop")

        assert cli.main(["ctl", "--data-dir", str(standby_dir), "--server", standby.base, "verify"]) == 0
    except AssertionError as exc:
        logs = "\n".join(f"--- {n}\n" + (tmp_path / n).read_text(errors="replace")[-3000:]
                         for n in ("primary.log", "standby.log", "agent.log") if (tmp_path / n).exists())
        raise AssertionError(f"{exc}\n{logs}") from exc
    finally:
        if agent_proc is not None:
            agent_proc.kill()
            agent_proc.wait(timeout=15)
        for cp in (primary, standby):
            if cp is not None and cp.proc is not None and cp.proc.poll() is None:
                cp.kill()
            if cp is not None:
                cp.http.close()
