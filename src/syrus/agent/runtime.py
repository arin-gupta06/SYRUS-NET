"""Device agent: enrolls with the control plane and executes signed, approved jobs."""
from __future__ import annotations

import asyncio
import threading
import json
import logging
import os
import platform
import ssl
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import psutil
import websockets

from ..common import crypto, wireguard
from ..common.capabilities import CATALOG
from ..common.security import secure_path
from ..common.net import InsecureEndpoint, validate_server_url, websocket_url
from .host import HostAdapter, HostError
from .pilot_win import WindowsPilotDriver
from .replay import ReplayStore

log = logging.getLogger("syrus.agent")

HELLO_PURPOSE = "syrus-agent-hello"
ENROLL_PURPOSE = "syrus-enroll"
JOB_STATUS_PURPOSE = "syrus-job-status"
EPOCH_PURPOSE = "syrus-epoch"
EPOCH_FILE = "epoch.json"


class StaleControlPlane(ConnectionError):
    """The control plane's epoch is older than one this device already followed."""
HEARTBEAT_S = 10
DEFAULT_COMMANDS = {"hostname": ["hostname"], "whoami": ["whoami"]}
AGENT_KEY_FILE = "agent_ed25519.pem"


def default_agent_dir() -> Path:
    return Path.home() / ".syrus" / "agent"


class EnrollmentError(RuntimeError):
    pass


def enroll(server: str, ca_path: Path, token: str, name: str, agent_dir: Path,
           roots: list[str] | None = None, commands: dict[str, list[str]] | None = None,
           overlay: bool = False, use_overlay_url: bool = True) -> dict[str, Any]:
    """Enroll this device. With ``overlay=True`` a WireGuard key is created and registered,
    and a client tunnel config is written next to the agent's key (owner-only)."""
    agent_dir = Path(agent_dir)
    if (agent_dir / "agent.json").exists():
        raise EnrollmentError(f"{agent_dir} already holds an enrolled agent")
    shared = agent_dir / "shared"
    roots = roots if roots is not None else [str(shared)]
    commands = commands if commands is not None else DEFAULT_COMMANDS
    pilot_apps = (
        {
            "calculator": ["calc.exe"],
            "notepad": ["notepad.exe"],
            "paint": ["mspaint.exe"],
            "explorer": ["explorer.exe"],
            "edge": ["cmd.exe", "/c", "start", "", "msedge"],
            "chrome": ["cmd.exe", "/c", "start", "", "chrome"],
            "settings": ["cmd.exe", "/c", "start", "", "ms-settings:"],
        }
        if sys.platform == "win32" else {}
    )
    pilot_windows = ["calculator", "notepad", "paint", "explorer", "edge", "chrome"] if sys.platform == "win32" else []

    key = crypto.generate_identity()
    pub = crypto.public_b64(key)
    pilot_driver = WindowsPilotDriver() if (sys.platform == "win32" and pilot_windows) else None
    adapter = HostAdapter(roots, commands, pilot_apps=pilot_apps, pilot_windows=pilot_windows, pilot_driver=pilot_driver)
    proof_body: dict[str, Any] = {"purpose": ENROLL_PURPOSE, "name": name, "public_key": pub}
    wg_private = wg_public = None
    if overlay:
        wg_private, wg_public = wireguard.generate_keypair()
        proof_body["wg_public_key"] = wg_public
    body = {"token": token, "name": name, "os": platform.platform(), "public_key": pub,
            "proof": crypto.sign(key, proof_body), "capabilities": adapter.capabilities()}
    if wg_public:
        body["wg_public_key"] = wg_public
    try:
        server = validate_server_url(server)
        r = httpx.post(f"{server}/v1/enroll", json=body, verify=str(ca_path), timeout=15)
    except InsecureEndpoint as exc:
        raise EnrollmentError(str(exc)) from exc
    except httpx.HTTPError as exc:
        raise EnrollmentError(f"cannot reach control plane: {exc}") from exc
    except OSError as exc:
        raise EnrollmentError(f"cannot read CA file {ca_path}: {exc}") from exc
    if r.status_code != 200:
        raise EnrollmentError(f"enrollment refused ({r.status_code}): {r.text}")
    resp = r.json()
    agent_dir.mkdir(parents=True, exist_ok=True)
    # Lock the directory before writing anything into it.
    secure_path(agent_dir)
    shared.mkdir(exist_ok=True)
    (agent_dir / "ca.pem").write_bytes(Path(ca_path).read_bytes())
    crypto.save_private_key(key, agent_dir / AGENT_KEY_FILE)
    cfg = {"server": server, "device_id": resp["device_id"], "name": name,
           "control_public_key": resp["control_public_key"], "roots": roots, "commands": commands,
           "pilot_apps": pilot_apps, "pilot_windows": pilot_windows}
    bundle = resp.get("overlay")
    if overlay:
        if not isinstance(bundle, dict) or wg_private is None:
            raise EnrollmentError("control plane did not return overlay settings")
        conf = agent_dir / f"{bundle['interface']}.conf"
        wireguard.write_config(conf, wireguard.render_client_config(
            wg_private, bundle["address"], bundle["network"], bundle["server_public_key"],
            bundle["endpoints"][0], bundle["keepalive_s"]))
        cfg["overlay"] = {**bundle, "config_file": str(conf), "direct_server": server}
        if use_overlay_url:
            cfg["server"] = validate_server_url(bundle["server_url"])
    (agent_dir / "agent.json").write_text(json.dumps(cfg, indent=2))
    secure_path(agent_dir)
    return cfg


class Agent:
    def __init__(self, agent_dir: Path):
        self.dir = Path(agent_dir)
        self.cfg = json.loads((self.dir / "agent.json").read_text())
        self.key = crypto.load_private_key(self.dir / AGENT_KEY_FILE)
        secure_path(self.dir)
        self.device_id: str = self.cfg["device_id"]
        self.control_pub: str = self.cfg["control_public_key"]
        pilot_apps = self.cfg.get("pilot_apps") or {}
        pilot_windows = self.cfg.get("pilot_windows") or []
        pilot_driver = WindowsPilotDriver() if (sys.platform == "win32" and pilot_windows) else None
        self.pilot_stop = threading.Event()
        self.host = HostAdapter(
            self.cfg.get("roots", []),
            self.cfg.get("commands", {}),
            pilot_apps=pilot_apps,
            pilot_windows=pilot_windows,
            pilot_driver=pilot_driver,
            pilot_runner=self._make_pilot_runner(pilot_apps),
            google=self._make_google(),
        )
        agent_root = self.dir.resolve()
        for r in self.host.roots:
            if agent_root == r or agent_root.is_relative_to(r):
                raise ValueError(f"allowed root {r} contains the agent's key directory; refusing to start")
        self.replay = ReplayStore(self.dir / "replay.json")
        max_jobs = int(self.cfg.get("max_concurrent_jobs", 1))
        self._job_slots = asyncio.Semaphore(max(1, min(max_jobs, 8)))
        self._workers: set[asyncio.Task] = set()
        self._running: set[str] = set()
        self._session_ready = False
        self._stop = asyncio.Event()

    def _make_google(self) -> Any:
        """Gmail/Calendar connector if this device has signed in (`syrus google login`)."""
        if self.cfg.get("google", True) is False:
            return None
        try:
            from .google_conn import GoogleConnector
        except ImportError:
            return None
        gdir = Path(self.cfg["google_dir"]).expanduser() if self.cfg.get("google_dir") else None
        conn = GoogleConnector(gdir)
        if not conn.available():
            return None
        try:
            import googleapiclient  # noqa: F401
        except ImportError:
            log.info("Google token found but google-api-python-client is not installed")
            return None
        return conn

    def _make_pilot_runner(self, pilot_apps: dict[str, list[str]]) -> Any:
        """Autonomous pilot (Windows + UI Automation + local Ollama). Opt out: "pilot_autonomy": false."""
        if sys.platform != "win32" or self.cfg.get("pilot_autonomy", True) is False:
            return None
        try:
            import uiautomation  # noqa: F401
        except ImportError:
            log.info("pilot.task unavailable: install 'uiautomation' to enable autonomous pilot")
            return None
        from .desktop_win import StopWatch, WindowsDesktop
        from .pilot_brain import OllamaPilotBrain
        from .pilot_loop import Lease, PilotLoop

        brain = OllamaPilotBrain(self.cfg.get("pilot_ollama_url", "http://127.0.0.1:11434"),
                                 self.cfg.get("pilot_model", "qwen3:8b"))

        def run(request: str, max_actions: int, max_seconds: int, history: list[str],
                approved: dict[str, Any] | None) -> dict[str, Any]:
            self.pilot_stop.clear()
            stop = StopWatch(external=self.pilot_stop)
            desktop = WindowsDesktop(extra_apps=pilot_apps, stop=stop)
            loop = PilotLoop(desktop, brain, stop=stop)
            return loop.run(Lease(request, max_actions, max_seconds), history, approved).as_dict()

        return run

    def stop(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------------ run
    def overlay_roamer(self, adapter: wireguard.WireGuardAdapter | None = None
                       ) -> wireguard.EndpointRoamer | None:
        """Endpoint roaming for the overlay tunnel, if this agent uses one and wg is usable."""
        ov = self.cfg.get("overlay")
        if not ov:
            return None
        adapter = adapter or wireguard.default_adapter()
        diag = adapter.diagnose(ov["interface"])
        if not diag.available:
            log.warning("overlay configured but not active: %s", diag.detail)
            return None
        return wireguard.EndpointRoamer(adapter, ov["interface"], ov["server_public_key"],
                                        ov["endpoints"])

    async def _roam(self, roamer: wireguard.EndpointRoamer, interval_s: float = 30.0) -> None:
        while not self._stop.is_set():
            try:
                switched = roamer.check()
                if switched:
                    log.info("overlay handshake stale; switched endpoint to %s", switched)
            except (wireguard.OverlayError, OSError) as exc:
                log.warning("overlay endpoint check failed: %s", exc)
            try:
                await asyncio.wait_for(self._stop.wait(), interval_s)
            except asyncio.TimeoutError:
                pass

    async def run_forever(self) -> None:
        roamer = self.overlay_roamer()
        roam_task = asyncio.create_task(self._roam(roamer)) if roamer else None
        try:
            await self._run_sessions()
        finally:
            if roam_task:
                roam_task.cancel()

    async def _run_sessions(self) -> None:
        # The primary first, then any standby control planes (same CA, same control key).
        servers = [validate_server_url(s) for s in
                   dict.fromkeys([self.cfg["server"], *self.cfg.get("standby_servers", [])])]
        ssl_ctx = ssl.create_default_context(cafile=str(self.dir / "ca.pem"))
        index = 0
        delay = 1.0
        while not self._stop.is_set():
            self._session_ready = False
            url = websocket_url(servers[index])
            try:
                async with websockets.connect(url, ssl=ssl_ctx if url.startswith("wss") else None,
                                              max_size=2**24) as ws:
                    await self._session(ws)
            except InsecureEndpoint:
                raise
            except Exception as exc:
                log.warning("connection to %s lost: %s", servers[index], exc)
            if self._session_ready:
                delay = 1.0  # an authenticated session existed; reconnect promptly
            else:
                index = (index + 1) % len(servers)   # unreachable, standby or stale: try the next
            if self._stop.is_set():
                break
            log.info("reconnecting in %.0fs", delay)
            try:
                await asyncio.wait_for(self._stop.wait(), delay)
            except asyncio.TimeoutError:
                pass
            delay = min(delay * 2, 30.0)

    async def _session(self, ws) -> None:
        msg = json.loads(await asyncio.wait_for(ws.recv(), 10))
        if msg.get("type") != "challenge":
            raise ConnectionError(f"expected challenge, got: {msg.get('error', msg.get('type'))}")
        self._check_session_epoch(msg)
        proof = crypto.sign(self.key, {"purpose": HELLO_PURPOSE, "nonce": msg["nonce"], "device_id": self.device_id})
        await ws.send(json.dumps({"type": "hello", "device_id": self.device_id, "signature": proof,
                                  "capabilities": self.host.capabilities()}))
        ready = json.loads(await asyncio.wait_for(ws.recv(), 10))
        if ready.get("type") != "ready":
            raise ConnectionError(f"control plane refused session: {ready.get('error', ready)}")
        self._session_ready = True
        log.info("connected as %s (%s)", self.cfg["name"], self.device_id)
        hb = asyncio.create_task(self._heartbeat(ws))
        jobs: set[asyncio.Task] = set()
        job_tasks: dict[str, asyncio.Task] = {}
        try:
            async for raw in ws:
                m = json.loads(raw)
                if m.get("type") == "job":
                    t = asyncio.create_task(self._handle_job(ws, m))
                    jobs.add(t)
                    job_id = str(m.get("job", {}).get("job_id"))
                    job_tasks[job_id] = t
                    t.add_done_callback(jobs.discard)
                    t.add_done_callback(lambda _t, jid=job_id: job_tasks.pop(jid, None))
                elif m.get("type") == "job_status_request":
                    job_id, nonce = m.get("job_id"), m.get("nonce")
                    if isinstance(job_id, str) and job_id and isinstance(nonce, str) and nonce:
                        await ws.send(json.dumps(self.job_status(job_id[:64], nonce[:128])))
                elif m.get("type") == "cancel":
                    t = job_tasks.get(str(m.get("job_id")))
                    if t is not None and not t.done():
                        self.pilot_stop.set()   # a running pilot loop is in a thread: stop it too
                        t.cancel()
                elif m.get("type") == "bye":
                    log.warning("control plane ended session: %s", m.get("reason"))
                    break
        finally:
            hb.cancel()
            for t in jobs:
                t.cancel()

    async def _heartbeat(self, ws) -> None:
        while True:
            tel = {"cpu_percent": psutil.cpu_percent(), "mem_percent": psutil.virtual_memory().percent,
                   "time": time.time()}
            await ws.send(json.dumps({"type": "heartbeat", "telemetry": tel}))
            await asyncio.sleep(HEARTBEAT_S)

    # --------------------------------------------------------------- epochs
    @property
    def known_epoch(self) -> int:
        try:
            value = json.loads((self.dir / EPOCH_FILE).read_text()).get("epoch", 0)
            return value if isinstance(value, int) and not isinstance(value, bool) else 0
        except (OSError, ValueError):
            return 0

    def _remember_epoch(self, epoch: int) -> None:
        if epoch > self.known_epoch:
            tmp = self.dir / (EPOCH_FILE + ".tmp")
            tmp.write_text(json.dumps({"epoch": epoch, "seen_at": time.time()}))
            os.replace(tmp, self.dir / EPOCH_FILE)
            log.info("control plane epoch is now %d", epoch)

    def _check_session_epoch(self, challenge: dict[str, Any]) -> None:
        """Refuse a control plane older than one we have already followed (fencing)."""
        epoch = challenge.get("epoch", 1)
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
            raise ConnectionError("control plane sent an invalid epoch")
        if "epoch_sig" in challenge or epoch != 1:
            statement = {"purpose": EPOCH_PURPOSE, "epoch": epoch, "nonce": challenge.get("nonce")}
            if not crypto.verify(self.control_pub, statement, str(challenge.get("epoch_sig", ""))):
                raise ConnectionError("control plane epoch signature is invalid")
        if epoch < self.known_epoch:
            raise StaleControlPlane(f"control plane epoch {epoch} is older than {self.known_epoch}; "
                                    "it has been superseded by a promoted standby")
        self._remember_epoch(epoch)

    # ----------------------------------------------------------------- jobs
    def _check_job(self, m: dict[str, Any]) -> dict[str, Any]:
        job = m.get("job")
        if not isinstance(job, dict) or not crypto.verify(self.control_pub, job, str(m.get("sig", ""))):
            raise HostError("job signature invalid")
        if job.get("device_id") != self.device_id:
            raise HostError("job addressed to a different device")
        now = time.time()
        if job.get("expires_at", 0) < now:
            raise HostError("job expired")
        if not isinstance(job.get("job_id"), str) or not job["job_id"]:
            raise HostError("job has no valid id")
        epoch = job.get("epoch", 1)
        if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < self.known_epoch:
            raise HostError("job comes from a superseded control plane (stale epoch)")
        self._check_authorization(job, now)
        if not self.replay.check_and_add(job["job_id"], float(job["expires_at"]), now):
            raise HostError("job replay rejected or replay state unavailable")
        self._remember_epoch(epoch)   # signed by the control key, so a newer epoch is authoritative
        return job

    def _check_authorization(self, job: dict[str, Any], now: float) -> None:
        """The signed job must carry a policy decision bound to this exact operation."""
        auth = job.get("authorization")
        if not isinstance(auth, dict) or auth.get("purpose") != "syrus-execution-grant":
            raise HostError("job is missing its execution authorization")
        for field in ("job_id", "device_id", "capability", "args"):
            if auth.get(field) != job.get(field):
                raise HostError(f"execution authorization does not match job {field}")
        if auth.get("expires_at") != job.get("expires_at") or float(auth["expires_at"]) < now:
            raise HostError("execution authorization expired")
        if auth.get("policy_effect") not in ("allow", "confirm", "grant"):
            raise HostError("execution authorization has no valid policy decision")
        if auth.get("policy_effect") == "confirm" and not auth.get("approval_id"):
            raise HostError("confirmed operation has no approval")
        if auth.get("policy_effect") == "grant" and not auth.get("grant_id"):
            raise HostError("grant-authorized operation has no grant")
        cap = CATALOG.get(job["capability"])
        if cap is not None and cap.risk == "high" and not auth.get("approval_id"):
            raise HostError("high-risk operation has no approval")

    async def _execute_host(self, capability: str, args: dict[str, Any]) -> dict[str, Any]:
        # The worker owns the concurrency slot until the blocking operation really finishes.
        # Cancelling the awaiting coroutine must not release a slot while a command still runs.
        async with self._job_slots:
            return await asyncio.to_thread(self.host.execute, capability, args)

    async def _run_job(self, job: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Execute an accepted job and journal its signed outcome.

        This runs as its own task so the outcome is recorded even if the session that
        delivered the job is lost; the control plane can then ask for it later.
        """
        job_id = job["job_id"]
        self._running.add(job_id)
        ok, output, error = False, None, None
        try:
            output = await self._execute_host(job["capability"], job.get("args", {}))
            ok = True
        except HostError as exc:
            error = str(exc)
        except Exception as exc:
            log.exception("job failed")
            error = f"internal error: {type(exc).__name__}"
        finally:
            self._running.discard(job_id)
        body = {"job_id": job_id, "device_id": self.device_id, "ok": ok, "output": output, "error": error}
        sig = crypto.sign(self.key, body)
        if not self.replay.record_result(job_id, body, sig):
            log.warning("could not journal the outcome of job %s", job_id)
        return body, sig

    async def _handle_job(self, ws, m: dict[str, Any]) -> None:
        job_id = (m.get("job") or {}).get("job_id")
        try:
            job = self._check_job(m)
            log.info("job %s: %s", job["job_id"], job["capability"])
            worker = asyncio.create_task(self._run_job(job))
            self._workers.add(worker)
            worker.add_done_callback(self._workers.discard)
            body, sig = await asyncio.shield(worker)
        except asyncio.CancelledError:
            raise
        except HostError as exc:
            body = {"job_id": job_id, "device_id": self.device_id, "ok": False, "output": None,
                    "error": str(exc)}
            sig = crypto.sign(self.key, body)
        try:
            await ws.send(json.dumps({"type": "result", **{k: v for k, v in body.items() if k != "device_id"},
                                      "sig": sig}))
        except Exception:
            log.warning("could not return result for job %s", job_id)

    def job_status(self, job_id: str, nonce: str) -> dict[str, Any]:
        """Signed answer to "what happened to this job?", bound to the server's nonce."""
        record = self.replay.lookup(job_id)
        if record is None:
            # Never received: block the id for good before saying so, so it can never run later.
            if self.replay.tombstone(job_id):
                record = {"state": "tombstone"}
            else:
                record = self.replay.lookup(job_id)
        ok: bool | None = None
        error: str | None = None
        result: dict[str, Any] | None = None
        result_sig: str | None = None
        if record is None:
            # The tombstone could not be stored, or the journal's history is incomplete:
            # refuse to claim "not received" because that would allow a second run.
            state = "interrupted"
            error = "agent cannot vouch that the job never ran"
        elif record["state"] == "tombstone":
            state = "not_received"
        elif record["state"] == "accepted":
            state = "running" if job_id in self._running else "interrupted"
        else:
            state = "done"
            raw_res = record.get("result")
            result = raw_res if isinstance(raw_res, dict) else None
            result_sig = record.get("sig")
            ok = bool(result["ok"]) if result else bool(record.get("ok"))
            error = result["error"] if result else record.get("error")
        status = {"purpose": JOB_STATUS_PURPOSE, "job_id": job_id, "device_id": self.device_id,
                  "nonce": nonce, "state": state, "ok": ok, "error": error}
        reply = {"type": "job_status", "job_id": job_id, "nonce": nonce, "state": state,
                 "ok": ok, "error": error, "sig": crypto.sign(self.key, status)}
        if result is not None:
            reply.update(result=result, result_sig=result_sig)
        return reply
