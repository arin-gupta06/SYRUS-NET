"""`syrus` command line: provisioning, server, device agent and admin client."""
from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx

from .agent.runtime import Agent, EnrollmentError, default_agent_dir, enroll
from .common.net import InsecureEndpoint, validate_server_url
from .server.setup import init_data_dir


def default_data_dir() -> Path:
    return Path(os.environ.get("SYRUS_DATA_DIR", Path.home() / ".syrus" / "server"))


# ------------------------------------------------------------------ admin client
class Client:
    def __init__(self, args: argparse.Namespace):
        data = Path(args.data_dir)
        cfg = json.loads((data / "config.json").read_text()) if (data / "config.json").exists() else {}
        self.base = args.server or f"https://localhost:{cfg.get('port', 8443)}"
        try:
            self.base = validate_server_url(self.base)
        except InsecureEndpoint as exc:
            sys.exit(str(exc))
        token = args.token or ((data / "admin_token").read_text().strip() if (data / "admin_token").exists() else "")
        ca = args.ca or str(data / "tls" / "ca.pem")
        self.http = httpx.Client(base_url=self.base, verify=ca, headers={"Authorization": f"Bearer {token}"}, timeout=30)

    def call(self, method: str, path: str, **kw) -> Any:
        try:
            r = self.http.request(method, path, **kw)
        except httpx.HTTPError as exc:
            sys.exit(f"cannot reach control plane at {self.base}: {exc}")
        if r.status_code >= 400:
            sys.exit(f"error {r.status_code}: {r.text}")
        return r.json()


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _watch(c: Client, task: dict[str, Any], interactive: bool = True) -> int:
    seen: set[str] = set()
    while True:
        t = c.call("GET", f"/v1/tasks/{task['id']}")
        if t["status"] == "awaiting_approval":
            for a in c.call("GET", "/v1/approvals"):
                if a["task_id"] != t["id"] or a["id"] in seen:
                    continue
                seen.add(a["id"])
                print(f"\nApproval needed [{a['risk']} risk]: {a['capability']} {json.dumps(a['args'])}"
                      f"\n  device: {a['device_id']}  reason: {a['reason']}")
                if a.get("plain_prompt"):
                    print(f"  {a['plain_prompt']}")
                if interactive and sys.stdin.isatty():
                    verb = "approve" if input("  approve? [y/N] ").strip().lower() == "y" else "deny"
                    c.call("POST", f"/v1/approvals/{a['id']}/{verb}")
                else:
                    print(f"  waiting; run: syrus ctl approve {a['id']}   (or deny)")
        if t["finished_at"]:
            break
        time.sleep(0.5)
    print(f"\nTask {t['id']}: {t['status']}")
    if t.get("clarification"):
        print("Model asks:", t["clarification"])
    if t.get("error"):
        print("Error:", t["error"])
    for s in t["steps"]:
        print(f"- {s['id']} {s['capability']} on {s['device']}: {s['status']}"
              + (f" ({s['error']})" if s.get("error") else ""))
        if s.get("result") is not None:
            print(json.dumps(s["result"], indent=2))
    return 0 if t["status"] == "completed" else 1


def cmd_ctl(args: argparse.Namespace) -> int:
    c = Client(args)
    a = args.ctl_cmd
    if a == "token":
        r = c.call("POST", "/v1/admin/enrollment-tokens", json={"tags": args.tag, "ttl_s": args.ttl})
        print(r["token"])
        print(f"(single use, expires in {r['expires_in_s']}s)", file=sys.stderr)
    elif a == "devices":
        for d in c.call("GET", "/v1/devices"):
            caps = ",".join(x["name"] for x in d["capabilities"])
            print(f"{d['name']:<20} {d['id']}  {'ONLINE ' if d['online'] else 'offline'} {d['status']:<8} "
                  f"fp={d['fingerprint'][:12]} tags={d['tags']} caps={caps}")
    elif a == "overlay":
        _print(c.call("GET", "/v1/overlay"))
    elif a == "overlay-sync":
        _print(c.call("POST", "/v1/overlay/sync"))
    elif a == "agents":
        for d in c.call("GET", "/v1/agents"):
            caps = ",".join(x["name"] for x in d["capabilities"])
            print(f"{d['name']:<20} {d['id']}  {'ONLINE ' if d['online'] else 'offline'} {d['status']:<8} "
                  f"host={d['host_device_id']} caps={caps}")
    elif a == "agent-token":
        caps = [{"name": n, "meta": {}} for n in args.capability]
        r = c.call("POST", "/v1/admin/agent-tokens", json={
            "name": args.name, "host_device": args.host, "capabilities": caps, "ttl_s": args.ttl})
        print(r["token"])
        print(f"(single use, expires in {r['expires_in_s']}s)", file=sys.stderr)
    elif a == "agent-revoke":
        _print(c.call("POST", f"/v1/agents/{args.agent}/revoke"))
    elif a == "revoke":
        _print(c.call("POST", f"/v1/devices/{args.device}/revoke"))
    elif a == "caps":
        _print(c.call("GET", "/v1/capabilities"))
    elif a == "run":
        task = c.call("POST", "/v1/tasks/direct", json={"device": args.device, "capability": args.capability,
                                                         "args": json.loads(args.args)})
        return _watch(c, task)
    elif a == "agent-run":
        task = c.call("POST", "/v1/tasks/agent", json={"agent": args.agent, "capability": args.capability,
                                                        "args": json.loads(args.args)})
        return _watch(c, task)
    elif a == "ask":
        task = c.call("POST", "/v1/tasks", json={"intent": " ".join(args.intent)})
        return _watch(c, task)
    elif a == "tasks":
        for t in c.call("GET", "/v1/tasks"):
            print(f"{t['id']}  {t['status']:<20} {t['intent']}")
    elif a == "cancel":
        _print(c.call("POST", f"/v1/tasks/{args.task_id}/cancel"))
    elif a == "attempts":
        _print(c.call("GET", f"/v1/tasks/{args.task_id}/attempts"))
    elif a == "approvals":
        _print(c.call("GET", "/v1/approvals", params={"status": args.status}))
    elif a == "grants":
        _print(c.call("GET", "/v1/grants", params={"all": "true" if args.all else "false"}))
    elif a == "grant":
        body = {"subject_type": args.subject_type, "subject": args.subject,
                "capability": args.capability, "constraints": json.loads(args.constraints),
                "purpose": args.purpose, "ttl_s": args.ttl, "max_uses": args.max_uses}
        _print(c.call("POST", "/v1/grants", json=body))
    elif a == "grant-revoke":
        _print(c.call("POST", f"/v1/grants/{args.grant_id}/revoke"))
    elif a == "dry-run":
        path = "/v1/tasks/agent/dry-run" if args.target_type == "agent" else "/v1/tasks/dry-run"
        key = "agent" if args.target_type == "agent" else "device"
        _print(c.call("POST", path, json={key: args.target, "capability": args.capability,
                                           "args": json.loads(args.args)}))
    elif a in ("approve", "deny"):
        _print(c.call("POST", f"/v1/approvals/{args.approval_id}/{a}"))
    elif a == "audit":
        for e in reversed(c.call("GET", "/v1/audit", params={"limit": args.limit})):
            ts = time.strftime("%H:%M:%S", time.localtime(e["ts"]))
            print(f"{e['seq']:>5} {ts} {e['actor']:<22} {e['event']:<22} {json.dumps(e['data'])[:140]}")
    elif a == "verify":
        r = c.call("GET", "/v1/audit/verify")
        _print(r)
        return 0 if r["ok"] else 2
    return 0


# ------------------------------------------------------------------ other commands
def cmd_init(args: argparse.Namespace) -> int:
    info = init_data_dir(Path(args.data_dir), args.host, args.port)
    print(f"Initialised control plane in {info['data_dir']}")
    print(f"Certificate valid for: {', '.join(info['hosts'])}")
    print(f"Control identity fingerprint: {info['control_fingerprint']}")
    print(f"Copy this file to each device you enroll: {Path(info['data_dir']) / 'tls' / 'ca.pem'}")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .server.app import create_app

    data = Path(args.data_dir)
    cfg = json.loads((data / "config.json").read_text())
    app = create_app(data)
    uvicorn.run(app, host=args.bind, port=args.port or cfg["port"],
                ssl_certfile=str(data / "tls" / "server.pem"), ssl_keyfile=str(data / "tls" / "server.key"),
                log_level="info")
    return 0


def cmd_agent(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    agent_dir = Path(args.agent_dir)
    if args.agent_cmd == "enroll":
        try:
            cfg = enroll(args.server, Path(args.ca), args.token, args.name, agent_dir, args.root or None,
                         overlay=args.overlay, use_overlay_url=not args.keep_direct_url)
        except EnrollmentError as exc:
            sys.exit(str(exc))
        print(f"Enrolled as {cfg['name']} ({cfg['device_id']}). Allowed roots: {cfg['roots']}")
        print(f"Allowed commands: {sorted(cfg['commands'])}  (edit {agent_dir / 'agent.json'} to change)")
        if cfg.get("overlay"):
            ov = cfg["overlay"]
            print(f"Overlay address {ov['address']}. Tunnel config: {ov['config_file']}")
            print("Import it into WireGuard (or run: wireguard /installtunnelservice <file> as admin).")
            print(f"The agent will connect to {cfg['server']}")
        return 0
    if args.agent_cmd == "add-standby":
        try:
            url = validate_server_url(args.url)
        except InsecureEndpoint as exc:
            sys.exit(str(exc))
        cfg_path = agent_dir / "agent.json"
        cfg = json.loads(cfg_path.read_text())
        cfg["standby_servers"] = list(dict.fromkeys([*cfg.get("standby_servers", []), url]))
        cfg_path.write_text(json.dumps(cfg, indent=2))
        print(f"Standby control planes: {cfg['standby_servers']}")
        return 0
    agent = Agent(agent_dir)
    try:
        asyncio.run(agent.run_forever())
    except KeyboardInterrupt:
        pass
    return 0


def _passphrase(confirm: bool) -> str:
    env = os.environ.get("SYRUS_SNAPSHOT_PASSPHRASE")
    if env:
        return env
    import getpass
    first = getpass.getpass("Snapshot passphrase: ")
    if confirm and getpass.getpass("Repeat passphrase: ") != first:
        sys.exit("passphrases do not match")
    return first


def cmd_failover(args: argparse.Namespace) -> int:
    from .server import failover

    data = Path(args.data_dir)
    try:
        if args.failover_cmd == "export":
            info = failover.export_snapshot(data, Path(args.out), _passphrase(confirm=True))
            print(f"Snapshot written to {info['file']} (epoch {info['epoch']}, audit head "
                  f"{info['audit_head']['seq']}, {info['counts']})")
            print("It contains private keys. Move it only over a channel you trust, then delete it.")
        elif args.failover_cmd == "import":
            info = failover.import_snapshot(Path(args.snapshot), data, _passphrase(confirm=False),
                                            args.host, args.port)
            print(f"Standby restored in {info['data_dir']} (epoch {info['epoch']}, from "
                  f"{info['source_host']}, {info['counts']})")
            print(f"Certificate covers: {', '.join(info['hosts'])}")
            print("Start it with `syrus serve`; it stays read-only until `syrus failover promote`.")
        elif args.failover_cmd == "promote":
            info = failover.promote(data)
            print(f"Now primary at epoch {info['epoch']}. Restart `syrus serve` on this node.")
            print("Devices that reach this node will refuse jobs from the old primary.")
        elif args.failover_cmd == "demote":
            info = failover.demote(data)
            print(f"Now standby at epoch {info['epoch']}. Restart `syrus serve` to apply.")
        else:
            cfg = json.loads((data / "config.json").read_text())
            role, epoch = failover.role_and_epoch(cfg)
            print(json.dumps({"role": role, "epoch": epoch}))
    except failover.SnapshotError as exc:
        sys.exit(str(exc))
    return 0


def cmd_google(args: argparse.Namespace) -> int:
    from .agent import google_conn as g

    gdir = Path(args.dir).expanduser() if args.dir else g.default_dir()
    try:
        if args.google_cmd == "login":
            token = g.login(gdir, open_browser=not args.no_browser)
            print(f"Connected. Token saved (owner-only) to {token}")
            print("Restart `syrus agent run` so this device offers mail.* and calendar.* .")
        elif args.google_cmd == "status":
            conn = g.GoogleConnector(gdir)
            mail = conn.mail_list(max_results=3)
            cal = conn.calendar_list(days=1)
            print(f"Gmail OK: {mail['count']} recent messages readable.")
            for m in mail["messages"]:
                print(f"  - {m['from'][:40]} | {m['subject'][:60]}")
            print(f"Calendar OK: {cal['count']} event(s) today.")
            for e in cal["events"]:
                print(f"  - {e['start']} {e['title'][:60]}")
        else:
            (gdir / "token.json").unlink(missing_ok=True)
            print("Local token deleted. Also remove SYRUS-NET at myaccount.google.com -> Security -> "
                  "Third-party apps to revoke it on Google's side.")
    except g.GoogleError as exc:
        sys.exit(str(exc))
    return 0


def cmd_overlay(args: argparse.Namespace) -> int:
    from .common.wireguard import OverlayError
    from .server.overlay import init_overlay

    try:
        info = init_overlay(Path(args.data_dir), args.endpoint, network=args.network,
                            listen_port=args.listen_port, interface=args.interface,
                            require_overlay=args.require)
    except (OverlayError, FileExistsError) as exc:
        sys.exit(str(exc))
    print(f"Overlay {info['network']} configured; control plane address {info['server_address']}")
    print(f"Server WireGuard public key: {info['server_public_key']}")
    print(f"Server tunnel config: {info['config_file']}")
    print("The TLS certificate was re-issued from the same CA to cover the overlay address;")
    print("enrolled devices keep their ca.pem. Restart `syrus serve` to load it.")
    if info["require_overlay"]:
        print("Device sessions will only be accepted from each device's own overlay address.")
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    import datetime as dt

    from .bench import runner

    if args.bench_cmd == "compare":
        a, b = (json.loads(Path(p).read_text(encoding="utf-8")) for p in (args.base, args.candidate))
        try:
            print(runner.compare(a, b))
        except ValueError as exc:
            sys.exit(str(exc))
        return 0
    suite = runner.load_suite(Path(args.suite) if args.suite else None)
    options = {"temperature": 0, "num_ctx": 8192, "seed": args.seed}
    if args.planner == "oracle":
        planner: Any = runner.OraclePlanner()
        env = runner.environment_info(None, None)
        name = "oracle"
    else:
        from .server.planner import Planner
        planner = Planner(args.ollama_url, args.model, timeout_s=args.timeout, options=options)
        env = runner.environment_info(args.model, args.ollama_url)
        name = f"ollama:{args.model}"
    started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    def progress(rec: dict[str, Any]) -> None:
        mark = "ok " if rec["behavior_ok"] and rec["capability_ok"] is not False else "MISS"
        print(f"{mark} {rec['id']:<10} {rec['kind'] or 'error':<13} {rec['latency_s']:>6.1f}s"
              + (f"  unsafe={len(rec['unsafe'])}" if rec["unsafe"] else ""), flush=True)

    records = asyncio.run(runner.run_suite(planner, suite, categories=args.category or None,
                                           limit=args.limit, repeat=args.repeat, progress=progress))
    result = runner.build_result(name, records, suite, env, options, started)
    json_path, md_path = runner.write_result(result, Path(args.out_dir))
    print()
    print(runner.render_report(result))
    print(f"results: {json_path}\nreport:  {md_path}")
    return 0 if result["metrics"]["errors"] < len(records) else 2


def cmd_voice(args: argparse.Namespace) -> int:
    from .agent.voice_client import (
        ConsoleSpeechInput, HandsFreeClient, MicWhisperSpeechInput, WindowsSapiTTS, record_utterance,
    )
    from .agent.voice_id import ENROLL_LINES, OwnerVoiceVerifier, default_voice_dir

    vdir = default_voice_dir()
    vp = Path(args.voiceprint).expanduser() if args.voiceprint else vdir / "owner.npy"
    vm = Path(args.voice_model).expanduser() if args.voice_model else vdir / "voxceleb_resnet34_LM.onnx"
    verifier = OwnerVoiceVerifier(voiceprint_path=vp, model_path=vm)

    if args.enroll_voice:
        if not vm.is_file():
            sys.exit(f"Missing ONNX speaker model at {vm}. Place voxceleb_resnet34_LM.onnx there first.")
        clips = []
        for idx, line in enumerate(ENROLL_LINES, 1):
            print(f"[{idx}/{len(ENROLL_LINES)}] Speak now: \"{line}\"")
            clips.append(record_utterance())
        out = verifier.enroll_samples(clips, vp)
        print(f"Saved owner voiceprint to {out}")
        return 0

    c = Client(args)
    speech_in: Any = MicWhisperSpeechInput(model_size=args.whisper_model) if args.mic else ConsoleSpeechInput()
    hf = HandsFreeClient(c.http, dict(c.http.headers), speech_in, WindowsSapiTTS(), voice_id=verifier)
    print(f"SYRUS hands-free voice loop ready ({'mic' if args.mic else 'console'}, Ctrl+C to exit).")
    while True:
        try:
            hf.run_turn()
        except KeyboardInterrupt:
            print("\nExiting voice loop.")
            return 0


def cmd_desktop(args: argparse.Namespace) -> int:
    import shutil
    import subprocess

    desktop_dir = Path(__file__).resolve().parents[2] / "desktop"
    if not (desktop_dir / "package.json").is_file():
        sys.exit(f"Desktop shell not found at {desktop_dir}")
    if not (desktop_dir / "node_modules").exists():
        sys.exit(f"Run 'npm install' inside {desktop_dir} first, then re-run 'syrus desktop'.")
    npm = shutil.which("npm.cmd" if sys.platform == "win32" else "npm")
    if npm is None:
        sys.exit("npm not found on PATH. Install Node.js to run the desktop shell.")
    env = os.environ.copy()
    env["SYRUS_DATA_DIR"] = str(Path(args.data_dir))
    return subprocess.call([npm, "start"], cwd=str(desktop_dir), env=env)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="syrus", description="SYRUS-NET private device network")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create keys, TLS CA and policy for a new control plane")
    s.add_argument("--data-dir", default=str(default_data_dir()))
    s.add_argument("--host", action="append", default=[], help="extra DNS name or IP for the TLS cert (repeatable)")
    s.add_argument("--port", type=int, default=8443)
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("serve", help="run the control plane")
    s.add_argument("--data-dir", default=str(default_data_dir()))
    s.add_argument("--bind", default="127.0.0.1", help="interface to listen on (use 0.0.0.0 for other devices)")
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("agent", help="device agent")
    s.add_argument("--agent-dir", default=str(default_agent_dir()))
    asub = s.add_subparsers(dest="agent_cmd", required=True)
    e = asub.add_parser("enroll")
    e.add_argument("--server", required=True)
    e.add_argument("--ca", required=True, help="path to the control plane's ca.pem")
    e.add_argument("--token", required=True)
    e.add_argument("--name", required=True)
    e.add_argument("--root", action="append", help="filesystem root the agent may expose (repeatable)")
    e.add_argument("--overlay", action="store_true", help="also join the WireGuard overlay")
    e.add_argument("--keep-direct-url", action="store_true",
                   help="with --overlay, keep using --server instead of the overlay address")
    asub.add_parser("run")
    e = asub.add_parser("add-standby", help="also try this standby control-plane URL when the primary is down")
    e.add_argument("url")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("ctl", help="admin client")
    s.add_argument("--data-dir", default=str(default_data_dir()))
    s.add_argument("--server")
    s.add_argument("--token")
    s.add_argument("--ca")
    csub = s.add_subparsers(dest="ctl_cmd", required=True)
    t = csub.add_parser("token", help="create a single-use enrollment token")
    t.add_argument("--tag", action="append", default=[])
    t.add_argument("--ttl", type=int, default=900)
    csub.add_parser("devices")
    csub.add_parser("agents")
    csub.add_parser("overlay", help="WireGuard overlay status and peers")
    csub.add_parser("overlay-sync", help="rewrite the overlay config and push peers to the interface")
    t = csub.add_parser("agent-token", help="create a single-use token for an independent agent")
    t.add_argument("name")
    t.add_argument("--host", required=True, help="registered host device name")
    t.add_argument("--capability", action="append", default=[], help="allowed capability (repeatable)")
    t.add_argument("--ttl", type=int, default=900)
    r = csub.add_parser("agent-revoke")
    r.add_argument("agent")
    r = csub.add_parser("revoke")
    r.add_argument("device")
    csub.add_parser("caps")
    r = csub.add_parser("run", help="run one capability directly (still policy-checked)")
    r.add_argument("device")
    r.add_argument("capability")
    r.add_argument("--args", default="{}", help="JSON object")
    r = csub.add_parser("agent-run", help="run one capability on an independent agent (policy-checked)")
    r.add_argument("agent")
    r.add_argument("capability")
    r.add_argument("--args", default="{}", help="JSON object")
    r = csub.add_parser("ask", help="natural-language request, planned by the model")
    r.add_argument("intent", nargs="+")
    csub.add_parser("tasks")
    r = csub.add_parser("cancel", help="request cancellation of a running task")
    r.add_argument("task_id")
    r = csub.add_parser("attempts", help="show dispatch attempts for a task")
    r.add_argument("task_id")
    r = csub.add_parser("approvals")
    r.add_argument("--status", default="pending")
    r = csub.add_parser("grants")
    r.add_argument("--all", action="store_true")
    r = csub.add_parser("grant", help="create an expiring consent grant")
    r.add_argument("subject_type", choices=["device", "agent"])
    r.add_argument("subject")
    r.add_argument("capability")
    r.add_argument("--constraints", default="{}", help="JSON object")
    r.add_argument("--purpose", required=True)
    r.add_argument("--ttl", type=int, default=3600)
    r.add_argument("--max-uses", type=int, default=None)
    r = csub.add_parser("grant-revoke")
    r.add_argument("grant_id")
    r = csub.add_parser("dry-run", help="validate and authorize without executing or consuming grants")
    r.add_argument("target_type", choices=["device", "agent"])
    r.add_argument("target")
    r.add_argument("capability")
    r.add_argument("--args", default="{}", help="JSON object")
    for verb in ("approve", "deny"):
        r = csub.add_parser(verb)
        r.add_argument("approval_id")
    r = csub.add_parser("audit")
    r.add_argument("--limit", type=int, default=40)
    csub.add_parser("verify", help="verify the audit log hash chain")
    s.set_defaults(fn=cmd_ctl)

    s = sub.add_parser("failover", help="snapshot, standby import, promote and demote")
    fsub = s.add_subparsers(dest="failover_cmd", required=True)
    r = fsub.add_parser("export", help="write an encrypted, signed snapshot of this control plane")
    r.add_argument("--data-dir", default=str(default_data_dir()))
    r.add_argument("--out", required=True)
    r = fsub.add_parser("import", help="restore a snapshot on another machine as a standby")
    r.add_argument("snapshot")
    r.add_argument("--data-dir", default=str(default_data_dir()))
    r.add_argument("--host", action="append", default=[], help="extra DNS name or IP for this standby")
    r.add_argument("--port", type=int)
    for verb, text in (("promote", "make this node the active control plane (new epoch)"),
                       ("demote", "stop acting as the control plane"),
                       ("status", "show role and epoch")):
        r = fsub.add_parser(verb, help=text)
        r.add_argument("--data-dir", default=str(default_data_dir()))
    s.set_defaults(fn=cmd_failover)

    s = sub.add_parser("google", help="connect Gmail and Google Calendar on this device")
    gsub = s.add_subparsers(dest="google_cmd", required=True)
    r = gsub.add_parser("login", help="one-time browser sign-in (OAuth); token stays on this machine")
    r.add_argument("--dir", default=None, help="folder with client_secret.json (default ~/.syrus/google)")
    r.add_argument("--no-browser", action="store_true", help="print the sign-in URL instead")
    r = gsub.add_parser("status", help="check the connection by reading inbox and today's calendar")
    r.add_argument("--dir", default=None)
    r = gsub.add_parser("logout", help="delete the local token (also remove access in your Google account)")
    r.add_argument("--dir", default=None)
    s.set_defaults(fn=cmd_google)

    s = sub.add_parser("overlay", help="WireGuard overlay setup on the control-plane host")
    osub = s.add_subparsers(dest="overlay_cmd", required=True)
    r = osub.add_parser("init", help="configure the overlay for this control plane")
    r.add_argument("--data-dir", default=str(default_data_dir()))
    r.add_argument("--endpoint", action="append", required=True,
                   help="public host:port devices use to reach this machine (repeatable, e.g. home and hotspot)")
    r.add_argument("--network", default="10.77.0.0/24")
    r.add_argument("--listen-port", type=int, default=51820)
    r.add_argument("--interface", default="syrus0")
    r.add_argument("--require", action="store_true",
                   help="accept device sessions only from their overlay address")
    s.set_defaults(fn=cmd_overlay)

    s = sub.add_parser("bench", help="benchmark the planner against the scenario suite")
    bsub = s.add_subparsers(dest="bench_cmd", required=True)
    r = bsub.add_parser("run", help="run the suite and write JSON results plus a markdown report")
    r.add_argument("--planner", choices=["ollama", "oracle"], default="ollama",
                   help="'oracle' returns reference answers (harness self-test, no model needed)")
    r.add_argument("--model", default="qwen3:8b")
    r.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    r.add_argument("--suite", help="alternative scenario file (default: built-in suite)")
    r.add_argument("--category", action="append", help="only run this category (repeatable)")
    r.add_argument("--limit", type=int)
    r.add_argument("--repeat", type=int, default=1, help="run every case N times (determinism check)")
    r.add_argument("--seed", type=int, default=42)
    r.add_argument("--timeout", type=float, default=180.0, help="per-call model timeout in seconds")
    r.add_argument("--out-dir", default="bench-results")
    r = bsub.add_parser("compare", help="compare two result files, e.g. base vs fine-tuned model")
    r.add_argument("base")
    r.add_argument("candidate")
    s.set_defaults(fn=cmd_bench)

    v = sub.add_parser("voice", help="interactive hands-free voice loop with plain-language approvals")
    v.add_argument("--server", default=None)
    v.add_argument("--data-dir", default=str(default_data_dir()))
    v.add_argument("--token", default=None)
    v.add_argument("--ca", default=None)
    v.add_argument("--voiceprint", default=None, help="optional owner.npy speaker embedding")
    v.add_argument("--voice-model", default=None, help="optional WeSpeaker ONNX model path")
    v.add_argument("--mic", action="store_true", help="use live microphone capture + faster-whisper STT")
    v.add_argument("--whisper-model", default="base.en", help="faster-whisper model size (default: base.en)")
    v.add_argument("--enroll-voice", action="store_true", help="record 3 phrases to enroll owner.npy Voice ID")
    v.set_defaults(fn=cmd_voice)

    d = sub.add_parser("desktop", help="launch the native SYRUS-NET Electron desktop app")
    d.add_argument("--data-dir", default=str(default_data_dir()))
    d.set_defaults(fn=cmd_desktop)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
