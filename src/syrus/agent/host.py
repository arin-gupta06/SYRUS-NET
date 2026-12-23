"""Host adapter: the narrow, explicit boundary between the agent and the operating system.

Nothing here accepts a shell string. Filesystem access is confined to configured roots and
command execution is limited to a fixed allowlist of argv lists defined on the device.
"""
from __future__ import annotations

import platform
import socket
import subprocess
import tempfile
import time
from heapq import nsmallest
from pathlib import Path
from typing import Any

import psutil

from ..common.capabilities import validate_args

MAX_OUTPUT_CHARS = 16_000


class HostError(Exception):
    """Operation refused or failed; the message is safe to return to the control plane."""


class HostAdapter:
    def __init__(self, roots: list[str], commands: dict[str, list[str]]):
        self.roots = [Path(r).expanduser().resolve() for r in roots]
        self.commands = commands

    # ------------------------------------------------------------- advertise
    def capabilities(self) -> list[dict[str, Any]]:
        caps: list[dict[str, Any]] = [
            {"name": "system.info", "meta": {}},
            {"name": "net.tcp_check", "meta": {}},
        ]
        if self.roots:
            roots = [str(r) for r in self.roots]
            caps += [{"name": "fs.list", "meta": {"roots": roots}}, {"name": "fs.read", "meta": {"roots": roots}}]
        if self.commands:
            caps.append({"name": "exec.run", "meta": {"commands": sorted(self.commands)}})
        return caps

    def offered(self) -> set[str]:
        return {c["name"] for c in self.capabilities()}

    # --------------------------------------------------------------- dispatch
    def execute(self, capability: str, args: dict[str, Any]) -> dict[str, Any]:
        if capability not in self.offered():
            raise HostError(f"capability '{capability}' is not offered by this device")
        try:
            args = validate_args(capability, args)
        except ValueError as exc:
            raise HostError(str(exc)) from exc
        handler = {
            "system.info": self._system_info, "fs.list": self._fs_list, "fs.read": self._fs_read,
            "net.tcp_check": self._tcp_check, "exec.run": self._exec_run,
        }[capability]
        return handler(**args)

    # --------------------------------------------------------------- helpers
    def _resolve(self, raw: str) -> Path:
        if not self.roots:
            raise HostError("no filesystem roots are configured")
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = self.roots[0] / p
        p = p.resolve()  # resolves symlinks and '..' so escapes are caught below
        if not any(p == r or p.is_relative_to(r) for r in self.roots):
            raise HostError("path is outside the allowed roots")
        return p

    # ------------------------------------------------------------ operations
    def _system_info(self) -> dict[str, Any]:
        vm = psutil.virtual_memory()
        anchor = Path.home().anchor or "/"
        disk = psutil.disk_usage(anchor)
        return {
            "hostname": socket.gethostname(), "platform": platform.platform(), "machine": platform.machine(),
            "python": platform.python_version(), "cpu_count": psutil.cpu_count(logical=True),
            "cpu_percent": psutil.cpu_percent(interval=0.3),
            "memory_total_mb": vm.total // 2**20, "memory_available_mb": vm.available // 2**20,
            "disk_total_gb": round(disk.total / 2**30, 1), "disk_free_gb": round(disk.free / 2**30, 1),
            "uptime_s": int(time.time() - psutil.boot_time()),
        }

    def _fs_list(self, path: str, max_entries: int) -> dict[str, Any]:
        p = self._resolve(path)
        if not p.is_dir():
            raise HostError("not a directory")
        entries = []
        children = nsmallest(max_entries, p.iterdir(), key=lambda c: c.name.lower())
        for child in children:
            try:
                st = child.stat()
                entries.append({"name": child.name, "type": "dir" if child.is_dir() else "file",
                                "size": st.st_size, "modified": int(st.st_mtime)})
            except OSError:
                entries.append({"name": child.name, "type": "unknown"})
        return {"path": str(p), "entries": entries}

    def _fs_read(self, path: str, max_bytes: int) -> dict[str, Any]:
        p = self._resolve(path)
        if not p.is_file():
            raise HostError("not a file")
        with p.open("rb") as fh:
            data = fh.read(max_bytes + 1)
        truncated = len(data) > max_bytes
        data = data[:max_bytes]
        if b"\x00" in data:
            raise HostError("file looks binary; only text files can be read")
        return {"path": str(p), "truncated": truncated, "content": data.decode("utf-8", errors="replace")}

    def _tcp_check(self, host: str, port: int, timeout_s: float) -> dict[str, Any]:
        start = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                return {"host": host, "port": port, "reachable": True,
                        "latency_ms": round((time.monotonic() - start) * 1000, 1)}
        except OSError as exc:
            return {"host": host, "port": port, "reachable": False, "error": str(exc)}

    def _exec_run(self, command_id: str) -> dict[str, Any]:
        argv = self.commands.get(command_id)
        if argv is None:
            raise HostError(f"command '{command_id}' is not in this device's allowlist")
        # Spool to temporary files rather than PIPEs so a noisy command cannot exhaust RAM.
        with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
            try:
                proc = subprocess.Popen(argv, stdout=out_f, stderr=err_f, stdin=subprocess.DEVNULL, shell=False)
            except FileNotFoundError as exc:
                raise HostError(f"executable not found: {argv[0]}") from exc
            except OSError as exc:
                raise HostError(f"could not start command: {exc}") from exc
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired as exc:
                self._kill_tree(proc)
                raise HostError("command timed out after 30s") from exc
            out_f.seek(0)
            err_f.seek(0)
            stdout = out_f.read(MAX_OUTPUT_CHARS).decode("utf-8", errors="replace")
            stderr = err_f.read(MAX_OUTPUT_CHARS).decode("utf-8", errors="replace")
        return {"command_id": command_id, "exit_code": proc.returncode,
                "stdout": stdout, "stderr": stderr}

    @staticmethod
    def _kill_tree(proc: subprocess.Popen) -> None:
        """Kill a timed-out command and any children it spawned."""
        try:
            parent = psutil.Process(proc.pid)
            children = parent.children(recursive=True)
        except psutil.Error:
            children = []
        for child in children:
            try:
                child.kill()
            except psutil.Error:
                pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass
