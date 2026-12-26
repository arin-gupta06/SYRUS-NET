"""Host adapter: the narrow, explicit boundary between the agent and the operating system.

Nothing here accepts a shell string. Filesystem access is confined to configured roots and
command execution is limited to a fixed allowlist of argv lists defined on the device.
"""
from __future__ import annotations

import ctypes
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
from heapq import nsmallest
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote_plus

import httpx
import psutil

from ..common.capabilities import validate_args

MAX_OUTPUT_CHARS = 16_000
MIN_USER_IDLE_MS = 1500
_BLOCKED_PILOT_WINDOWS = (
    "password", "1password", "bitwarden", "keepass", "credential",
    "bank", "wallet", "user account control",
)


def _windows_idle_ms() -> int:
    """Return milliseconds since the last mouse/keyboard input on Windows."""
    if sys.platform != "win32":
        return MIN_USER_IDLE_MS + 1000
    class _LASTINPUTINFO(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
    lii = _LASTINPUTINFO()
    lii.cbSize = ctypes.sizeof(_LASTINPUTINFO)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):  # type: ignore[attr-defined]
        return 0
    tick = ctypes.windll.kernel32.GetTickCount()  # type: ignore[attr-defined]
    return max(0, (tick - lii.dwTime) & 0xFFFFFFFF)


class HostError(Exception):
    """Operation refused or failed; the message is safe to return to the control plane."""


class HostAdapter:
    def __init__(
        self,
        roots: list[str],
        commands: dict[str, list[str]],
        *,
        pilot_apps: dict[str, list[str]] | None = None,
        pilot_windows: list[str] | None = None,
        pilot_driver: Any = None,
        idle_ms_fn: Callable[[], int] | None = None,
        pilot_runner: Callable[..., dict[str, Any]] | None = None,
        google: Any = None,
    ):
        # google: a GoogleConnector (Gmail/Calendar), only offered once signed in.
        self.google = google
        # pilot_runner(request, max_actions, max_seconds, history, approved) -> outcome dict.
        # It runs the effect-gated look -> act loop on this device (see pilot_loop.py).
        self.pilot_runner = pilot_runner
        self.roots = [Path(r).expanduser().resolve() for r in roots]
        self.commands = commands
        self.pilot_apps = pilot_apps or {}
        self.pilot_windows = [w.lower() for w in (pilot_windows or [])]
        self.pilot_driver = pilot_driver
        self.idle_ms_fn = idle_ms_fn or _windows_idle_ms

    # ------------------------------------------------------------- advertise
    def capabilities(self) -> list[dict[str, Any]]:
        caps: list[dict[str, Any]] = [
            {"name": "system.info", "meta": {}},
            {"name": "net.tcp_check", "meta": {}},
            {"name": "net.wifi_info", "meta": {}},
            {"name": "net.lan_devices", "meta": {}},
            {"name": "system.media", "meta": {}},
            {"name": "system.lock", "meta": {}},
            {"name": "system.clipboard", "meta": {}},
            {"name": "web.weather", "meta": {}},
            {"name": "web.search", "meta": {}},
        ]
        if self.roots:
            roots = [str(r) for r in self.roots]
            caps += [
                {"name": "fs.list", "meta": {"roots": roots}},
                {"name": "fs.read", "meta": {"roots": roots}},
                {"name": "fs.find", "meta": {"roots": roots}},
            ]
        if self.commands:
            caps.append({"name": "exec.run", "meta": {"commands": sorted(self.commands)}})
        if self.pilot_apps:
            caps.append({"name": "pilot.app.launch", "meta": {"apps": sorted(self.pilot_apps)}})
        if self.pilot_driver is not None:
            caps.append({"name": "pilot.screen.capture", "meta": {}})
            caps.append({"name": "pilot.ui.inspect", "meta": {}})
            if self.pilot_windows:
                caps += [
                    {"name": "pilot.ui.click", "meta": {"windows": self.pilot_windows[:8]}},
                    {"name": "pilot.ui.type", "meta": {"windows": self.pilot_windows[:8]}},
                ]
        if self.google is not None and self.google.available():
            caps += [{"name": n, "meta": {}} for n in
                     ("mail.list", "mail.read", "mail.send", "calendar.list", "calendar.create")]
        if self.pilot_runner is not None:
            caps += [{"name": "pilot.task", "meta": {"autonomous": "everyday steps only"}},
                     {"name": "pilot.approved", "meta": {}},
                     {"name": "pilot.approved_strong", "meta": {}}]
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
            "fs.find": self._fs_find,
            "net.tcp_check": self._tcp_check,
            "net.wifi_info": self._net_wifi_info,
            "net.lan_devices": self._net_lan_devices,
            "system.media": self._system_media,
            "system.lock": self._system_lock,
            "system.clipboard": self._system_clipboard,
            "web.weather": self._web_weather,
            "web.search": self._web_search,
            "exec.run": self._exec_run,
            "pilot.screen.capture": self._pilot_screen,
            "pilot.ui.inspect": self._pilot_inspect,
            "pilot.app.launch": self._pilot_launch,
            "pilot.ui.click": self._pilot_click,
            "pilot.ui.type": self._pilot_type,
            "mail.list": lambda **a: self._google("mail_list", a),
            "mail.read": lambda **a: self._google("mail_read", a),
            "mail.send": lambda **a: self._google("mail_send", a),
            "calendar.list": lambda **a: self._google("calendar_list", a),
            "calendar.create": lambda **a: self._google("calendar_create", a),
            "pilot.task": self._pilot_task,
            "pilot.approved": lambda **a: self._pilot_task(**a, _tier="confirm"),
            "pilot.approved_strong": lambda **a: self._pilot_task(**a, _tier="strong"),
        }[capability]
        return handler(**args)

    def _google(self, method: str, args: dict[str, Any]) -> dict[str, Any]:
        if self.google is None:
            raise HostError("Google is not connected on this device")
        try:
            return getattr(self.google, method)(**args)
        except Exception as exc:  # GoogleError and client errors carry safe messages
            raise HostError(str(exc)[:300]) from exc

    def _pilot_task(self, request: str, max_actions: int, max_seconds: int,
                    history: list[str], approved: dict[str, Any] | None = None,
                    _tier: str | None = None) -> dict[str, Any]:
        if self.pilot_runner is None:
            raise HostError("no pilot runner configured on this device")
        if approved is not None:
            # The control plane can only continue with an action whose tier matches the
            # approval it obtained: a voice yes never unlocks a payment-tier action.
            if _tier is None or approved.get("tier") != _tier:
                raise HostError("approved action does not match the approval tier")
        return self.pilot_runner(request=request, max_actions=max_actions, max_seconds=max_seconds,
                                 history=history, approved=approved)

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

    def _fs_find(self, query: str, kind: str = "any", max_results: int = 20) -> dict[str, Any]:
        if not self.roots:
            raise HostError("no filesystem roots are configured")
        needle = query.strip().lower()
        matches: list[dict[str, str]] = []
        visited = 0
        max_visited = 5000
        for root in self.roots:
            if not root.exists():
                continue
            stack = [root]
            while stack and len(matches) < max_results and visited < max_visited:
                cur = stack.pop()
                try:
                    entries = list(cur.iterdir())
                except OSError:
                    continue
                for entry in entries:
                    visited += 1
                    if visited > max_visited:
                        break
                    name_low = entry.name.lower()
                    try:
                        is_dir = entry.is_dir()
                    except OSError:
                        continue
                    if is_dir and name_low in (".git", "node_modules", ".venv", "__pycache__"):
                        continue
                    if needle in name_low:
                        if kind == "any" or (kind == "dir" and is_dir) or (kind == "file" and not is_dir):
                            matches.append({"path": str(entry), "name": entry.name, "type": "dir" if is_dir else "file"})
                            if len(matches) >= max_results:
                                break
                    if is_dir:
                        stack.append(entry)
        return {"query": query, "count": len(matches), "matches": matches}

    def _tcp_check(self, host: str, port: int, timeout_s: float) -> dict[str, Any]:
        start = time.monotonic()
        try:
            with socket.create_connection((host, port), timeout=timeout_s):
                return {"host": host, "port": port, "reachable": True,
                        "latency_ms": round((time.monotonic() - start) * 1000, 1)}
        except OSError as exc:
            return {"host": host, "port": port, "reachable": False, "error": str(exc)}

    def _net_wifi_info(self) -> dict[str, Any]:
        interfaces: list[dict[str, Any]] = []
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            st = stats.get(name)
            ipv4 = [a.address for a in addrs if a.family == socket.AF_INET and not a.address.startswith("127.")]
            if ipv4 or (st and st.isup):
                interfaces.append({"name": name, "up": bool(st and st.isup), "ipv4": ipv4[:4]})

        wifi: dict[str, Any] = {"connected": False}
        if sys.platform == "win32":
            try:
                res = subprocess.run(["netsh", "wlan", "show", "interfaces"],
                                     capture_output=True, text=True, timeout=5, shell=False)
                if res.returncode == 0:
                    for line in res.stdout.splitlines():
                        if ":" not in line:
                            continue
                        k, v = [p.strip() for p in line.split(":", 1)]
                        kl = k.lower()
                        if kl == "state":
                            wifi["state"] = v
                            wifi["connected"] = v.lower() == "connected"
                        elif kl == "ssid":
                            wifi["ssid"] = v
                        elif kl == "signal":
                            wifi["signal"] = v
                        elif kl == "radio type":
                            wifi["radio"] = v
                        elif kl == "channel":
                            wifi["channel"] = v
            except (OSError, subprocess.SubprocessError):
                pass
        return {"wifi": wifi, "interfaces": interfaces[:16]}

    def _net_lan_devices(self) -> dict[str, Any]:
        devices: list[dict[str, str]] = []
        cmd = ["arp", "-a"] if sys.platform == "win32" else ["ip", "neigh", "show"]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, shell=False)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    m = re.search(
                        r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:-]{11,17})\s+(\w+)",
                        line,
                    )
                    if m:
                        ip, mac, kind = m.group(1), m.group(2), m.group(3)
                        if not ip.startswith(("224.", "239.", "255.")) and not mac.lower().startswith("ff-ff-ff"):
                            devices.append({"ip": ip, "mac": mac.replace("-", ":").lower(), "type": kind.lower()})
        except (OSError, subprocess.SubprocessError):
            pass
        return {"count": len(devices), "devices": devices[:64]}

    def _system_media(self, action: str) -> dict[str, Any]:
        vk_map = {
            "play_pause": 0xB3,
            "next": 0xB0,
            "prev": 0xB1,
            "volume_up": 0xAF,
            "volume_down": 0xAE,
            "mute": 0xAD,
        }
        vk = vk_map[action]
        if sys.platform != "win32":
            raise HostError("system.media is currently supported on Windows")
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        repeats = 3 if action in ("volume_up", "volume_down") else 1
        for _ in range(repeats):
            user32.keybd_event(vk, 0, 0, 0)
            user32.keybd_event(vk, 0, 2, 0)
        return {"action": action, "applied": True}

    def _system_lock(self) -> dict[str, Any]:
        if sys.platform != "win32":
            raise HostError("system.lock is currently supported on Windows")
        ok = bool(ctypes.windll.user32.LockWorkStation())  # type: ignore[attr-defined]
        return {"locked": ok}

    def _system_clipboard(self) -> dict[str, Any]:
        if sys.platform != "win32":
            raise HostError("system.clipboard is currently supported on Windows")
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"],
            capture_output=True, text=True, timeout=5, shell=False,
        )
        text = (res.stdout or "")[:4000]
        return {"text": text, "length": len(text)}

    def _web_weather(self, location: str = "") -> dict[str, Any]:
        loc = quote_plus(location.strip()) if location.strip() else ""
        url = f"https://wttr.in/{loc}?format=j1"
        try:
            r = httpx.get(url, timeout=8.0, headers={"User-Agent": "SYRUS-NET/1.0"})
            r.raise_for_status()
            data = r.json()
            cur = (data.get("current_condition") or [{}])[0]
            area = (data.get("nearest_area") or [{}])[0]
            city = ((area.get("areaName") or [{}])[0]).get("value") or location or "local"
            desc = ((cur.get("weatherDesc") or [{}])[0]).get("value") or "clear"
            return {
                "location": city,
                "temp_c": cur.get("temp_C"),
                "feels_like_c": cur.get("FeelsLikeC"),
                "condition": desc,
                "humidity": cur.get("humidity"),
            }
        except Exception as exc:
            raise HostError(f"weather lookup failed: {exc}") from exc

    def _web_search(self, query: str) -> dict[str, Any]:
        url = f"https://api.duckduckgo.com/?q={quote_plus(query)}&format=json&no_html=1&skip_disambig=1"
        try:
            r = httpx.get(url, timeout=8.0, headers={"User-Agent": "SYRUS-NET/1.0"})
            r.raise_for_status()
            data = r.json()
            abstract = (data.get("AbstractText") or data.get("Answer") or "").strip()
            related = [
                t.get("Text", "") for t in (data.get("RelatedTopics") or [])[:3]
                if isinstance(t, dict) and t.get("Text")
            ]
            return {
                "query": query,
                "heading": data.get("Heading") or query,
                "summary": abstract[:800] or (related[0][:800] if related else "No instant summary found."),
                "source_url": data.get("AbstractURL") or "",
            }
        except Exception as exc:
            raise HostError(f"search failed: {exc}") from exc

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

    # -------------------------------------------------------- controlled pilot
    def _check_pilot_ready(self, window: str | None = None) -> None:
        if self.idle_ms_fn() < MIN_USER_IDLE_MS:
            raise HostError("pilot aborted: user input detected (mouse/keyboard active)")
        if window is not None:
            low = window.lower()
            if any(b in low for b in _BLOCKED_PILOT_WINDOWS):
                raise HostError(f"pilot refused: window '{window}' is in the blocked sensitive-app list")
            if not any(allowed in low for allowed in self.pilot_windows):
                raise HostError(f"pilot refused: window '{window}' is not in this device's allowlist")

    def _pilot_screen(self, window: str | None = None) -> dict[str, Any]:
        if self.pilot_driver is None:
            raise HostError("no pilot driver configured")
        self._check_pilot_ready(None)
        if window and any(b in window.lower() for b in _BLOCKED_PILOT_WINDOWS):
            raise HostError(f"pilot refused: cannot capture sensitive window '{window}'")
        return self.pilot_driver.capture_screen(window=window)

    def _pilot_inspect(self, window: str | None = None, max_controls: int = 40) -> dict[str, Any]:
        if self.pilot_driver is None:
            raise HostError("no pilot driver configured")
        if window and any(b in window.lower() for b in _BLOCKED_PILOT_WINDOWS):
            raise HostError(f"pilot refused: cannot inspect sensitive window '{window}'")
        try:
            return self.pilot_driver.inspect_window(window=window, max_controls=max_controls)
        except RuntimeError as exc:
            raise HostError(str(exc)) from exc

    def _pilot_launch(self, app_id: str) -> dict[str, Any]:
        argv = self.pilot_apps.get(app_id)
        if argv is None:
            raise HostError(f"application '{app_id}' is not in this device's pilot allowlist")
        try:
            proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL, shell=False)
        except OSError as exc:
            raise HostError(f"could not launch '{app_id}': {exc}") from exc
        return {"app_id": app_id, "pid": proc.pid, "launched": True}

    def _pilot_click(self, window: str, x: int, y: int, button: str = "left") -> dict[str, Any]:
        if self.pilot_driver is None:
            raise HostError("no pilot driver configured")
        self._check_pilot_ready(window)
        try:
            res = self.pilot_driver.click(window=window, x=x, y=y, button=button)
        except RuntimeError as exc:
            raise HostError(str(exc)) from exc
        if self.idle_ms_fn() < MIN_USER_IDLE_MS:
            raise HostError("pilot aborted: user input detected during click")
        return res

    def _pilot_type(self, window: str, text: str, press_enter: bool = False) -> dict[str, Any]:
        if self.pilot_driver is None:
            raise HostError("no pilot driver configured")
        self._check_pilot_ready(window)
        try:
            res = self.pilot_driver.type_text(window=window, text=text, press_enter=press_enter)
        except RuntimeError as exc:
            raise HostError(str(exc)) from exc
        if self.idle_ms_fn() < MIN_USER_IDLE_MS:
            raise HostError("pilot aborted: user input detected during typing")
        return res
