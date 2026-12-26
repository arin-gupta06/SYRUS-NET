"""Windows desktop for the pilot loop: UI Automation perception, real input, stop switches.

Perception is text: the foreground window's visible, named controls from UI Automation,
numbered top to bottom, with password boxes flagged by Windows itself. No screenshots
leave this module. Input uses SendInput and only targets the foreground window.

Opening things never runs a shell: apps come from a fixed table of known Windows apps
(plus this device's ``pilot_apps``), and anything that looks like a site is opened as an
https URL with ``os.startfile``.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as w
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

from .pilot_cursor import show_cursor
from .pilot_loop import Element, Screen

MAX_ELEMENTS = 80
_KINDS = {"ButtonControl", "EditControl", "HyperlinkControl", "ListItemControl", "MenuItemControl",
          "TabItemControl", "CheckBoxControl", "RadioButtonControl", "ComboBoxControl",
          "TreeItemControl", "DataItemControl", "SplitButtonControl", "DocumentControl",
          "SliderControl", "ToggleButtonControl"}
_TEXT_KINDS = {"TextControl"}
# Well-known apps, launched by argv (never a shell). Values are executables or URIs.
KNOWN_APPS: dict[str, list[str]] = {
    "calculator": ["calc.exe"], "calc": ["calc.exe"], "notepad": ["notepad.exe"],
    "paint": ["mspaint.exe"], "file explorer": ["explorer.exe"], "explorer": ["explorer.exe"],
    "edge": ["msedge"], "microsoft edge": ["msedge"], "chrome": ["chrome"],
    "google chrome": ["chrome"], "firefox": ["firefox"], "spotify": ["spotify:"],
    "settings": ["ms-settings:"], "camera": ["microsoft.windows.camera:"],
    "clock": ["ms-clock:"], "alarms": ["ms-clock:"], "photos": ["ms-photos:"],
    "mail": ["outlookmail:"], "calendar": ["outlookcal:"], "store": ["ms-windows-store:"],
    "word": ["winword"], "excel": ["excel"], "powerpoint": ["powerpnt"], "vlc": ["vlc"],
    "snipping tool": ["ms-screenclip:"], "maps": ["bingmaps:"], "weather": ["bingweather:"],
}
_SITES = {"youtube": "https://www.youtube.com", "gmail": "https://mail.google.com",
          "google": "https://www.google.com", "github": "https://github.com",
          "wikipedia": "https://www.wikipedia.org", "whatsapp": "https://web.whatsapp.com",
          "netflix": "https://www.netflix.com", "amazon": "https://www.amazon.in",
          "chatgpt": "https://chatgpt.com", "x": "https://x.com", "twitter": "https://x.com",
          "instagram": "https://www.instagram.com", "linkedin": "https://www.linkedin.com"}
_URLISH = re.compile(r"^(https?://)?([\w-]+\.)+[a-z]{2,}(/\S*)?$", re.I)
_VK = {"enter": 0x0D, "escape": 0x1B, "tab": 0x09, "space": 0x20, "backspace": 0x08,
       "delete": 0x2E, "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27, "home": 0x24,
       "end": 0x23, "pageup": 0x21, "pagedown": 0x22, "ctrl": 0x11, "alt": 0x12, "shift": 0x10,
       "win": 0x5B, **{f"f{i}": 0x6F + i for i in range(1, 13)}}


class _KI(ctypes.Structure):
    _fields_ = [("wVk", w.WORD), ("wScan", w.WORD), ("dwFlags", w.DWORD), ("time", w.DWORD),
                ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]


class _MI(ctypes.Structure):
    _fields_ = [("dx", w.LONG), ("dy", w.LONG), ("mouseData", w.DWORD), ("dwFlags", w.DWORD),
                ("time", w.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]


class _INPUT(ctypes.Structure):
    class _U(ctypes.Union):
        _fields_ = [("ki", _KI), ("mi", _MI)]
    _anonymous_ = ("u",)
    _fields_ = [("type", w.DWORD), ("u", _U)]


def clean_name(raw: str | None) -> str:
    """Drop icon-font glyphs (private use) and control characters; collapse spaces."""
    import unicodedata
    text = "".join(ch for ch in (raw or "") if unicodedata.category(ch) not in ("Co", "Cc", "Cf", "Cs"))
    return " ".join(text.split())[:80]


def _user32() -> Any:
    return ctypes.windll.user32  # type: ignore[attr-defined]


def _send_key(vk: int = 0, scan: int = 0, flags: int = 0) -> None:
    inp = _INPUT(type=1, ki=_KI(vk, scan, flags, 0, None))
    _user32().SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))


def _cursor() -> tuple[int, int]:
    pt = w.POINT()
    _user32().GetCursorPos(ctypes.byref(pt))
    return pt.x, pt.y


def resolve_open(target: str, extra_apps: dict[str, list[str]] | None = None) -> tuple[str, list[str] | str]:
    """Map an open target to ('app', argv) or ('url', https-url). Raises ValueError if unknown."""
    t = target.strip().strip('"').strip()
    low = t.lower().removesuffix(" app")
    apps = {**KNOWN_APPS, **{k.lower(): v for k, v in (extra_apps or {}).items()}}
    if low in apps:
        return "app", apps[low]
    if low in _SITES:
        return "url", _SITES[low]
    if _URLISH.match(t):
        url = t if t.lower().startswith(("http://", "https://")) else "https://" + t
        if url.lower().startswith("http://"):
            url = "https://" + url[7:]
        return "url", url
    raise ValueError(f'"{t}" is not an app or site I know how to open')


class StopWatch:
    """Esc twice within a second, or the owner moving the mouse, stops the run."""

    MOVED_PX = 40

    def __init__(self, external: threading.Event | None = None):
        self.external = external
        self._why: str | None = None
        self._last = _cursor()
        self._quiet_until = 0.0
        self._alive = True
        threading.Thread(target=self._watch, daemon=True, name="pilot-stop").start()

    def _watch(self) -> None:
        presses: list[float] = []
        was_down = False
        while self._alive and self._why is None:
            down = bool(_user32().GetAsyncKeyState(0x1B) & 0x8000)
            if down and not was_down and time.time() > self._quiet_until:
                now = time.time()
                presses = [p for p in presses if now - p < 1.0] + [now]
                if len(presses) >= 2:
                    self._why = "You pressed Esc twice, so I stopped."
            was_down = down
            time.sleep(0.03)

    def quiet(self, seconds: float = 0.5) -> None:
        self._quiet_until = time.time() + seconds

    def why(self) -> str | None:
        if self._why:
            return self._why
        if self.external is not None and self.external.is_set():
            return "Stopped by the owner."
        x, y = _cursor()
        if abs(x - self._last[0]) + abs(y - self._last[1]) > self.MOVED_PX:
            self._why = "You moved the mouse, so I stopped."
        return self._why

    def mark(self) -> None:
        self._last = _cursor()

    def close(self) -> None:
        self._alive = False


class WindowsDesktop:
    def __init__(self, extra_apps: dict[str, list[str]] | None = None, stop: StopWatch | None = None):
        if sys.platform != "win32":
            raise RuntimeError("WindowsDesktop requires Windows")
        import uiautomation  # noqa: F401  (fail early with a clear error)
        self.extra_apps = extra_apps or {}
        self.stop = stop

    # ------------------------------------------------------------ perception
    def screen(self) -> Screen:
        import uiautomation as auto
        top = auto.GetForegroundControl()   # the top-level foreground window
        title = clean_name(top.Name) if top else ""
        self._seen_hwnd = _user32().GetForegroundWindow()
        app = ""
        try:
            import psutil
            app = psutil.Process(top.ProcessId).name() if top else ""
        except Exception:
            pass
        elements: list[Element] = []
        texts: list[str] = []
        seen: set[tuple[str, int, int]] = set()
        if top is not None:
            deadline = time.monotonic() + 2.5   # big web pages: keep perception fast
            for ctrl, _depth in auto.WalkControl(top, maxDepth=25):
                if time.monotonic() > deadline:
                    break
                if len(elements) >= MAX_ELEMENTS:
                    break
                try:
                    kind = ctrl.ControlTypeName
                    if kind not in _KINDS and kind not in _TEXT_KINDS:
                        continue
                    if ctrl.IsOffscreen:
                        continue
                    rect = ctrl.BoundingRectangle
                    if rect.width() <= 0 or rect.height() <= 0:
                        continue
                    name = clean_name(ctrl.Name)
                    if kind in _TEXT_KINDS:
                        if name and len(texts) < 15:
                            texts.append(name)
                        continue
                    is_pw = bool(getattr(ctrl, "IsPassword", False)) if kind == "EditControl" else False
                    if not name and kind != "EditControl":
                        continue
                    cx, cy = rect.xcenter(), rect.ycenter()
                    key = (name, cx // 4, cy // 4)
                    if key in seen:
                        continue
                    seen.add(key)
                    elements.append(Element(len(elements) + 1, name or "(text box)", kind, cx, cy, is_pw))
                except Exception:
                    continue
        return Screen(title, app, elements, texts)

    # ---------------------------------------------------------------- input
    def open(self, target: str) -> str:
        kind, what = resolve_open(target, self.extra_apps)
        if kind == "url":
            os.startfile(str(what))  # type: ignore[attr-defined]  # default browser, no shell
            time.sleep(2.5)
            return f"opened {what}"
        argv = list(what)  # type: ignore[arg-type]
        if argv[0].endswith(":"):
            os.startfile(argv[0])  # type: ignore[attr-defined]  # registered app URI
        else:
            exe = shutil.which(argv[0]) or argv[0]
            try:
                subprocess.Popen([exe, *argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, shell=False)
            except OSError:
                os.startfile(argv[0])  # type: ignore[attr-defined]  # app execution alias
        self._focus_new(target)
        return f"opened {target}"

    def _focus_new(self, target: str, wait_s: float = 6.0) -> None:
        """After launching, wait for a window whose title mentions the app and bring it forward."""
        import uiautomation as auto
        u = _user32()
        want = target.strip().strip('"').lower().removesuffix(" app").split(".")[0]
        end = time.monotonic() + wait_s
        while time.monotonic() < end:
            time.sleep(0.4)
            for win in auto.GetRootControl().GetChildren():
                name = (win.Name or "").lower()
                if want and want in name and win.NativeWindowHandle:
                    h = win.NativeWindowHandle
                    if u.GetForegroundWindow() != h:
                        _send_key(_VK["alt"], 0, 0)
                        _send_key(_VK["alt"], 0, 0x0002)
                        u.SetForegroundWindow(h)
                    return

    def _same_window(self) -> None:
        """Input only goes to the window the model just looked at.

        If another window stole focus, bring that exact window back (never a different
        one). If that doesn't work, refuse to act.
        """
        seen = getattr(self, "_seen_hwnd", None)
        u = _user32()
        if not seen or not u.IsWindow(seen):
            raise RuntimeError("the window I was working in is gone, so I didn't act")
        if u.GetForegroundWindow() != seen:
            if u.IsIconic(seen):
                u.ShowWindow(seen, 9)          # SW_RESTORE
            # Synthetic Alt tap: Windows only lets the process that last had input set focus.
            _send_key(_VK["alt"], 0, 0)
            _send_key(_VK["alt"], 0, 0x0002)
            u.SetForegroundWindow(seen)
            time.sleep(0.3)
        if u.GetForegroundWindow() != seen:
            raise RuntimeError("the window in front changed, so I didn't act")

    def click(self, el: Element, double: bool = False, right: bool = False) -> None:
        self._same_window()
        show_cursor(el.x, el.y, f"click {el.name}")
        u = _user32()
        u.SetCursorPos(el.x, el.y)
        down, up = (0x0008, 0x0010) if right else (0x0002, 0x0004)
        for _ in range(2 if double else 1):
            u.mouse_event(down, 0, 0, 0, 0)
            u.mouse_event(up, 0, 0, 0, 0)
        if self.stop:
            self.stop.mark()        # our own pointer move is not the owner's
        time.sleep(0.4)

    def type_text(self, text: str) -> None:
        self._same_window()
        for ch in text:
            if self.stop and self.stop.why():
                return
            if ch == "\n":
                self.press("enter")
                continue
            _send_key(0, ord(ch), 0x0004)
            _send_key(0, ord(ch), 0x0004 | 0x0002)
        time.sleep(0.2)

    def press(self, keys: str) -> None:
        self._same_window()
        parts = [p for p in keys.lower().split("+") if p]
        codes: list[int] = []
        for p in parts:
            if p in _VK:
                codes.append(_VK[p])
            elif len(p) == 1:
                codes.append(_user32().VkKeyScanW(ord(p)) & 0xFF)
            else:
                raise ValueError(f"unknown key {p}")
        if self.stop and "escape" in parts:
            self.stop.quiet(0.6)   # our own Esc must not count as the owner's stop
        for c in codes:
            _send_key(c, 0, 0)
        for c in reversed(codes):
            _send_key(c, 0, 0x0002)
        time.sleep(0.4)

    def scroll(self, down: bool) -> None:
        self.press("pagedown" if down else "pageup")
