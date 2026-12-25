"""Windows GUI driver for controlled pilot.* capabilities (ctypes user32 + optional PIL)."""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as w
import io
import sys
from typing import Any

from .pilot_cursor import show_cursor


def foreground_window_title() -> str:
    if sys.platform != "win32":
        return ""
    user32 = ctypes.windll.user32  # type: ignore[attr-defined]
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return ""
    length = user32.GetWindowTextLengthW(hwnd)
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


class WindowsPilotDriver:
    """Executes bounded GUI actions on Windows after HostAdapter's safety checks."""

    def _require_foreground(self, window: str) -> str:
        title = foreground_window_title()
        if window.lower() not in title.lower():
            raise RuntimeError(
                f"foreground window '{title or '<none>'}' does not match allowlisted target '{window}'"
            )
        return title

    def capture_screen(self, window: str | None = None) -> dict[str, Any]:
        title = foreground_window_title()
        out: dict[str, Any] = {"foreground_window": title}
        if sys.platform == "win32":
            user32 = ctypes.windll.user32  # type: ignore[attr-defined]
            out["width"] = int(user32.GetSystemMetrics(0))
            out["height"] = int(user32.GetSystemMetrics(1))
        try:
            from PIL import ImageGrab  # type: ignore[import-not-found]
            img = ImageGrab.grab()
            img.thumbnail((960, 540))
            buf = io.BytesIO()
            img.save(buf, format="PNG", optimize=True)
            raw = buf.getvalue()
            if len(raw) <= 256 * 1024:
                out["png_base64"] = base64.b64encode(raw).decode("ascii")
        except Exception:
            pass
        return out

    def inspect_window(self, window: str | None = None, max_controls: int = 40) -> dict[str, Any]:
        """Return visible child controls and screen coordinates for an allowlisted window."""
        if sys.platform != "win32":
            return {"window": window or "", "controls": []}
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        hwnd = user32.GetForegroundWindow()
        title = foreground_window_title()
        if window and window.lower() not in title.lower():
            raise RuntimeError(
                f"foreground window '{title or '<none>'}' does not match allowlisted target '{window}'"
            )
        if not hwnd:
            return {"window": "", "controls": []}

        controls: list[dict[str, Any]] = []
        enum_proc_t = ctypes.WINFUNCTYPE(ctypes.c_bool, w.HWND, w.LPARAM)

        def _visit(ch_hwnd: int, _lparam: int) -> bool:
            if len(controls) >= max_controls:
                return False
            if not user32.IsWindowVisible(ch_hwnd):
                return True
            t_len = user32.GetWindowTextLengthW(ch_hwnd)
            t_buf = ctypes.create_unicode_buffer(t_len + 1)
            user32.GetWindowTextW(ch_hwnd, t_buf, t_len + 1)
            c_buf = ctypes.create_unicode_buffer(128)
            user32.GetClassNameW(ch_hwnd, c_buf, 128)
            rect = w.RECT()
            if not user32.GetWindowRect(ch_hwnd, ctypes.byref(rect)):
                return True
            width, height = rect.right - rect.left, rect.bottom - rect.top
            if width <= 0 or height <= 0:
                return True
            controls.append({
                "id": len(controls) + 1,
                "name": t_buf.value[:80],
                "class": c_buf.value[:64],
                "x": int(rect.left + width // 2),
                "y": int(rect.top + height // 2),
                "rect": [int(rect.left), int(rect.top), int(rect.right), int(rect.bottom)],
            })
            return True

        user32.EnumChildWindows(hwnd, enum_proc_t(_visit), 0)
        return {"window": title, "count": len(controls), "controls": controls}

    def click(self, window: str, x: int, y: int, button: str = "left") -> dict[str, Any]:
        if sys.platform != "win32":
            raise RuntimeError("WindowsPilotDriver requires Windows")
        self._require_foreground(window)
        show_cursor(x, y, f"click {window}")
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        user32.SetCursorPos(x, y)
        if button == "right":
            user32.mouse_event(0x0008, 0, 0, 0, 0)
            user32.mouse_event(0x0010, 0, 0, 0, 0)
        elif button == "double":
            for _ in range(2):
                user32.mouse_event(0x0002, 0, 0, 0, 0)
                user32.mouse_event(0x0004, 0, 0, 0, 0)
        else:
            user32.mouse_event(0x0002, 0, 0, 0, 0)
            user32.mouse_event(0x0004, 0, 0, 0, 0)
        return {"clicked": True, "window": window, "x": x, "y": y, "button": button}

    def type_text(self, window: str, text: str, press_enter: bool = False) -> dict[str, Any]:
        if sys.platform != "win32":
            raise RuntimeError("WindowsPilotDriver requires Windows")
        self._require_foreground(window)

        class _KEYBDINPUT(ctypes.Structure):
            _fields_ = [("wVk", w.WORD), ("wScan", w.WORD), ("dwFlags", w.DWORD),
                        ("time", w.DWORD), ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]

        class _INPUT(ctypes.Structure):
            class _U(ctypes.Union):
                _fields_ = [("ki", _KEYBDINPUT)]
            _anonymous_ = ("u",)
            _fields_ = [("type", w.DWORD), ("u", _U)]

        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        for ch in text:
            code = ord(ch)
            for flags in (0x0004, 0x0004 | 0x0002):  # KEYEVENTF_UNICODE, KEYEVENTF_KEYUP
                inp = _INPUT(type=1, ki=_KEYBDINPUT(0, code, flags, 0, None))
                user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))
        if press_enter:
            for flags in (0, 0x0002):
                inp = _INPUT(type=1, ki=_KEYBDINPUT(0x0D, 0, flags, 0, None))
                user32.SendInput(1, ctypes.byref(inp), ctypes.sizeof(_INPUT))
        return {"typed": len(text), "window": window, "press_enter": press_enter}

