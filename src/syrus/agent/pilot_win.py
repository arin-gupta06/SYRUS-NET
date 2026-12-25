"""Windows GUI driver for controlled pilot.* capabilities (ctypes user32 + optional PIL)."""
from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as w
import io
import sys
from typing import Any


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

    def click(self, window: str, x: int, y: int, button: str = "left") -> dict[str, Any]:
        if sys.platform != "win32":
            raise RuntimeError("WindowsPilotDriver requires Windows")
        self._require_foreground(window)
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        user32.SetCursorPos(int(x), int(y))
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
        return {"clicked": True, "window": window, "x": int(x), "y": int(y), "button": button}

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
