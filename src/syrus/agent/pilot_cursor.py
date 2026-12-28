"""Click-through always-on-top visual AI cursor indicator for Windows Pilot actions.

Shows a small glowing cyan reticle at (x, y) while SYRUS executes a bounded
pilot.ui.click or pilot.ui.type step, then hides automatically after LINGER_S.
Clicks pass straight through it and it never steals window focus.
"""
from __future__ import annotations

import ctypes
import sys
import threading
import time

SIZE = 64
LINGER_S = 1.6

_state = {"x": 0, "y": 0, "label": "", "hide_at": 0.0, "active": False}
_lock = threading.Lock()
_thread: threading.Thread | None = None


def show_cursor(x: int, y: int, label: str = "", linger_s: float = LINGER_S) -> None:
    """Update the visual cursor target and ensure the overlay thread is running."""
    global _thread
    if sys.platform != "win32":
        return
    with _lock:
        _state.update(x=int(x), y=int(y), label=label[:40], hide_at=time.monotonic() + linger_s, active=True)
    if _thread is None or not _thread.is_alive():
        _thread = threading.Thread(target=_run_overlay, name="syrus-pilot-cursor", daemon=True)
        _thread.start()


def _run_overlay() -> None:
    try:
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        gdi32 = ctypes.windll.gdi32  # type: ignore[attr-defined]
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]

        ws_popup = 0x80000000
        ws_ex = 0x00080000 | 0x00000020 | 0x00000008 | 0x00000080 | 0x08000000
        hwnd = user32.CreateWindowExW(
            ws_ex, "STATIC", "SYRUS-CURSOR", ws_popup,
            0, 0, SIZE, SIZE, None, None, kernel32.GetModuleHandleW(None), None,
        )
        if not hwnd:
            return
        # Transparent color key (black = invisible), cyan reticle stays visible.
        user32.SetLayeredWindowAttributes(hwnd, 0x000000, 220, 0x00000003)

        class _MSG(ctypes.Structure):
            _fields_ = [("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint),
                        ("wParam", ctypes.c_size_t), ("lParam", ctypes.c_ssize_t),
                        ("time", ctypes.c_uint), ("pt_x", ctypes.c_long), ("pt_y", ctypes.c_long)]

        msg = _MSG()
        visible = False
        while True:
            while user32.PeekMessageW(ctypes.byref(msg), hwnd, 0, 0, 1):
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))

            with _lock:
                x, y, hide_at, active = _state["x"], _state["y"], _state["hide_at"], _state["active"]
            now = time.monotonic()
            if active and now < hide_at:
                user32.SetWindowPos(hwnd, -1, x - SIZE // 2, y - SIZE // 2, SIZE, SIZE, 0x0010 | 0x0040)
                if not visible:
                    user32.ShowWindow(hwnd, 4)  # SW_SHOWNOACTIVATE
                    visible = True
                hdc = user32.GetDC(hwnd)
                if hdc:
                    black = gdi32.CreateSolidBrush(0x000000)
                    rect = (ctypes.c_long * 4)(0, 0, SIZE, SIZE)
                    user32.FillRect(hdc, ctypes.byref(rect), black)
                    pen = gdi32.CreatePen(0, 3, 0xFCE07D)  # BGR cyan-blue
                    old_pen = gdi32.SelectObject(hdc, pen)
                    null_brush = gdi32.GetStockObject(5)
                    old_brush = gdi32.SelectObject(hdc, null_brush)
                    gdi32.Ellipse(hdc, 6, 6, SIZE - 6, SIZE - 6)
                    gdi32.Ellipse(hdc, 24, 24, SIZE - 24, SIZE - 24)
                    gdi32.SelectObject(hdc, old_pen)
                    gdi32.SelectObject(hdc, old_brush)
                    gdi32.DeleteObject(pen)
                    gdi32.DeleteObject(black)
                    user32.ReleaseDC(hwnd, hdc)
                time.sleep(0.05)
            else:
                if visible:
                    user32.ShowWindow(hwnd, 0)  # SW_HIDE
                    visible = False
                with _lock:
                    _state["active"] = False
                time.sleep(0.1)
    except Exception:
        return

