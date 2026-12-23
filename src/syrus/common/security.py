"""OS-level protection helpers for SYRUS data directories."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from pathlib import Path


def _windows_user_sid() -> str | None:
    """Return the current process user's SID without requiring pywin32."""
    if sys.platform != "win32":
        return None
    try:
        from ctypes import wintypes

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                              ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                                 wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID,
                                                    ctypes.POINTER(wintypes.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel32.LocalFree.restype = wintypes.HLOCAL

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            return None
        try:
            size = wintypes.DWORD()
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            if not size.value:
                return None
            buf = ctypes.create_string_buffer(size.value)
            if not advapi32.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
                return None

            class SID_AND_ATTRIBUTES(ctypes.Structure):
                _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

            class TOKEN_USER(ctypes.Structure):
                _fields_ = [("User", SID_AND_ATTRIBUTES)]

            sid_struct = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
            sid_str = wintypes.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(sid_struct.User.Sid, ctypes.byref(sid_str)):
                return None
            try:
                return sid_str.value
            finally:
                kernel32.LocalFree(sid_str)
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return None


def secure_path(path: Path, *, recursive: bool = True) -> bool:
    """Restrict a data directory or file to the current user and SYSTEM/root.

    Returns True when the OS accepted the restriction. On Windows, inherited ACLs
    are removed and the current user's SID is granted full control. On POSIX,
    permissions are set to 0700 for directories and 0600 for files.
    """
    path = Path(path)
    if not path.exists():
        return False
    try:
        if sys.platform == "win32":
            sid = _windows_user_sid()
            if sid is None:
                return False
            args = ["icacls", str(path), "/inheritance:r",
                    "/remove:g", "*S-1-5-32-544", "*S-1-3-4", "*S-1-1-0", "*S-1-5-11",
                    "/grant:r", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"]
            result = subprocess.run(args, capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                return False
            if recursive and path.is_dir():
                # Re-apply inheritable ACEs to existing children after removing their old ACLs.
                result = subprocess.run(
                    ["icacls", str(path), "/grant", f"*{sid}:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F",
                     "/T", "/C"], capture_output=True, text=True, timeout=30)
            return result.returncode == 0
        mode = 0o700 if path.is_dir() else 0o600
        os.chmod(path, mode)
        return True
    except (OSError, subprocess.SubprocessError):
        return False
