"""OS-level protection helpers for SYRUS data directories."""
from __future__ import annotations

import ctypes
import os
import re
import subprocess
import sys
import tempfile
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


class PermissionHardeningError(OSError):
    """A secret file could not be restricted to its owner."""


_SYSTEM_SID = "S-1-5-18"


def _icacls() -> str:
    # Use the absolute system path so a planted icacls.exe on PATH cannot be picked up.
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe")


def _run_icacls(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([_icacls(), *args], capture_output=True, text=True, timeout=30)


def windows_dacl(path: Path) -> str | None:
    """Return the path's DACL in SDDL form (for example ``D:PAI(A;;FA;;;S-1-5-...)``)."""
    if sys.platform != "win32":
        return None
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "acl.txt"
        result = _run_icacls([str(path), "/save", str(out)])
        if result.returncode != 0 or not out.exists():
            return None
        lines = out.read_bytes().decode("utf-16").splitlines()
    return lines[1].strip() if len(lines) > 1 else None


def _sddl_violations(sddl: str, owner_sid: str) -> list[str]:
    """Check that an SDDL DACL is protected and grants access only to ``owner_sid``."""
    if not sddl.startswith("D:"):
        return [f"unexpected DACL format: {sddl!r}"]
    flags = sddl[2:sddl.find("(")] if "(" in sddl else sddl[2:]
    problems: list[str] = []
    if "P" not in flags:
        problems.append("inherited permissions are not disabled")
    aces = re.findall(r"\(([^)]*)\)", sddl)
    if not aces:
        problems.append("DACL has no entries")
    for ace in aces:
        fields = ace.split(";")
        if len(fields) < 6:
            problems.append(f"malformed ACE {ace!r}")
            continue
        ace_type, sid = fields[0], fields[5]
        if ace_type == "A" and sid != owner_sid:
            problems.append(f"access granted to {sid}")
    return problems


def owner_only_violations(path: Path) -> list[str]:
    """Return the reasons ``path`` is not readable/writable by its owner alone (empty if it is)."""
    path = Path(path)
    if not path.exists():
        return ["file does not exist"]
    if sys.platform == "win32":
        sid = _windows_user_sid()
        if sid is None:
            return ["cannot determine the current user's SID"]
        sddl = windows_dacl(path)
        if sddl is None:
            return ["cannot read the file's ACL"]
        return _sddl_violations(sddl, sid)
    mode = path.stat().st_mode & 0o777
    return [] if mode & 0o077 == 0 else [f"mode {mode:o} allows group/other access"]


def _apply_owner_only(path: Path) -> None:
    if sys.platform == "win32":
        sid = _windows_user_sid()
        if sid is None:
            raise PermissionHardeningError(f"cannot determine the current user's SID for {path}")
        result = _run_icacls([str(path), "/inheritance:r", "/grant:r", f"*{sid}:F"])
        if result.returncode != 0:
            raise PermissionHardeningError(
                f"icacls failed for {path}: {(result.stderr or result.stdout).strip()}")
        # Drop explicit entries for anyone else (a fresh file normally has none).
        sddl = windows_dacl(path) or ""
        for ace in re.findall(r"\(([^)]*)\)", sddl):
            fields = ace.split(";")
            if len(fields) >= 6 and fields[5] != sid:
                _run_icacls([str(path), "/remove:g", f"*{fields[5]}"])
    else:
        os.chmod(path, 0o600)


def restrict_to_owner(path: Path) -> None:
    """Make ``path`` accessible only to the current user, then verify it. Fails closed."""
    path = Path(path)
    try:
        _apply_owner_only(path)
    except (OSError, subprocess.SubprocessError) as exc:
        if isinstance(exc, PermissionHardeningError):
            raise
        raise PermissionHardeningError(f"cannot restrict {path}: {exc}") from exc
    problems = owner_only_violations(path)
    if problems:
        raise PermissionHardeningError(f"{path} is not owner-only: {'; '.join(problems)}")


def write_secret(path: Path, data: bytes | str) -> None:
    """Atomically write a private key or token so it is never readable by other users.

    The content is written to a new temporary file that is locked to the owner while
    still empty, then renamed over ``path``. The rename keeps the locked ACL/mode.
    """
    path = Path(path)
    payload = data.encode() if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            restrict_to_owner(tmp)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    restrict_to_owner(path)


def secure_path(path: Path, *, recursive: bool = True) -> bool:
    """Restrict a data directory or file to the current user and SYSTEM/root.

    Returns True when the OS accepted the restriction. On Windows, inherited ACLs are
    removed and the current user and SYSTEM are granted full control; children that
    inherit permissions pick this up automatically, while owner-only secret files
    (which do not inherit) are left untouched. On POSIX, directories become 0700 and
    files 0600 (recursively, without following symlinks).
    """
    path = Path(path)
    if not path.exists():
        return False
    try:
        if sys.platform == "win32":
            sid = _windows_user_sid()
            if sid is None:
                return False
            inherit = "(OI)(CI)" if path.is_dir() else ""
            result = _run_icacls([str(path), "/inheritance:r",
                                  "/remove:g", "*S-1-5-32-544", "*S-1-3-4", "*S-1-1-0", "*S-1-5-11",
                                  "/grant:r", f"*{sid}:{inherit}F", f"*{_SYSTEM_SID}:{inherit}F"])
            return result.returncode == 0
        _chmod_private(path)
        if recursive and path.is_dir():
            for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
                for name in [*dirnames, *filenames]:
                    child = Path(dirpath) / name
                    if not child.is_symlink():
                        _chmod_private(child)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _chmod_private(path: Path) -> None:
    os.chmod(path, 0o700 if path.is_dir() else 0o600)


_SENSITIVE_FILENAMES = {
    ".env", ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519", "id_ecdsa",
    "authorized_keys", "known_hosts", "shadow", "sudoers", "admin_token",
}
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx")
_SENSITIVE_KEYWORDS = ("secret", "credential", "password", "private_key", "apikey", "api_key", "token")


def is_sensitive_path(raw_path: str) -> str | None:
    """Return a plain-language reason if ``raw_path`` looks like a secret/key/credential path."""
    if not raw_path:
        return None
    normalized = raw_path.replace("\\", "/").strip()
    parts = [p.lower() for p in normalized.split("/") if p]
    if not parts:
        return None
    name = parts[-1]
    if name in _SENSITIVE_FILENAMES or name.startswith(".env."):
        return f"target '{name}' matches a sensitive configuration/key filename"
    if any(name.endswith(ext) for ext in _SENSITIVE_SUFFIXES):
        return f"target '{name}' has a sensitive key/certificate extension"
    if ".ssh" in parts or ".aws" in parts or ".gnupg" in parts:
        return "target is inside a sensitive credential directory"
    if any(kw in name for kw in _SENSITIVE_KEYWORDS):
        return f"target '{name}' contains a sensitive keyword"
    return None
