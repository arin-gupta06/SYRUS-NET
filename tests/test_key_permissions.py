"""Day 1 exit gate: secret files are owner-only on Windows and POSIX, and never committed."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from syrus import cli
from syrus.agent import runtime
from syrus.common import crypto, security
from syrus.common.security import (PermissionHardeningError, owner_only_violations, secure_path,
                                   write_secret)
from syrus.server.setup import SERVER_SECRET_FILES

REPO = Path(__file__).resolve().parents[1]
WINDOWS = sys.platform == "win32"


def _assert_owner_only(path: Path) -> None:
    assert owner_only_violations(path) == [], f"{path}: {owner_only_violations(path)}"
    if WINDOWS:
        sddl = security.windows_dacl(path)
        sid = security._windows_user_sid()
        assert sddl is not None and sddl.startswith("D:P"), sddl
        assert f";;;{sid})" in sddl
        # Not even SYSTEM, Administrators, Users or Everyone get an entry.
        for other in (";SY)", ";BA)", ";BU)", ";AU)", ";WD)"):
            assert other not in sddl, sddl
    else:
        assert path.stat().st_mode & 0o777 == 0o600


def test_syrus_init_creates_owner_only_secret_files(tmp_path):
    data = tmp_path / "server"
    assert cli.main(["init", "--data-dir", str(data)]) == 0
    for rel in SERVER_SECRET_FILES:
        _assert_owner_only(data / rel)
    leftovers = [p.name for p in data.rglob("*.tmp")]
    assert leftovers == []


def test_syrus_init_locks_the_data_directory(tmp_path):
    data = tmp_path / "server"
    cli.main(["init", "--data-dir", str(data)])
    if WINDOWS:
        sddl = security.windows_dacl(data)
        assert sddl is not None and sddl.startswith("D:P"), sddl
        for other in (";BA)", ";BU)", ";AU)", ";WD)"):
            assert other not in sddl, sddl
    else:
        assert data.stat().st_mode & 0o777 == 0o700
        assert (data / "tls").stat().st_mode & 0o777 == 0o700


def test_server_restart_does_not_widen_secret_files(data_dir):
    # create_app and the agent call secure_path on every start; it must not re-grant SYSTEM etc.
    assert secure_path(data_dir) is True
    for rel in SERVER_SECRET_FILES:
        _assert_owner_only(data_dir / rel)


class _FakeResponse:
    status_code = 200
    text = ""

    def __init__(self, body: dict[str, Any]):
        self._body = body

    def json(self) -> dict[str, Any]:
        return self._body


def test_agent_enroll_writes_owner_only_key(tmp_path, monkeypatch):
    control = crypto.generate_identity()
    ca = tmp_path / "ca.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setattr(runtime.httpx, "post", lambda *a, **k: _FakeResponse(
        {"device_id": "dev_test", "control_public_key": crypto.public_b64(control)}))
    agent_dir = tmp_path / "agent"
    cfg = runtime.enroll("https://localhost:8443", ca, "tok", "laptop", agent_dir)
    assert cfg["device_id"] == "dev_test"
    key_file = agent_dir / runtime.AGENT_KEY_FILE
    _assert_owner_only(key_file)
    crypto.load_private_key(key_file)
    # Starting the agent re-secures its directory without widening the key.
    runtime.Agent(agent_dir)
    _assert_owner_only(key_file)


def test_write_secret_replaces_a_loose_file_atomically(tmp_path):
    target = tmp_path / "admin_token"
    target.write_text("old")
    if not WINDOWS:
        os.chmod(target, 0o644)
    write_secret(target, "new-secret")
    assert target.read_text() == "new-secret"
    _assert_owner_only(target)
    assert [p.name for p in tmp_path.iterdir()] == ["admin_token"]


def test_restrict_to_owner_fails_closed(tmp_path, monkeypatch):
    target = tmp_path / "key.pem"
    monkeypatch.setattr(security, "owner_only_violations", lambda p: ["access granted to S-1-1-0"])
    with pytest.raises(PermissionHardeningError):
        write_secret(target, b"secret")
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("sddl,ok", [
    ("D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)", True),
    ("D:P(A;;FA;;;S-1-5-21-1-2-3-1001)", True),
    ("D:AI(A;ID;FA;;;S-1-5-21-1-2-3-1001)", False),                       # inheritance on
    ("D:PAI(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)", False),            # SYSTEM present
    ("D:PAI(A;;FR;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)", False),            # Everyone read
    ("D:PAI(D;;FA;;;WD)(A;;FA;;;S-1-5-21-1-2-3-1001)", True),             # deny ACE is fine
    ("D:PAI", False),                                                     # empty DACL
])
def test_sddl_owner_only_parser(sddl, ok):
    problems = security._sddl_violations(sddl, "S-1-5-21-1-2-3-1001")
    assert (problems == []) is ok, problems


@pytest.mark.skipif(shutil.which("git") is None or not (REPO / ".git").exists(),
                    reason="needs a git checkout")
@pytest.mark.parametrize("path", [
    ".syrus-data/admin_token", "server/admin_token", "server/control_ed25519.pem",
    "server/tls/ca.key", "server/tls/server.key", "server/tls/ca.pem", "certs/device.crt",
    "agent/agent_ed25519.pem", "server/syrus.db", "server/syrus.db-wal", "server/syrus.db-shm",
    "state.sqlite3", "bundle.p12", ".env",
])
def test_gitignore_covers_keys_certs_and_databases(path):
    result = subprocess.run(["git", "check-ignore", "--no-index", "-q", path], cwd=REPO,
                            capture_output=True, text=True)
    assert result.returncode == 0, f"{path} is not ignored by .gitignore"
