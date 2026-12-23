from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

import pytest

from syrus.common import crypto
from syrus.common.security import secure_path
from syrus.server.db import Database


def test_audit_head_is_signed_and_tamper_evident(tmp_path):
    key = crypto.generate_identity()
    pub = crypto.public_b64(key)
    path = tmp_path / "signed.db"
    db = Database(path, audit_signer=lambda payload: crypto.sign(key, payload))
    db.audit("test", "one", {"value": 1})
    db.audit("test", "two", {"value": 2})
    result = db.audit_verify(lambda payload, sig: crypto.verify(pub, payload, sig))
    assert result["ok"] is True
    assert result["signature_ok"] is True
    assert result["checked"] == 2

    # Changing the anchored head invalidates the signature.
    raw = sqlite3.connect(path)
    raw.execute("UPDATE audit_state SET seq=99 WHERE id=1")
    raw.commit()
    result = db.audit_verify(lambda payload, sig: crypto.verify(pub, payload, sig))
    assert result["ok"] is False
    assert "tail" in result["reason"] or "signature" in result["reason"]


def test_audit_head_signature_cannot_be_recomputed_without_key(tmp_path):
    key = crypto.generate_identity()
    attacker = crypto.generate_identity()
    path = tmp_path / "signed2.db"
    db = Database(path, audit_signer=lambda payload: crypto.sign(key, payload))
    db.audit("test", "one")
    db.audit("test", "two")
    # Attacker truncates one entry and rewrites the head + signature using their key.
    raw = sqlite3.connect(path)
    raw.execute("DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
    row = raw.execute("SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    payload = {"purpose": "syrus-audit-head", "seq": row[0], "hash": row[1], "signed_at": 1234.0}
    raw.execute("UPDATE audit_state SET seq=?,hash=?,signature=?,signed_at=? WHERE id=1",
                (row[0], row[1], crypto.sign(attacker, payload), 1234.0))
    raw.commit()
    result = db.audit_verify(lambda payload, sig: crypto.verify(crypto.public_b64(key), payload, sig))
    assert result["ok"] is False
    assert result["signature_ok"] is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ACL test")
def test_windows_data_directory_is_restricted(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("secret")
    assert secure_path(tmp_path) is True
    import subprocess
    output = subprocess.run(["icacls", str(tmp_path)], capture_output=True, text=True).stdout
    assert "Everyone" not in output
    assert "BUILTIN\\Users" not in output
    assert "SYSTEM" in output


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode test")
def test_posix_data_directory_is_restricted(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("secret")
    assert secure_path(tmp_path) is True
    assert (tmp_path.stat().st_mode & 0o777) == 0o700
    assert (secret.stat().st_mode & 0o777) == 0o600
