"""Control-plane snapshot, verified import and standby promotion with monotonic epochs.

There is exactly one active control plane at a time. A standby holds a restored copy of
the primary's state and refuses device sessions and task submissions until an operator
promotes it. Promotion raises the *epoch*; every session challenge and every job carries
the epoch, signed by the control key, and devices remember the highest epoch they have
seen. After a device has talked to the promoted node it refuses the old primary's
sessions and jobs, so a demoted or partitioned node cannot issue competing work.

Snapshots contain private keys, so they are encrypted with a passphrase (scrypt +
AES-256-GCM) and the manifest is signed with the control key and checked on import.
"""
from __future__ import annotations

import base64
import io
import json
import os
import socket
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..common import crypto
from ..common.security import secure_path, write_secret
from .db import Database

SNAPSHOT_FORMAT = "syrus-snapshot-v1"
MANIFEST_PURPOSE = "syrus-snapshot-manifest"
EPOCH_PURPOSE = "syrus-epoch"
MIN_PASSPHRASE = 12
SECRET_MEMBERS = {"admin_token", "control_ed25519.pem", "tls/ca.key", "overlay/server.key"}
MEMBERS = ["config.json", "admin_token", "control_ed25519.pem", "policy.yaml", "models.json",
           "tls/ca.pem", "tls/ca.key", "overlay.json", "overlay/server.key"]
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


class SnapshotError(ValueError):
    pass


# ------------------------------------------------------------------ epochs
def role_and_epoch(cfg: dict[str, Any]) -> tuple[str, int]:
    return str(cfg.get("role", "primary")), int(cfg.get("epoch", 1))


def epoch_statement(epoch: int, nonce: str) -> dict[str, Any]:
    return {"purpose": EPOCH_PURPOSE, "epoch": epoch, "nonce": nonce}


def _set_role(data_dir: Path, role: str, epoch: int) -> dict[str, Any]:
    path = Path(data_dir) / "config.json"
    cfg = json.loads(path.read_text())
    cfg["role"], cfg["epoch"] = role, epoch
    path.write_text(json.dumps(cfg, indent=2))
    return cfg


def promote(data_dir: Path) -> dict[str, Any]:
    """Make this control plane the active one under a new, higher epoch."""
    cfg = json.loads((Path(data_dir) / "config.json").read_text())
    role, epoch = role_and_epoch(cfg)
    new_epoch = epoch + 1
    _set_role(data_dir, "primary", new_epoch)
    # A higher epoch fences the old primary. Its process-scoped leases cannot own work here.
    db = Database(Path(data_dir) / "syrus.db")
    released_leases = db.clear_task_leases()
    db.close()
    _audit(data_dir, "control.promoted", {"from_role": role, "epoch": new_epoch,
                                          "host": socket.gethostname(),
                                          "released_task_leases": released_leases})
    return {"role": "primary", "epoch": new_epoch, "previous_role": role,
            "released_task_leases": released_leases}


def demote(data_dir: Path) -> dict[str, Any]:
    """Stop acting as the control plane (sessions and tasks are refused)."""
    cfg = json.loads((Path(data_dir) / "config.json").read_text())
    _, epoch = role_and_epoch(cfg)
    _set_role(data_dir, "standby", epoch)
    _audit(data_dir, "control.demoted", {"epoch": epoch, "host": socket.gethostname()})
    return {"role": "standby", "epoch": epoch}


def _audit(data_dir: Path, event: str, data: dict[str, Any]) -> None:
    key = crypto.load_private_key(Path(data_dir) / "control_ed25519.pem")
    db = Database(Path(data_dir) / "syrus.db", audit_signer=lambda p: crypto.sign(key, p))
    try:
        db.audit("operator", event, data)
    finally:
        db.close()


# ---------------------------------------------------------------- encryption
def _derive(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase.encode())


def _check_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE:
        raise SnapshotError(f"passphrase must be at least {MIN_PASSPHRASE} characters")


# ------------------------------------------------------------------ export
def _backup_db(src: Path) -> bytes:
    """Consistent copy of a live SQLite database (WAL included) via the backup API."""
    with tempfile.TemporaryDirectory() as tmp:
        dst_path = Path(tmp) / "copy.db"
        source = sqlite3.connect(str(src))
        dest = sqlite3.connect(str(dst_path))
        try:
            source.backup(dest)
        finally:
            dest.close()
            source.close()
        return dst_path.read_bytes()


def export_snapshot(data_dir: Path, out: Path, passphrase: str) -> dict[str, Any]:
    _check_passphrase(passphrase)
    data_dir = Path(data_dir)
    key = crypto.load_private_key(data_dir / "control_ed25519.pem")
    control_pub = crypto.public_b64(key)
    # Opening with the signer creates/signs the audit head exactly as `syrus serve` does.
    Database(data_dir / "syrus.db", audit_signer=lambda p: crypto.sign(key, p)).close()
    files: dict[str, bytes] = {"syrus.db": _backup_db(data_dir / "syrus.db")}
    for name in MEMBERS:
        if (data_dir / name).exists():
            files[name] = (data_dir / name).read_bytes()
    cfg = json.loads(files["config.json"])
    role, epoch = role_and_epoch(cfg)
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "s.db").write_bytes(files["syrus.db"])
        db = Database(Path(tmp) / "s.db")
        verify = db.audit_verify(lambda p, s: crypto.verify(control_pub, p, s))
        counts = {"devices": len(db.list_devices()), "agents": len(db.list_agents()),
                  "revoked_devices": sum(1 for d in db.list_devices() if d["status"] == "revoked"),
                  "pending_approvals": len(db.list_approvals("pending"))}
        db.close()
    if not verify["ok"]:
        raise SnapshotError(f"refusing to export: audit chain does not verify ({verify})")
    manifest = {"purpose": MANIFEST_PURPOSE, "format": SNAPSHOT_FORMAT, "created_at": time.time(),
                "source_host": socket.gethostname(), "source_role": role, "epoch": epoch,
                "control_public_key": control_pub,
                "audit_head": {"seq": verify["head_seq"], "hash": verify["head_hash"]},
                "counts": counts,
                "files": {n: crypto.sha256_hex(b) for n, b in sorted(files.items())}}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in sorted(files.items()):
            z.writestr(name, data)
        z.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        z.writestr("manifest.sig", crypto.sign(key, manifest))
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"format": SNAPSHOT_FORMAT, "kdf": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P,
              "salt": base64.b64encode(salt).decode(), "nonce": base64.b64encode(nonce).decode()}
    ciphertext = AESGCM(_derive(passphrase, salt)).encrypt(
        nonce, buf.getvalue(), crypto.canonical(header))
    write_secret(Path(out), json.dumps({**header, "ciphertext": base64.b64encode(ciphertext).decode()}))
    _audit(data_dir, "snapshot.exported", {"epoch": epoch, "audit_seq": verify["head_seq"],
                                           "file": Path(out).name})
    return {"file": str(out), "epoch": epoch, "audit_head": manifest["audit_head"], "counts": counts}


# ------------------------------------------------------------------ import
def read_snapshot(path: Path, passphrase: str) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Decrypt and fully verify a snapshot. Raises SnapshotError on any problem."""
    try:
        wrapper = json.loads(Path(path).read_text())
        header = {k: wrapper[k] for k in ("format", "kdf", "n", "r", "p", "salt", "nonce")}
        if header["format"] != SNAPSHOT_FORMAT or header["kdf"] != "scrypt":
            raise SnapshotError("not a SYRUS snapshot")
        if (header["n"], header["r"], header["p"]) != (SCRYPT_N, SCRYPT_R, SCRYPT_P):
            raise SnapshotError("unsupported key-derivation parameters")
        salt, nonce = base64.b64decode(header["salt"]), base64.b64decode(header["nonce"])
        ciphertext = base64.b64decode(wrapper["ciphertext"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SnapshotError(f"cannot read snapshot: {exc}") from exc
    try:
        plain = AESGCM(_derive(passphrase, salt)).decrypt(nonce, ciphertext, crypto.canonical(header))
    except InvalidTag as exc:
        raise SnapshotError("wrong passphrase or the snapshot was modified") from exc
    with zipfile.ZipFile(io.BytesIO(plain)) as z:
        names = set(z.namelist())
        manifest = json.loads(z.read("manifest.json"))
        signature = z.read("manifest.sig").decode()
        files = {n: z.read(n) for n in names - {"manifest.json", "manifest.sig"}}
    if manifest.get("purpose") != MANIFEST_PURPOSE:
        raise SnapshotError("snapshot manifest has the wrong purpose")
    try:
        key = crypto.load_private_key_bytes(files.get("control_ed25519.pem", b""))
    except (ValueError, TypeError) as exc:
        raise SnapshotError("snapshot has no valid control key") from exc
    control_pub = crypto.public_b64(key)
    if manifest.get("control_public_key") != control_pub or not crypto.verify(control_pub, manifest, signature):
        raise SnapshotError("snapshot manifest signature is invalid")
    if set(files) != set(manifest["files"]):
        raise SnapshotError("snapshot contents do not match its manifest")
    for name, data in files.items():
        if crypto.sha256_hex(data) != manifest["files"][name]:
            raise SnapshotError(f"snapshot file {name} does not match its manifest hash")
        if name.startswith(("/", "\\")) or ".." in Path(name).parts or ":" in name:
            raise SnapshotError(f"unsafe path in snapshot: {name}")
    return manifest, files


def import_snapshot(snapshot: Path, data_dir: Path, passphrase: str,
                    extra_hosts: list[str] | None = None, port: int | None = None) -> dict[str, Any]:
    """Restore a snapshot into a new data directory as a *standby* control plane."""
    data_dir = Path(data_dir)
    if (data_dir / "config.json").exists():
        raise SnapshotError(f"{data_dir} already holds a control plane")
    manifest, files = read_snapshot(snapshot, passphrase)
    data_dir.mkdir(parents=True, exist_ok=True)
    secure_path(data_dir)
    written: list[Path] = []
    try:
        for name, data in files.items():
            target = data_dir / name
            target.parent.mkdir(parents=True, exist_ok=True)
            written.append(target)
            if name in SECRET_MEMBERS:
                write_secret(target, data)
            else:
                target.write_bytes(data)
        control_pub = manifest["control_public_key"]
        db = Database(data_dir / "syrus.db")
        result = db.audit_verify(lambda p, s: crypto.verify(control_pub, p, s))
        db.close()
        if not result["ok"] or result["head_seq"] != manifest["audit_head"]["seq"] \
                or result["head_hash"] != manifest["audit_head"]["hash"]:
            raise SnapshotError(f"restored audit chain does not match the snapshot: {result}")
        cfg = json.loads((data_dir / "config.json").read_text())
        hosts = list(dict.fromkeys([*cfg.get("hosts", []), "localhost", "127.0.0.1", "::1",
                                    socket.gethostname(), *(extra_hosts or [])]))
        cfg["hosts"] = hosts
        if port:
            cfg["port"] = port
        cfg["role"], cfg["epoch"] = "standby", int(manifest["epoch"])
        (data_dir / "config.json").write_text(json.dumps(cfg, indent=2))
        crypto.reissue_server_cert(data_dir / "tls", hosts)   # same CA, this host's names
        secure_path(data_dir)
    except Exception:
        # Remove only what this import wrote (plus SQLite side files), never anything else.
        for p in [*written, *(data_dir / f"syrus.db{s}" for s in ("-wal", "-shm"))]:
            p.unlink(missing_ok=True)
        raise
    _audit(data_dir, "snapshot.imported", {"epoch": manifest["epoch"], "source_host": manifest["source_host"],
                                           "audit_seq": manifest["audit_head"]["seq"]})
    return {"data_dir": str(data_dir), "role": "standby", "epoch": manifest["epoch"],
            "source_host": manifest["source_host"], "counts": manifest["counts"], "hosts": hosts}
