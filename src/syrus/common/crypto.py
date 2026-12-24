"""Ed25519 identities, canonical JSON signing and a small private CA for TLS."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Any, Iterable

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from .security import write_secret


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def canonical(obj: Any) -> bytes:
    """Deterministic JSON encoding used for everything that is signed or hashed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- identities
def generate_identity() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def save_private_key(key: ed25519.Ed25519PrivateKey, path: Path) -> None:
    write_secret(path, key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))


def load_private_key(path: Path) -> ed25519.Ed25519PrivateKey:
    try:
        return load_private_key_bytes(path.read_bytes())
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc


def load_private_key_bytes(data: bytes) -> ed25519.Ed25519PrivateKey:
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise ValueError("not an Ed25519 key")
    return key


def public_b64(key: ed25519.Ed25519PrivateKey | ed25519.Ed25519PublicKey) -> str:
    pub = key.public_key() if isinstance(key, ed25519.Ed25519PrivateKey) else key
    return b64e(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def load_public_b64(text: str) -> ed25519.Ed25519PublicKey:
    return ed25519.Ed25519PublicKey.from_public_bytes(b64d(text))


def fingerprint(public_key_b64: str) -> str:
    return sha256_hex(b64d(public_key_b64))[:32]


def sign(key: ed25519.Ed25519PrivateKey, payload: Any) -> str:
    return b64e(key.sign(canonical(payload)))


def verify(public_key_b64: str, payload: Any, signature_b64: str) -> bool:
    try:
        load_public_b64(public_key_b64).verify(b64d(signature_b64), canonical(payload))
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------------------------ TLS / CA
def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SYRUS-NET"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def generate_tls(tls_dir: Path, hosts: Iterable[str]) -> None:
    """Create a private CA and a server certificate valid for the given hostnames/IPs."""
    tls_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("SYRUS-NET Private CA"))
        .issuer_name(_name("SYRUS-NET Private CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True,
                content_commitment=False, key_encipherment=False, data_encipherment=False,
                key_agreement=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    (tls_dir / "ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    write_secret(tls_dir / "ca.key", _pem_key(ca_key))
    _issue_server_cert(tls_dir, ca_key, ca_cert, hosts)


def _issue_server_cert(tls_dir: Path, ca_key: ec.EllipticCurvePrivateKey, ca_cert: x509.Certificate,
                       hosts: Iterable[str]) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    sans: list[x509.GeneralName] = []
    for h in dict.fromkeys(hosts):
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            sans.append(x509.DNSName(h))
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("syrus-control"))
        .issuer_name(ca_cert.subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    write_secret(tls_dir / "server.key", _pem_key(srv_key))
    (tls_dir / "server.pem").write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))


def reissue_server_cert(tls_dir: Path, hosts: Iterable[str]) -> None:
    """New server certificate for ``hosts`` from the existing CA (devices keep their ca.pem)."""
    ca_key = serialization.load_pem_private_key((tls_dir / "ca.key").read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate((tls_dir / "ca.pem").read_bytes())
    if not isinstance(ca_key, ec.EllipticCurvePrivateKey):
        raise ValueError("unexpected CA key type")
    _issue_server_cert(tls_dir, ca_key, ca_cert, hosts)
