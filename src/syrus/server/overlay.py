"""Control-plane side of the WireGuard overlay: peers, addresses, configs and session binding.

The overlay is optional and additive. TLS with the pinned private CA, the Ed25519 session
challenge and signed jobs all still apply inside the tunnel. When ``require_overlay`` is on,
a device session is accepted only from that device's own overlay address (or loopback for
processes on the control-plane host itself).
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..common import crypto
from ..common import wireguard as wg
from ..common.security import write_secret
from .db import Database

CONFIG_FILE = "overlay.json"
KEY_FILE = "overlay/server.key"
LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def init_overlay(data_dir: Path, endpoints: list[str], network: str = wg.DEFAULT_NETWORK,
                 listen_port: int = wg.DEFAULT_PORT, interface: str = "syrus0",
                 require_overlay: bool = False,
                 keepalive_s: int = wg.DEFAULT_KEEPALIVE_S) -> dict[str, Any]:
    """Configure the overlay on an existing control plane.

    Creates the server WireGuard key, records the settings, and re-issues the TLS server
    certificate from the existing private CA so it also covers the overlay address.
    Devices keep their pinned ``ca.pem``; nothing they hold changes.
    """
    data_dir = Path(data_dir)
    if (data_dir / CONFIG_FILE).exists():
        raise FileExistsError("overlay is already configured for this control plane")
    if not endpoints:
        raise wg.OverlayError("at least one --endpoint host:port is required")
    try:
        net = ipaddress.ip_network(network, strict=True)
    except ValueError as exc:
        raise wg.OverlayError(f"invalid overlay network {network!r}: {exc}") from exc
    if not net.is_private or net.num_addresses < 4:
        raise wg.OverlayError("overlay network must be a private range with room for peers")
    cfg = {"network": str(net), "server_address": wg.server_address(str(net)),
           "listen_port": int(listen_port), "interface": wg.validate_interface(interface),
           "endpoints": [wg.validate_endpoint(e) for e in endpoints],
           "keepalive_s": int(keepalive_s), "require_overlay": bool(require_overlay)}
    private, public = wg.generate_keypair()
    write_secret(data_dir / KEY_FILE, private)
    main_cfg = json.loads((data_dir / "config.json").read_text())
    hosts = list(dict.fromkeys([*main_cfg["hosts"], cfg["server_address"]]))
    crypto.reissue_server_cert(data_dir / "tls", hosts)
    main_cfg["hosts"] = hosts
    (data_dir / "config.json").write_text(json.dumps(main_cfg, indent=2))
    (data_dir / CONFIG_FILE).write_text(json.dumps(cfg, indent=2))
    overlay = Overlay(data_dir, Database(data_dir / "syrus.db"), wg.NullAdapter())
    overlay.write_server_config()
    overlay.db.close()
    return {**cfg, "server_public_key": public,
            "config_file": str(overlay.config_path)}


@dataclass
class SyncResult:
    applied: bool
    detail: str


class Overlay:
    def __init__(self, data_dir: Path, db: Database, adapter: wg.WireGuardAdapter | None = None):
        self.data_dir = Path(data_dir)
        self.db = db
        self.cfg: dict[str, Any] = json.loads((self.data_dir / CONFIG_FILE).read_text())
        self.private_key = (self.data_dir / KEY_FILE).read_text().strip()
        self.public_key = wg.public_from_private(self.private_key)
        self.adapter = adapter or wg.default_adapter()
        self.last_sync: SyncResult | None = None

    @classmethod
    def load(cls, data_dir: Path, db: Database,
             adapter: wg.WireGuardAdapter | None = None) -> "Overlay | None":
        return cls(data_dir, db, adapter) if (Path(data_dir) / CONFIG_FILE).exists() else None

    # ---------------------------------------------------------------- config
    @property
    def interface(self) -> str:
        return self.cfg["interface"]

    @property
    def config_path(self) -> Path:
        return self.data_dir / "overlay" / f"{self.interface}.conf"

    def _active_peers(self) -> list[wg.Peer]:
        names = {d["id"]: d["name"] for d in self.db.list_devices()}
        return [wg.Peer(p["public_key"], p["address"], names.get(p["device_id"], p["device_id"]))
                for p in self.db.list_overlay_peers(include_revoked=False)]

    def write_server_config(self) -> None:
        wg.write_config(self.config_path, wg.render_server_config(
            self.private_key, self.cfg["server_address"], self.cfg["network"],
            self.cfg["listen_port"], self._active_peers()))

    # ----------------------------------------------------------------- peers
    def add_peer(self, device: dict[str, Any], public_key: str) -> dict[str, Any]:
        """Register a newly enrolled device and return what its agent needs to connect."""
        wg.validate_public_key(public_key)
        if public_key == self.public_key or self.db.find_overlay_peer_by_key(public_key):
            raise wg.OverlayError("this WireGuard key is already registered")
        ever_used = [p["address"] for p in self.db.list_overlay_peers(include_revoked=True)]
        address = wg.allocate_ip(self.cfg["network"], ever_used, [self.cfg["server_address"]])
        self.db.add_overlay_peer(device["id"], public_key, address)
        self.write_server_config()
        self.last_sync = self._apply(lambda: self.adapter.add_peer(
            self.interface, wg.Peer(public_key, address, device["name"])))
        self.db.audit("overlay", "peer.added", {"device_id": device["id"], "address": address,
                                                "applied": self.last_sync.applied,
                                                "detail": self.last_sync.detail})
        return self.client_bundle(address)

    def remove_peer(self, device_id: str) -> bool:
        peer = self.db.get_overlay_peer(device_id)
        if peer is None or not self.db.revoke_overlay_peer(device_id):
            return False
        self.write_server_config()
        self.last_sync = self._apply(lambda: self.adapter.remove_peer(self.interface, peer["public_key"]))
        self.db.audit("overlay", "peer.removed", {"device_id": device_id, "address": peer["address"],
                                                  "applied": self.last_sync.applied,
                                                  "detail": self.last_sync.detail})
        return True

    def sync(self) -> SyncResult:
        """Rewrite the config and push every active peer to the live interface."""
        self.write_server_config()
        peers = self._active_peers()

        def push() -> None:
            for peer in peers:
                self.adapter.add_peer(self.interface, peer)

        self.last_sync = self._apply(push)
        return self.last_sync

    def _apply(self, change: Any) -> SyncResult:
        diag = self.adapter.diagnose(self.interface)
        if not diag.available:
            return SyncResult(False, f"{diag.detail}. Config written to {self.config_path}.")
        try:
            change()
        except (wg.OverlayError, OSError) as exc:
            return SyncResult(False, f"{exc}. Config written to {self.config_path}.")
        return SyncResult(True, "applied to the live interface")

    def client_bundle(self, address: str) -> dict[str, Any]:
        port = json.loads((self.data_dir / "config.json").read_text()).get("port", 8443)
        return {"address": address, "network": self.cfg["network"],
                "server_public_key": self.public_key, "endpoints": self.cfg["endpoints"],
                "keepalive_s": self.cfg["keepalive_s"], "interface": self.cfg["interface"],
                "server_url": f"https://{self.cfg['server_address']}:{port}"}

    def status(self) -> dict[str, Any]:
        diag = self.adapter.diagnose(self.interface)
        return {"interface": self.interface, "network": self.cfg["network"],
                "server_address": self.cfg["server_address"], "server_public_key": self.public_key,
                "endpoints": self.cfg["endpoints"], "require_overlay": self.cfg["require_overlay"],
                "wireguard_available": diag.available, "diagnostic": diag.detail,
                "config_file": str(self.config_path),
                "last_sync": vars(self.last_sync) if self.last_sync else None,
                "peers": self.db.list_overlay_peers(include_revoked=True)}

    # --------------------------------------------------------------- routing
    def session_violation(self, target_type: str, record: dict[str, Any],
                          client_host: str | None) -> str | None:
        """Return why a session must be refused, or None. Only enforced with require_overlay."""
        if not self.cfg.get("require_overlay"):
            return None
        if client_host in LOOPBACK:
            return None  # a process on the control-plane host itself
        device_id = record["id"] if target_type == "device" else record.get("host_device_id")
        peer = self.db.get_overlay_peer(device_id or "")
        if peer is None or peer["status"] != "active":
            return "device has no active overlay address"
        if client_host != peer["address"]:
            return f"session must come from the device's overlay address {peer['address']}"
        return None
