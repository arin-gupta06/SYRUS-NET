"""Day 5: WireGuard overlay config, peer lifecycle, roaming and session binding."""
from __future__ import annotations

import ipaddress
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from syrus import cli
from syrus.agent import runtime
from syrus.common import crypto, wireguard as wg
from syrus.common.security import owner_only_violations
from syrus.server.app import ENROLL_PURPOSE, create_app
from syrus.server.db import Database
from syrus.server.overlay import Overlay, init_overlay

from conftest import FakePlanner


class FakeAdapter:
    def __init__(self, available: bool = True):
        self.available = available
        self.peers: dict[str, str] = {}
        self.endpoints: list[str] = []
        self.handshake: float | None = None

    def diagnose(self, interface):
        return wg.Diagnostic(self.available, "up" if self.available else "wg missing")

    def add_peer(self, interface, peer):
        self.peers[peer.public_key] = peer.address

    def remove_peer(self, interface, public_key):
        self.peers.pop(public_key, None)

    def set_endpoint(self, interface, public_key, endpoint):
        self.endpoints.append(endpoint)

    def latest_handshake(self, interface, public_key):
        return self.handshake


# ---------------------------------------------------------------- primitives
def test_keys_are_wireguard_format_and_validated():
    private, public = wg.generate_keypair()
    assert wg.public_from_private(private) == public
    assert wg.validate_public_key(public) == public
    for bad in ("not-base64!!", "QUJD", public[:-2] + "==", public + " "):
        with pytest.raises(wg.OverlayError):
            wg.validate_public_key(bad)


def test_ip_allocation_skips_server_and_never_reuses_revoked_addresses():
    net = "10.77.0.0/29"   # hosts .1-.6
    server = wg.server_address(net)
    assert server == "10.77.0.1"
    assert wg.allocate_ip(net, [], [server]) == "10.77.0.2"
    used = ["10.77.0.2", "10.77.0.3"]          # .2 may be revoked: still "used"
    assert wg.allocate_ip(net, used, [server]) == "10.77.0.4"
    with pytest.raises(wg.OverlayError, match="no free"):
        wg.allocate_ip(net, [f"10.77.0.{i}" for i in range(2, 7)], [server])


def test_client_config_only_routes_the_overlay_network():
    private, _ = wg.generate_keypair()
    _, server_pub = wg.generate_keypair()
    text = wg.render_client_config(private, "10.77.0.5", "10.77.0.0/24", server_pub, "home.example:51820")
    assert "AllowedIPs = 10.77.0.0/24" in text
    assert "0.0.0.0/0" not in text and "DNS" not in text
    assert "PersistentKeepalive = 25" in text and "Address = 10.77.0.5/24" in text


@pytest.mark.parametrize("bad", ["nohost", "host:0", "host:70000", "ho st:1", "a;rm -rf:1"])
def test_endpoint_validation(bad):
    with pytest.raises(wg.OverlayError):
        wg.validate_endpoint(bad)
    assert wg.validate_endpoint("[fd00::1]:51820") == "[fd00::1]:51820"


def test_wg_cli_adapter_uses_argument_lists_only(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(argv, **kw):
        assert "shell" not in kw
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(wg.subprocess, "run", fake_run)
    adapter = wg.WgCliAdapter(wg_path="wg")
    _, pub = wg.generate_keypair()
    adapter.add_peer("syrus0", wg.Peer(pub, "10.77.0.2"))
    adapter.remove_peer("syrus0", pub)
    assert calls[0] == ["wg", "set", "syrus0", "peer", pub, "allowed-ips", "10.77.0.2/32"]
    assert calls[1] == ["wg", "set", "syrus0", "peer", pub, "remove"]
    with pytest.raises(wg.OverlayError):
        adapter.add_peer("syrus0; reboot", wg.Peer(pub, "10.77.0.2"))


def test_missing_wireguard_degrades_with_a_clear_diagnostic():
    adapter = wg.WgCliAdapter(wg_path=None)
    adapter.wg = None
    diag = adapter.diagnose("syrus0")
    assert diag.available is False and "not found" in diag.detail


# ---------------------------------------------------------------- roaming
def test_roamer_switches_endpoint_only_when_the_handshake_is_stale():
    adapter = FakeAdapter()
    _, server_pub = wg.generate_keypair()
    now = [1000.0]
    roamer = wg.EndpointRoamer(adapter, "syrus0", server_pub,
                               ["home.example:51820", "203.0.113.9:51820"],
                               stale_after_s=180, clock=lambda: now[0])
    adapter.handshake = 990.0
    assert roamer.check() is None                       # fresh handshake: leave it alone
    now[0] = 1300.0                                     # 310 s since handshake: stale
    assert roamer.check() == "203.0.113.9:51820"        # moved to the hotspot endpoint
    now[0] = 1350.0
    assert roamer.check() is None                       # give the switch time to handshake
    now[0] = 1500.0
    assert roamer.check() == "home.example:51820"       # still stale: try the next one
    adapter.handshake = 1490.0                          # the new endpoint answered
    now[0] = 1600.0
    assert roamer.check() is None
    assert adapter.endpoints == ["203.0.113.9:51820", "home.example:51820"]


# ------------------------------------------------- control plane integration
@pytest.fixture
def overlay_dir(data_dir):
    ca_before = (data_dir / "tls" / "ca.pem").read_bytes()
    info = init_overlay(data_dir, ["home.example:51820", "203.0.113.9:51820"])
    return data_dir, info, ca_before


def test_init_overlay_reissues_cert_for_overlay_address_from_the_same_ca(overlay_dir):
    data_dir, info, ca_before = overlay_dir
    assert (data_dir / "tls" / "ca.pem").read_bytes() == ca_before          # devices keep ca.pem
    cert = x509.load_pem_x509_certificate((data_dir / "tls" / "server.pem").read_bytes())
    sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert ipaddress.ip_address("10.77.0.1") in sans.get_values_for_type(x509.IPAddress)
    assert x509.DNSName("localhost") in sans
    ca = x509.load_pem_x509_certificate(ca_before)
    cert.verify_directly_issued_by(ca)
    for secret in ("overlay/server.key", "tls/server.key", "overlay/syrus0.conf"):
        assert owner_only_violations(data_dir / secret) == [], secret
    with pytest.raises(FileExistsError):
        init_overlay(data_dir, ["home.example:51820"])


def _enroll(client, admin, name, *, wg_key=None, bind_wg_in_proof=True):
    token = client.post("/v1/admin/enrollment-tokens", json={}, headers=admin).json()["token"]
    key = crypto.generate_identity()
    pub = crypto.public_b64(key)
    proof = {"purpose": ENROLL_PURPOSE, "name": name, "public_key": pub}
    if wg_key and bind_wg_in_proof:
        proof["wg_public_key"] = wg_key
    body = {"token": token, "name": name, "os": "test", "public_key": pub,
            "proof": crypto.sign(key, proof), "capabilities": [{"name": "system.info", "meta": {}}]}
    if wg_key:
        body["wg_public_key"] = wg_key
    return client.post("/v1/enroll", json=body), key


@pytest.fixture
def app_client(overlay_dir):
    data_dir = overlay_dir[0]
    adapter = FakeAdapter()
    app = create_app(data_dir, planner=FakePlanner(), overlay_adapter=adapter)
    admin = {"Authorization": "Bearer " + (data_dir / "admin_token").read_text().strip()}
    with TestClient(app) as c:
        yield c, admin, adapter, data_dir


def test_enrollment_adds_peer_and_revocation_removes_it(app_client):
    client, admin, adapter, data_dir = app_client
    _, wg_pub = wg.generate_keypair()
    r, _ = _enroll(client, admin, "laptop", wg_key=wg_pub)
    assert r.status_code == 200, r.text
    bundle = r.json()["overlay"]
    assert bundle["address"] == "10.77.0.2"
    assert bundle["server_url"].startswith("https://10.77.0.1:")
    assert bundle["endpoints"] == ["home.example:51820", "203.0.113.9:51820"]
    assert adapter.peers == {wg_pub: "10.77.0.2"}
    conf = (data_dir / "overlay" / "syrus0.conf").read_text()
    assert f"PublicKey = {wg_pub}" in conf and "AllowedIPs = 10.77.0.2/32" in conf

    _, wg_pub2 = wg.generate_keypair()
    assert _enroll(client, admin, "desktop", wg_key=wg_pub2)[0].json()["overlay"]["address"] == "10.77.0.3"

    assert client.post("/v1/devices/laptop/revoke", headers=admin).status_code == 200
    assert wg_pub not in adapter.peers and wg_pub2 in adapter.peers
    assert wg_pub not in (data_dir / "overlay" / "syrus0.conf").read_text()
    status = client.get("/v1/overlay", headers=admin).json()
    assert [p["status"] for p in status["peers"]] == ["revoked", "active"]

    # The revoked address is never handed out again.
    _, wg_pub3 = wg.generate_keypair()
    assert _enroll(client, admin, "phone", wg_key=wg_pub3)[0].json()["overlay"]["address"] == "10.77.0.4"
    events = [e["event"] for e in client.get("/v1/audit?limit=200", headers=admin).json()]
    assert "peer.added" in events and "peer.removed" in events


def test_wireguard_key_must_be_bound_by_the_proof_and_unique(app_client):
    client, admin, adapter, _ = app_client
    _, wg_pub = wg.generate_keypair()
    r, _ = _enroll(client, admin, "laptop", wg_key=wg_pub, bind_wg_in_proof=False)
    assert r.status_code == 400                       # swapped-in key: proof does not cover it
    assert _enroll(client, admin, "laptop", wg_key=wg_pub)[0].status_code == 200
    assert _enroll(client, admin, "other", wg_key=wg_pub)[0].status_code == 409
    assert _enroll(client, admin, "bad", wg_key="QUJD")[0].status_code == 400


def test_without_wireguard_tools_enrollment_still_works_and_reports_why(overlay_dir):
    data_dir = overlay_dir[0]
    app = create_app(data_dir, planner=FakePlanner(), overlay_adapter=wg.NullAdapter("wg missing"))
    admin = {"Authorization": "Bearer " + (data_dir / "admin_token").read_text().strip()}
    with TestClient(app) as client:
        _, wg_pub = wg.generate_keypair()
        assert _enroll(client, admin, "laptop", wg_key=wg_pub)[0].status_code == 200
        status = client.get("/v1/overlay", headers=admin).json()
        assert status["wireguard_available"] is False
        assert "wg missing" in status["last_sync"]["detail"]
        assert wg_pub in (data_dir / "overlay" / "syrus0.conf").read_text()   # config still correct
        sync = client.post("/v1/overlay/sync", headers=admin).json()
        assert sync["applied"] is False and "Config written" in sync["detail"]


def test_required_overlay_rejects_enrollment_without_a_key(data_dir):
    init_overlay(data_dir, ["home.example:51820"], require_overlay=True)
    app = create_app(data_dir, planner=FakePlanner(), overlay_adapter=FakeAdapter())
    admin = {"Authorization": "Bearer " + (data_dir / "admin_token").read_text().strip()}
    with TestClient(app) as client:
        assert _enroll(client, admin, "laptop")[0].status_code == 400


def test_session_must_come_from_the_devices_overlay_address(data_dir):
    init_overlay(data_dir, ["home.example:51820"], require_overlay=True)
    db = Database(data_dir / "syrus.db")
    overlay = Overlay(data_dir, db, FakeAdapter())
    dev = db.add_device("laptop", "test", crypto.public_b64(crypto.generate_identity()), [], [])
    _, wg_pub = wg.generate_keypair()
    addr = overlay.add_peer(dev, wg_pub)["address"]
    agent = db.add_agent("eera", dev["id"], crypto.public_b64(crypto.generate_identity()), [])
    assert overlay.session_violation("device", dev, addr) is None
    assert overlay.session_violation("device", dev, "127.0.0.1") is None       # local process
    assert "overlay address" in overlay.session_violation("device", dev, "192.168.1.50")
    assert overlay.session_violation("agent", agent, addr) is None             # via its host
    assert overlay.session_violation("agent", agent, "192.168.1.50") is not None
    overlay.remove_peer(dev["id"])
    assert "no active overlay" in overlay.session_violation("device", dev, addr)
    db.close()


def test_hub_refuses_an_authenticated_session_from_outside_the_overlay(data_dir):
    init_overlay(data_dir, ["home.example:51820"], require_overlay=True)
    app = create_app(data_dir, planner=FakePlanner(), overlay_adapter=FakeAdapter())
    admin = {"Authorization": "Bearer " + (data_dir / "admin_token").read_text().strip()}
    with TestClient(app) as client:              # TestClient connects from host "testclient"
        _, wg_pub = wg.generate_keypair()
        r, key = _enroll(client, admin, "laptop", wg_key=wg_pub)
        device_id = r.json()["device_id"]
        with client.websocket_connect("/v1/agent/ws") as ws:
            nonce = ws.receive_json()["nonce"]
            ws.send_json({"type": "hello", "device_id": device_id, "signature": crypto.sign(
                key, {"purpose": runtime.HELLO_PURPOSE, "nonce": nonce, "device_id": device_id})})
            assert ws.receive_json() == {"type": "error", "error": "session must use the overlay"}
        events = [e["event"] for e in client.get("/v1/audit?limit=50", headers=admin).json()]
        assert "device.overlay_rejected" in events


# -------------------------------------------------------------- agent side
class _Resp:
    status_code = 200
    text = ""

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


def test_agent_enroll_with_overlay_writes_tunnel_config_and_uses_overlay_url(tmp_path, monkeypatch):
    _, server_pub = wg.generate_keypair()
    sent: dict[str, Any] = {}

    def fake_post(url, json, **kw):
        sent.update(json)
        return _Resp({"device_id": "dev_1", "control_public_key": crypto.public_b64(crypto.generate_identity()),
                      "overlay": {"address": "10.77.0.2", "network": "10.77.0.0/24",
                                  "server_public_key": server_pub, "endpoints": ["home.example:51820"],
                                  "keepalive_s": 25, "interface": "syrus0",
                                  "server_url": "https://10.77.0.1:8443"}})

    monkeypatch.setattr(runtime.httpx, "post", fake_post)
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    cfg = runtime.enroll("https://192.168.1.10:8443", ca, "tok", "laptop", tmp_path / "agent", overlay=True)
    assert cfg["server"] == "https://10.77.0.1:8443"
    assert cfg["overlay"]["direct_server"] == "https://192.168.1.10:8443"
    conf = Path(cfg["overlay"]["config_file"])
    text = conf.read_text()
    assert "Address = 10.77.0.2/24" in text and f"PublicKey = {server_pub}" in text
    assert owner_only_violations(conf) == []
    proof = {"purpose": ENROLL_PURPOSE, "name": "laptop", "public_key": sent["public_key"],
             "wg_public_key": sent["wg_public_key"]}
    assert crypto.verify(sent["public_key"], proof, sent["proof"])     # key bound to identity
    private = text.split("PrivateKey = ")[1].split()[0]
    assert wg.public_from_private(private) == sent["wg_public_key"]
    # Without wg tools the agent still starts and simply has no roamer.
    assert runtime.Agent(tmp_path / "agent").overlay_roamer(wg.NullAdapter()) is None
    assert runtime.Agent(tmp_path / "agent").overlay_roamer(FakeAdapter()) is not None


def test_cli_overlay_init(data_dir, capsys):
    assert cli.main(["overlay", "init", "--data-dir", str(data_dir), "--endpoint", "home.example:51820",
                     "--require"]) == 0
    out = capsys.readouterr().out
    assert "10.77.0.1" in out and "Restart `syrus serve`" in out
    assert json.loads((data_dir / "overlay.json").read_text())["require_overlay"] is True
