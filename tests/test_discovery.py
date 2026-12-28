"""Tests for read-only agentless LAN/mDNS discovery and /v1/network/discover."""
from __future__ import annotations

import socket
import struct
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from syrus.common.discovery import (
    _encode_dns_name,
    build_mdns_query,
    parse_arp_table,
    parse_mdns_response,
)
from syrus.server.app import create_app
from syrus.server.setup import init_data_dir


class _NoopPlanner:
    async def plan(self, intent: str, devices: Any, feedback: str | None = None,
                   previous_plan: dict[str, Any] | None = None, **_: Any) -> dict[str, Any]:
        return {"clarification": "ok", "steps": [], "needs_followup": False}


def test_parse_arp_windows_and_linux_filters_multicast():
    win_out = """
Interface: 192.168.1.10 --- 0x4
  Internet Address      Physical Address      Type
  192.168.1.1           aa-bb-cc-dd-ee-01     dynamic
  192.168.1.25          11-22-33-44-55-66     dynamic
  224.0.0.22            01-00-5e-00-00-16     static
  255.255.255.255       ff-ff-ff-ff-ff-ff     static
"""
    linux_out = """
192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.1.30 dev wlan0 lladdr 77:88:99:aa:bb:cc STALE
"""
    res_win = parse_arp_table(win_out)
    assert [r["ip"] for r in res_win] == ["192.168.1.1", "192.168.1.25"]
    assert all(r["trust"] == "untrusted" and r["agentless"] is True for r in res_win)
    assert res_win[0]["mac"] == "aa:bb:cc:dd:ee:01"

    res_lin = parse_arp_table(linux_out)
    assert [r["ip"] for r in res_lin] == ["192.168.1.1", "192.168.1.30"]
    assert all(r["trust"] == "untrusted" and r["agentless"] is True for r in res_lin)


def test_mdns_query_and_response_parsing():
    q = build_mdns_query("_syrus._tcp.local")
    assert len(q) > 12
    assert b"_syrus" in q

    # Construct a minimal response with 1 PTR and 1 A record
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0)
    svc_name = _encode_dns_name("_syrus._tcp.local")
    target_name = _encode_dns_name("hub._syrus._tcp.local")
    ptr_rr = svc_name + struct.pack("!HHIH", 12, 1, 120, len(target_name)) + target_name
    host_name = _encode_dns_name("hub.local")
    a_rdata = socket.inet_aton("192.168.1.42")
    a_rr = host_name + struct.pack("!HHIH", 1, 1, 120, 4) + a_rdata

    recs = parse_mdns_response(header + ptr_rr + a_rr)
    assert len(recs) == 2
    assert recs[0]["name"] == "hub._syrus._tcp.local"
    assert recs[0]["trust"] == "untrusted"
    assert recs[1]["ip"] == "192.168.1.42"
    assert recs[1]["agentless"] is True


def test_mdns_malformed_packets_do_not_crash():
    assert parse_mdns_response(b"") == []
    assert parse_mdns_response(b"\x00" * 5) == []
    # Truncated compression pointer
    assert parse_mdns_response(struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\xc0") == []
    # Self-referencing compression loop
    assert parse_mdns_response(struct.pack("!HHHHHH", 0, 0, 0, 1, 0, 0) + b"\xc0\x0c") == []


def test_network_discover_endpoint_auth_and_trust(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "srv"
    init_data_dir(data_dir, extra_hosts=["localhost"], port=9443)
    admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}

    import syrus.server.app as app_mod

    monkeypatch.setattr(
        app_mod,
        "discover_lan",
        lambda include_mdns=False: {
            "trust": "untrusted",
            "agentless": True,
            "arp": [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01",
                     "source": "arp", "trust": "untrusted", "agentless": True}],
            "mdns": [],
            "count": 1,
        },
    )

    app = create_app(data_dir, planner=_NoopPlanner())
    with TestClient(app) as client:
        assert client.get("/v1/network/discover").status_code == 401
        resp = client.get("/v1/network/discover", headers=admin)
        assert resp.status_code == 200
        data = resp.json()
        assert data["trust"] == "untrusted"
        assert data["agentless"] is True
        assert data["count"] == 1
