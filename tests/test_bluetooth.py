"""Tests for Bluetooth/BLE discovery, soft proximity PresenceMonitor, and watch relay alerts."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from syrus.common.bluetooth import (
    PresenceMonitor,
    build_relay_alert,
    discover_ble,
    normalize_bt_address,
    parse_bluetoothctl_devices,
    parse_windows_pnp_bluetooth,
)
from syrus.server.app import create_app
from syrus.server.setup import init_data_dir


class _FakeClock:
    def __init__(self, start: float = 0.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _NoopPlanner:
    async def plan(self, intent: str, devices: Any, feedback: str | None = None,
                   previous_plan: dict[str, Any] | None = None, **_: Any) -> dict[str, Any]:
        return {"clarification": "ok", "steps": [], "needs_followup": False}


def test_normalize_bt_address():
    assert normalize_bt_address("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert normalize_bt_address(" 11:22:33:44:55:66 ") == "11:22:33:44:55:66"
    assert normalize_bt_address("not-a-mac") is None
    assert normalize_bt_address("") is None


def test_parse_windows_and_linux_paired_devices():
    win_json = '''[
        {"FriendlyName": "Fire-Boltt Watch", "InstanceId": "BTHLE\\\\DEV_AABBCCDDEEFF\\\\7&1", "Status": "OK"},
        {"FriendlyName": "Desk Headset", "InstanceId": "BTHENUM\\\\DEV_112233445566\\\\8&2", "Status": "Unknown"}
    ]'''
    win = parse_windows_pnp_bluetooth(win_json)
    assert len(win) == 2
    assert win[0]["address"] == "aa:bb:cc:dd:ee:ff"
    assert win[0]["transport"] == "ble"
    assert win[0]["connected"] is True
    assert win[1]["transport"] == "classic"
    assert win[1]["connected"] is False
    assert all(d["trust"] == "untrusted" and d["agentless"] is True for d in win)

    lin_txt = """
    Device AA:BB:CC:DD:EE:FF Fire-Boltt Watch
    Device 11:22:33:44:55:66 Desk Headset
    """
    lin = parse_bluetoothctl_devices(lin_txt)
    assert [d["address"] for d in lin] == ["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]
    assert all(d["trust"] == "untrusted" and d["agentless"] is True for d in lin)


def test_discover_ble_with_fake_scanner():
    class _Dev:
        def __init__(self, address: str, name: str):
            self.address = address
            self.name = name

    class _Adv:
        def __init__(self, rssi: int, local_name: str):
            self.rssi = rssi
            self.local_name = local_name

    class _FakeScanner:
        @staticmethod
        async def discover(timeout: float = 4.0, return_adv: bool = True):
            return {"d1": (_Dev("AA:BB:CC:DD:EE:01", "Phone"), _Adv(-62, "Phone"))}

    res = asyncio.run(discover_ble(timeout_s=0.1, scanner=_FakeScanner))
    assert res["available"] is True
    assert len(res["devices"]) == 1
    d = res["devices"][0]
    assert d["address"] == "aa:bb:cc:dd:ee:01"
    assert d["rssi"] == -62
    assert d["trust"] == "untrusted"
    assert d["agentless"] is True


def test_presence_monitor_soft_signal_lifecycle():
    clock = _FakeClock()
    pm = PresenceMonitor(rssi_threshold=-75, ttl_s=30.0, clock=clock)
    with pytest.raises(ValueError):
        pm.watch("bad-mac")
    norm = pm.watch("AA-BB-CC-DD-EE-FF", label="watch")
    assert norm == "aa:bb:cc:dd:ee:ff"
    assert pm.status()["devices"][0]["state"] == "unknown"
    assert pm.status()["signal_only"] is True

    # Unwatched device ignored
    assert pm.ingest([{"address": "99:99:99:99:99:99", "rssi": -40}]) == []

    # Strong RSSI marks present
    assert pm.ingest([{"address": "aa:bb:cc:dd:ee:ff", "rssi": -60}]) == [norm]
    st = pm.status()
    assert st["any_present"] is True
    assert st["devices"][0]["state"] == "present"

    # Weak RSSI marks away
    pm.ingest([{"address": "aa:bb:cc:dd:ee:ff", "rssi": -92}])
    assert pm.status()["any_present"] is False
    assert pm.status()["devices"][0]["state"] == "away"

    # Present expires after TTL
    pm.ingest([{"address": "aa:bb:cc:dd:ee:ff", "rssi": -55}])
    assert pm.status()["any_present"] is True
    clock.advance(31.0)
    assert pm.status()["any_present"] is False
    assert pm.status()["devices"][0]["state"] == "away"

    assert pm.unwatch("aa:bb:cc:dd:ee:ff") is True
    assert pm.status()["devices"] == []


def test_relay_alert_redacts_secrets_and_caps_size():
    alert = build_relay_alert(
        "Approval Needed",
        "Use Bearer sk-1234567890abcdefghijklmnop " + ("x" * 400),
        severity="high",
        approval_id="apr_123",
    )
    assert alert["kind"] == "syrus_relay_alert"
    assert alert["requires_hub_confirm"] is True
    assert "sk-1234567890" not in alert["message"]
    assert "[REDACTED_SECRET]" in alert["message"]
    assert len(alert["message"].encode("utf-8")) <= 160
    assert alert["approval_id"] == "apr_123"


def test_bluetooth_endpoints_auth_and_presence(tmp_path: Path, monkeypatch):
    data_dir = tmp_path / "srv"
    init_data_dir(data_dir, extra_hosts=["localhost"], port=9443)
    admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}

    import syrus.server.app as app_mod

    async def fake_discover(include_ble: bool = False):
        return {
            "trust": "untrusted",
            "agentless": True,
            "paired": [{"address": "aa:bb:cc:dd:ee:ff", "name": "Watch", "connected": True,
                        "transport": "ble", "rssi": -58, "trust": "untrusted", "agentless": True}],
            "ble": [],
            "ble_available": False,
            "ble_reason": "optional 'bleak' package not installed",
            "count": 1,
        }

    monkeypatch.setattr(app_mod, "discover_bluetooth", fake_discover)

    app = create_app(data_dir, planner=_NoopPlanner())
    with TestClient(app) as client:
        assert client.get("/v1/bluetooth/discover").status_code == 401
        assert client.get("/v1/bluetooth/presence").status_code == 401

        bad = client.post("/v1/bluetooth/presence/watch", json={"address": "nope"}, headers=admin)
        assert bad.status_code == 400

        w = client.post(
            "/v1/bluetooth/presence/watch",
            json={"address": "AA-BB-CC-DD-EE-FF", "label": "Fire-Boltt"},
            headers=admin,
        )
        assert w.status_code == 200
        assert w.json()["watching"] == "aa:bb:cc:dd:ee:ff"

        disc = client.get("/v1/bluetooth/discover", headers=admin)
        assert disc.status_code == 200
        assert disc.json()["trust"] == "untrusted"
        assert disc.json()["agentless"] is True

        pres = client.get("/v1/bluetooth/presence", headers=admin).json()
        assert pres["signal_only"] is True
        assert pres["any_present"] is True
        assert pres["devices"][0]["state"] == "present"
