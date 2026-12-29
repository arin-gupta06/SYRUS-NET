"""Read-only Bluetooth/BLE discovery, proximity presence, and watch-relay envelopes.

Security invariants (see ``docs/THREAT_MODEL.md``, T8):
- Discovered Bluetooth/BLE devices are always marked ``trust: "untrusted"`` and
  ``agentless: True``. They are never auto-enrolled and never gain Ed25519 identity.
- Proximity presence is a *soft signal only* (awareness/context), never an
  authorization factor that replaces tokens, signatures, or human approvals.
- Relay alerts are redacted and strictly size-capped before leaving the control plane
  so secrets never appear on a watch or wearable screen.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from .redaction import redact_text

_MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
_BTCTL_LINE_RE = re.compile(r"^Device\s+([0-9a-fA-F:]{17})\s*(.*)$")
_DEFAULT_ALERT_MAX_BYTES = 240


def normalize_bt_address(raw: str) -> str | None:
    """Validate and normalize a Bluetooth MAC address to lowercase colon form."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not _MAC_RE.match(cleaned):
        return None
    return cleaned.lower().replace("-", ":")


def parse_windows_pnp_bluetooth(raw_json: str) -> list[dict[str, Any]]:
    """Parse JSON emitted by Windows ``Get-PnpDevice -Class Bluetooth``."""
    text = raw_json.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return []
    items = parsed if isinstance(parsed, list) else [parsed]
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("FriendlyName") or item.get("Name") or "").strip()[:120]
        instance_id = str(item.get("InstanceId") or "").strip()
        status = str(item.get("Status") or "").strip().upper()
        if not name:
            continue
        # Extract MAC from instance ID when present (e.g. DEV_AABBCCDDEEFF)
        mac_match = re.search(r"DEV_([0-9A-Fa-f]{12})", instance_id)
        addr: str | None = None
        if mac_match:
            h = mac_match.group(1).lower()
            addr = ":".join(h[i:i + 2] for i in range(0, 12, 2))
        key = addr or instance_id or name
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "address": addr,
            "name": name,
            "transport": "ble" if "BTHLE" in instance_id.upper() else "classic",
            "connected": status == "OK",
            "paired": True,
            "rssi": None,
            "source": "os_bluetooth",
            "trust": "untrusted",
            "agentless": True,
        })
    return out


def parse_bluetoothctl_devices(text: str) -> list[dict[str, Any]]:
    """Parse Linux ``bluetoothctl devices`` output into untrusted device records."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        m = _BTCTL_LINE_RE.match(line.strip())
        if not m:
            continue
        addr = normalize_bt_address(m.group(1))
        if not addr or addr in seen:
            continue
        seen.add(addr)
        out.append({
            "address": addr,
            "name": m.group(2).strip()[:120] or addr,
            "transport": "classic",
            "connected": None,
            "paired": True,
            "rssi": None,
            "source": "bluetoothctl",
            "trust": "untrusted",
            "agentless": True,
        })
    return out


def discover_paired_bluetooth(timeout_s: float = 5.0) -> list[dict[str, Any]]:
    """Inspect OS-paired Bluetooth devices using fixed, shell-free commands."""
    if sys.platform == "win32":
        script = (
            "Get-PnpDevice -Class Bluetooth -ErrorAction SilentlyContinue | "
            "Select-Object FriendlyName,InstanceId,Status | ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", script],
                capture_output=True, text=True, timeout=timeout_s, check=False,
            )
        except Exception:
            return []
        if res.returncode != 0:
            return []
        return parse_windows_pnp_bluetooth(res.stdout or "")

    try:
        res = subprocess.run(
            ["bluetoothctl", "devices"],
            capture_output=True, text=True, timeout=timeout_s, check=False,
        )
    except Exception:
        return []
    if res.returncode != 0:
        return []
    return parse_bluetoothctl_devices(res.stdout or "")


def bleak_available() -> bool:
    """Return True when the optional ``bleak`` BLE library is installed."""
    try:
        import bleak  # noqa: F401
        return True
    except ImportError:
        return False


async def discover_ble(
    timeout_s: float = 4.0,
    *,
    scanner: Any | None = None,
) -> dict[str, Any]:
    """Perform a passive, read-only BLE advertisement scan when ``bleak`` is installed.

    ``scanner`` can be injected for tests (must implement ``async discover(timeout=..., return_adv=True)``).
    """
    active_scanner = scanner
    if active_scanner is None:
        try:
            from bleak import BleakScanner  # type: ignore[import-not-found]
            active_scanner = BleakScanner
        except ImportError:
            return {"available": False, "devices": [], "reason": "optional 'bleak' package not installed"}

    try:
        found = await active_scanner.discover(timeout=timeout_s, return_adv=True)
    except Exception as exc:
        return {"available": True, "devices": [], "reason": f"BLE scan failed: {type(exc).__name__}"}

    devices: list[dict[str, Any]] = []
    items = found.values() if isinstance(found, dict) else found
    for entry in items:
        if isinstance(entry, tuple) and len(entry) == 2:
            dev, adv = entry
            rssi = getattr(adv, "rssi", None)
            adv_name = getattr(adv, "local_name", None)
        else:
            dev = entry
            rssi = getattr(dev, "rssi", None)
            adv_name = None
        raw_addr = str(getattr(dev, "address", "") or "")
        addr = normalize_bt_address(raw_addr) or raw_addr.strip()[:64] or None
        name = str(getattr(dev, "name", None) or adv_name or addr or "unknown").strip()[:120]
        devices.append({
            "address": addr,
            "name": name,
            "transport": "ble",
            "connected": False,
            "paired": None,
            "rssi": int(rssi) if isinstance(rssi, (int, float)) else None,
            "source": "bleak",
            "trust": "untrusted",
            "agentless": True,
        })
    return {"available": True, "devices": devices, "reason": None}


async def discover_bluetooth(
    *,
    include_ble: bool = False,
    timeout_s: float = 4.0,
    scanner: Any | None = None,
) -> dict[str, Any]:
    """Return a unified read-only snapshot of paired OS Bluetooth devices and optional BLE scan."""
    paired = discover_paired_bluetooth(timeout_s=max(timeout_s, 1.0))
    if include_ble:
        ble_result = await discover_ble(timeout_s=timeout_s, scanner=scanner)
    else:
        ble_result = {"available": bleak_available(), "devices": [], "reason": None}
    return {
        "trust": "untrusted",
        "agentless": True,
        "paired": paired,
        "ble": ble_result["devices"],
        "ble_available": bool(ble_result["available"]),
        "ble_reason": ble_result["reason"],
        "count": len(paired) + len(ble_result["devices"]),
    }


class PresenceMonitor:
    """Tracks soft proximity state for explicitly watched Bluetooth beacon addresses.

    Proximity is strictly advisory (``signal_only: True``) and never grants authority.
    """

    def __init__(
        self,
        *,
        rssi_threshold: int = -75,
        ttl_s: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.rssi_threshold = rssi_threshold
        self.ttl_s = max(1.0, ttl_s)
        self._clock = clock
        self._lock = threading.Lock()
        self._watched: dict[str, str] = {}  # normalized_mac -> label
        self._seen: dict[str, dict[str, Any]] = {}

    def watch(self, address: str, label: str = "owner-device") -> str:
        norm = normalize_bt_address(address)
        if not norm:
            raise ValueError(f"invalid Bluetooth MAC address: {address!r}")
        safe_label = str(label).strip()[:64] or "owner-device"
        with self._lock:
            self._watched[norm] = safe_label
        return norm

    def unwatch(self, address: str) -> bool:
        norm = normalize_bt_address(address)
        if not norm:
            return False
        with self._lock:
            removed = self._watched.pop(norm, None) is not None
            self._seen.pop(norm, None)
            return removed

    def ingest(self, devices: list[dict[str, Any]]) -> list[str]:
        """Update presence from a discovery snapshot. Returns newly updated watched addresses."""
        now = self._clock()
        updated: list[str] = []
        with self._lock:
            for dev in devices:
                addr = normalize_bt_address(str(dev.get("address") or ""))
                if not addr or addr not in self._watched:
                    continue
                rssi = dev.get("rssi")
                connected = bool(dev.get("connected"))
                near = connected or (isinstance(rssi, (int, float)) and rssi >= self.rssi_threshold)
                if rssi is None and not connected:
                    near = False
                self._seen[addr] = {
                    "last_seen": now,
                    "rssi": int(rssi) if isinstance(rssi, (int, float)) else None,
                    "connected": connected,
                    "near": near,
                }
                updated.append(addr)
        return updated

    def status(self) -> dict[str, Any]:
        now = self._clock()
        items: list[dict[str, Any]] = []
        any_present = False
        with self._lock:
            for addr, label in sorted(self._watched.items()):
                rec = self._seen.get(addr)
                if rec is None:
                    state = "unknown"
                    age_s: float | None = None
                    rssi = None
                else:
                    age_s = max(0.0, now - rec["last_seen"])
                    rssi = rec["rssi"]
                    if age_s <= self.ttl_s and rec["near"]:
                        state = "present"
                        any_present = True
                    else:
                        state = "away"
                items.append({
                    "address": addr,
                    "label": label,
                    "state": state,
                    "rssi": rssi,
                    "age_s": round(age_s, 1) if age_s is not None else None,
                })
        return {
            "signal_only": True,
            "any_present": any_present,
            "rssi_threshold": self.rssi_threshold,
            "ttl_s": self.ttl_s,
            "devices": items,
        }


def build_relay_alert(
    title: str,
    message: str,
    *,
    severity: str = "info",
    approval_id: str | None = None,
    max_bytes: int = _DEFAULT_ALERT_MAX_BYTES,
) -> dict[str, Any]:
    """Build a redacted, size-capped notification payload safe for watch/BLE relay."""
    safe_title = redact_text(str(title).strip())[:48]
    safe_msg = redact_text(str(message).strip())
    sev = severity if severity in ("info", "warning", "high", "critical") else "info"
    # Reserve headroom for envelope keys and JSON punctuation.
    budget = max(24, max_bytes - 96)
    encoded = safe_msg.encode("utf-8")
    if len(encoded) > budget:
        truncated = encoded[:budget - 3].decode("utf-8", errors="ignore").rstrip()
        safe_msg = truncated + "..."
    payload: dict[str, Any] = {
        "kind": "syrus_relay_alert",
        "severity": sev,
        "title": safe_title,
        "message": safe_msg,
        "requires_hub_confirm": sev in ("high", "critical"),
    }
    if approval_id:
        payload["approval_id"] = str(approval_id)[:40]
    return payload
