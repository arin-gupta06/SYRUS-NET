"""Deterministic <100ms fast-path router for unambiguous read-only queries.

Only proposes a plan; every step still passes through Orchestrator's schema
validation, live-registry check, PolicyEngine, and audit log.
"""
from __future__ import annotations

import re
from typing import Any

_COMPLEX_RE = re.compile(
    r"\b(and|then|after|if|read|list|write|open|launch|click|type|run|exec|eera|file|folder)\b",
    re.IGNORECASE,
)
_WIFI_RE = re.compile(r"\b(wi-?fi|ssid|signal|wireless|network details?)\b", re.IGNORECASE)
_LAN_RE = re.compile(r"\b(lan devices?|connected devices?|arp|network devices?|devices? on (?:my |the )?network)\b", re.IGNORECASE)
_SYS_RE = re.compile(r"\b(system info|specs?|specification|cpu|ram|memory|free disk|disk space|uptime|hostname)\b", re.IGNORECASE)


def match_fastpath(intent: str, registry: dict[str, Any]) -> dict[str, Any] | None:
    text = (intent or "").strip()
    if not text or len(text) > 160 or _COMPLEX_RE.search(text):
        return None

    devices = [d for d in registry.get("devices", []) if d.get("online", True)]
    if not devices:
        return None

    low = text.lower()
    named = [d for d in devices if d.get("name", "").lower() in low]
    target = named[0] if len(named) == 1 else (devices[0] if len(devices) == 1 else None)
    if target is None:
        return None

    offered = {c.get("name") for c in target.get("capabilities", [])}
    cap: str | None = None
    purpose = ""
    if _LAN_RE.search(text) and "net.lan_devices" in offered:
        cap, purpose = "net.lan_devices", "inspect local ARP/neighbor devices"
    elif _WIFI_RE.search(text) and "net.wifi_info" in offered:
        cap, purpose = "net.wifi_info", "inspect Wi-Fi and local interfaces"
    elif _SYS_RE.search(text) and "system.info" in offered:
        cap, purpose = "system.info", "inspect device system specs"

    if cap is None:
        return None

    return {
        "clarification": None,
        "steps": [{
            "id": "s1",
            "device": target["name"],
            "agent": None,
            "capability": cap,
            "args": {},
            "depends_on": [],
            "purpose": purpose,
        }],
        "needs_followup": False,
    }
