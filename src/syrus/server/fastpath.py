"""Deterministic <100ms fast-path router for unambiguous read-only queries.

Only proposes a plan; every step still passes through Orchestrator's schema
validation, live-registry check, PolicyEngine, and audit log.
"""
from __future__ import annotations

import re
from typing import Any

_COMPLEX_RE = re.compile(
    r"\b(then|after|if|read(?!\s+clipboard)|write|click|type|run|exec|eera|file(?!\s+explorer))\b",
    re.IGNORECASE,
)
_APP_RE = re.compile(r"^\s*(?:please\s+)?(?:open|launch|start)\s+(?:the\s+)?([a-z0-9_. -]+?)\s*$", re.IGNORECASE)
_APP_ALIASES = {
    "file explorer": "explorer",
    "files": "explorer",
    "calc": "calculator",
    "browser": "edge",
    "microsoft edge": "edge",
    "google chrome": "chrome",
}
_WIFI_RE = re.compile(r"\b(wi-?fi|ssid|signal|wireless|network details?)\b", re.IGNORECASE)
_LAN_RE = re.compile(r"\b(lan devices?|connected devices?|arp|network devices?|devices? on (?:my |the )?network)\b", re.IGNORECASE)
_SYS_RE = re.compile(r"\b(system info|specs?|specification|cpu|ram|memory|free disk|disk space|uptime|hostname)\b", re.IGNORECASE)
_WEATHER_RE = re.compile(r"^\s*(?:what(?:'s| is) the )?weather(?:\s+(?:in|at|for)\s+([a-zA-Z0-9 ,.-]+))?\s*\??\s*$", re.IGNORECASE)
_SEARCH_RE = re.compile(r"^\s*(?:search|look up|google|who is|what is)\s+(.+?)\s*\??\s*$", re.IGNORECASE)
_LOCK_RE = re.compile(r"\b(lock (?:my )?(?:pc|computer|laptop|screen|workstation))\b", re.IGNORECASE)
_CLIP_RE = re.compile(r"\b(clipboard|what(?:'s| is) copied)\b", re.IGNORECASE)
_FIND_RE = re.compile(
    r"(?:find|search(?:\s+for)?)\s+(?:the\s+)?['\"]?([a-zA-Z0-9_.-]+)['\"]?\s+(?:folder|directory|file)\b",
    re.IGNORECASE,
)


# "Pilot: ..." always means screen work. Otherwise an imperative screen request:
# "open youtube and play lofi", "play X on spotify", "type hello in notepad", "go to github.com".
_PILOT_PREFIX = re.compile(r"^\s*(?:hey\s+syrus[,\s]+)?pilot(?:\s+mode)?\s*[:,]?\s+(.+)$", re.IGNORECASE)
_SCREEN_TASK_RE = re.compile(
    r"^\s*(?:please\s+|can you\s+|could you\s+)?"
    r"(?:open|launch|start|play|click|type|write|go to|navigate to|scroll|"
    r"search\s+(?:on\s+)?(?:youtube|google|amazon|spotify|github|wikipedia)\b)\b",
    re.IGNORECASE)
_MEDIA_ONLY_RE = re.compile(r"^\s*(?:play|pause|resume)\s+(?:the\s+)?(?:music|media|song|track)\s*$", re.I)


def _pick_target(text: str, registry: dict[str, Any]) -> dict[str, Any] | None:
    devices = [d for d in registry.get("devices", []) if d.get("online", True)]
    low = text.lower()
    named = [d for d in devices if d.get("name", "").lower() in low]
    return named[0] if len(named) == 1 else (devices[0] if len(devices) == 1 else None)


def _pilot_plan(text: str, registry: dict[str, Any]) -> dict[str, Any] | None:
    m = _PILOT_PREFIX.match(text)
    request = m.group(1).strip() if m else text
    if not m and (not _SCREEN_TASK_RE.match(text) or _MEDIA_ONLY_RE.match(text)):
        return None
    target = _pick_target(text, registry)
    if target is None or "pilot.task" not in {c.get("name") for c in target.get("capabilities", [])}:
        return None
    return {"clarification": None, "needs_followup": False, "steps": [{
        "id": "s1", "device": target["name"], "agent": None, "capability": "pilot.task",
        "args": {"request": request[:500]}, "depends_on": [], "purpose": "do it on screen"}]}


def match_fastpath(intent: str, registry: dict[str, Any]) -> dict[str, Any] | None:
    text = (intent or "").strip()
    if not text or len(text) > 500:
        return None
    pilot = _pilot_plan(text, registry)
    if pilot is not None:
        return pilot
    if len(text) > 160 or _COMPLEX_RE.search(text):
        return None

    target = _pick_target(text, registry)
    if target is None:
        return None

    offered = {c.get("name"): c.get("meta", {}) for c in target.get("capabilities", [])}
    cap: str | None = None
    args: dict[str, Any] = {}
    purpose = ""
    m_app = _APP_RE.match(text)
    if m_app and "pilot.app.launch" in offered:
        raw_app = " ".join(m_app.group(1).lower().split())
        app_id = _APP_ALIASES.get(raw_app, raw_app)
        apps = [a.lower() for a in offered["pilot.app.launch"].get("apps", [])]
        if app_id in apps:
            cap, args, purpose = "pilot.app.launch", {"app_id": app_id}, f"launch {app_id}"
    elif _LOCK_RE.search(text) and "system.lock" in offered:
        cap, purpose = "system.lock", "lock the workstation"
    elif _CLIP_RE.search(text) and "system.clipboard" in offered:
        cap, purpose = "system.clipboard", "read clipboard text"
    elif re.search(r"\b(pause|play|resume)\s+(?:the\s+)?(?:music|media|song|track)\b", text, re.I) and "system.media" in offered:
        cap, args, purpose = "system.media", {"action": "play_pause"}, "toggle media playback"
    elif re.search(r"\bnext\s+(?:song|track)\b", text, re.I) and "system.media" in offered:
        cap, args, purpose = "system.media", {"action": "next"}, "next media track"
    elif re.search(r"\bprev(?:ious)?\s+(?:song|track)\b", text, re.I) and "system.media" in offered:
        cap, args, purpose = "system.media", {"action": "prev"}, "previous media track"
    elif re.search(r"\b(?:volume\s+up|louder|increase volume)\b", text, re.I) and "system.media" in offered:
        cap, args, purpose = "system.media", {"action": "volume_up"}, "increase volume"
    elif re.search(r"\b(?:volume\s+down|quieter|lower volume|decrease volume)\b", text, re.I) and "system.media" in offered:
        cap, args, purpose = "system.media", {"action": "volume_down"}, "decrease volume"
    elif re.search(r"\bmute\b", text, re.I) and "system.media" in offered:
        cap, args, purpose = "system.media", {"action": "mute"}, "mute audio"
    elif (m_f := _FIND_RE.search(text)) and "fs.find" in offered:
        q = m_f.group(1).strip()
        kind = "dir" if re.search(r"\b(folder|directory)\b", text, re.I) else "file"
        cap, args, purpose = "fs.find", {"query": q, "kind": kind}, f"find {kind} matching {q}"
    elif (m_w := _WEATHER_RE.match(text)) and "web.weather" in offered:
        loc = (m_w.group(1) or "").strip()
        cap, args, purpose = "web.weather", {"location": loc}, f"check weather{f' in {loc}' if loc else ''}"
    elif _LAN_RE.search(text) and "net.lan_devices" in offered:
        cap, purpose = "net.lan_devices", "inspect local ARP/neighbor devices"
    elif _WIFI_RE.search(text) and "net.wifi_info" in offered:
        cap, purpose = "net.wifi_info", "inspect Wi-Fi and local interfaces"
    elif _SYS_RE.search(text) and "system.info" in offered:
        cap, purpose = "system.info", "inspect device system specs"
    elif (m_s := _SEARCH_RE.match(text)) and "web.search" in offered:
        q = m_s.group(1).strip()
        if len(q) >= 2:
            cap, args, purpose = "web.search", {"query": q}, f"search web for {q}"

    if cap is None:
        return None

    return {
        "clarification": None,
        "steps": [{
            "id": "s1",
            "device": target["name"],
            "agent": None,
            "capability": cap,
            "args": args,
            "depends_on": [],
            "purpose": purpose,
        }],
        "needs_followup": False,
    }
