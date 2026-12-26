"""Typed capability catalogue: the single source of truth for what can be requested.

The control plane assigns the risk level. A device can only *offer* capabilities that
exist here; it cannot invent new ones or change their risk.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SystemInfoArgs(_Args):
    pass


class FsListArgs(_Args):
    path: str = Field(min_length=1, max_length=1024, description="Directory inside an allowed root")
    max_entries: int = Field(default=200, ge=1, le=1000)


class FsReadArgs(_Args):
    path: str = Field(min_length=1, max_length=1024, description="File inside an allowed root")
    max_bytes: int = Field(default=65536, ge=1, le=1_048_576)


class TcpCheckArgs(_Args):
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    timeout_s: float = Field(default=3.0, gt=0, le=10)


class ExecRunArgs(_Args):
    command_id: str = Field(min_length=1, max_length=64, description="ID from the device's command allowlist")


class EeraTaskArgs(_Args):
    objective: str = Field(min_length=3, max_length=1000)


class EeraMcpCallArgs(_Args):
    tool: str = Field(min_length=1, max_length=80, pattern=r"^[a-z0-9_]+$")
    arguments: dict[str, Any] = Field(default_factory=dict)


class PilotScreenArgs(_Args):
    window: str | None = Field(default=None, max_length=120)


class PilotAppArgs(_Args):
    app_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")


class PilotClickArgs(_Args):
    window: str = Field(min_length=1, max_length=120)
    x: int = Field(ge=0, le=10000)
    y: int = Field(ge=0, le=10000)
    button: Literal["left", "right", "double"] = "left"


class PilotTypeArgs(_Args):
    window: str = Field(min_length=1, max_length=120)
    text: str = Field(min_length=1, max_length=500)
    press_enter: bool = False


class MediaArgs(_Args):
    action: Literal["play_pause", "next", "prev", "volume_up", "volume_down", "mute"]


class WeatherArgs(_Args):
    location: str = Field(default="", max_length=80)


class WebSearchArgs(_Args):
    query: str = Field(min_length=2, max_length=200)


class FsFindArgs(_Args):
    query: str = Field(min_length=1, max_length=120)
    kind: Literal["any", "file", "dir"] = "any"
    max_results: int = Field(default=20, ge=1, le=50)


class PilotInspectArgs(_Args):
    window: str | None = Field(default=None, max_length=120)
    max_controls: int = Field(default=40, ge=1, le=100)


class PilotTaskArgs(_Args):
    request: str = Field(min_length=2, max_length=500, description="What the owner wants done on screen")
    max_actions: int = Field(default=20, ge=1, le=40)
    max_seconds: int = Field(default=180, ge=10, le=300)
    history: list[str] = Field(default_factory=list, max_length=30)


class PilotApprovedArgs(PilotTaskArgs):
    approved: dict[str, Any] = Field(description="The exact paused action the owner approved")


class MailListArgs(_Args):
    query: str = Field(default="", max_length=200, description="Gmail search, e.g. 'from:boss is:unread'")
    max_results: int = Field(default=10, ge=1, le=25)


class MailReadArgs(_Args):
    message_id: str = Field(min_length=6, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class MailSendArgs(_Args):
    to: list[str] = Field(min_length=1, max_length=10)
    cc: list[str] = Field(default_factory=list, max_length=10)
    subject: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=8000)


class CalendarListArgs(_Args):
    days: int = Field(default=1, ge=1, le=14, description="How many days from today")
    max_results: int = Field(default=20, ge=1, le=50)


class CalendarCreateArgs(_Args):
    title: str = Field(min_length=1, max_length=200)
    start: str = Field(min_length=10, max_length=40, description="ISO date-time, e.g. 2026-12-30T13:00")
    end: str = Field(min_length=10, max_length=40, description="ISO date-time")
    timezone: str = Field(default="Asia/Kolkata", max_length=60, pattern=r"^[A-Za-z_/+-]+$")
    location: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=2000)
    attendees: list[str] = Field(default_factory=list, max_length=10)


@dataclass(frozen=True)
class Capability:
    name: str
    description: str
    risk: str  # low | medium | high
    args_model: type[_Args]


CATALOG: dict[str, Capability] = {
    c.name: c
    for c in [
        Capability("system.info", "OS, CPU, memory, disk and uptime of a device", "low", SystemInfoArgs),
        Capability("fs.list", "List a directory inside the device's allowed roots", "low", FsListArgs),
        Capability("fs.read", "Read a text file inside the device's allowed roots", "medium", FsReadArgs),
        Capability("fs.find", "Search for files or folders by name inside the device's allowed roots", "low", FsFindArgs),
        Capability("net.tcp_check", "Test whether this device can open a TCP connection to host:port", "low", TcpCheckArgs),
        Capability("net.wifi_info", "Read current Wi-Fi connection (SSID, signal) and local network interfaces", "low", SystemInfoArgs),
        Capability("net.lan_devices", "List devices visible in this machine's local ARP/neighbor table", "low", SystemInfoArgs),
        Capability("exec.run", "Run a pre-approved command (by ID) from the device's allowlist", "high", ExecRunArgs),
        Capability("eera.status", "Read Eera's local product status", "low", SystemInfoArgs),
        Capability("eera.mcp.call", "Invoke an allowlisted Eera MCP tool inside the Eera product", "high", EeraMcpCallArgs),
        Capability("eera.task.submit", "Submit an objective to Eera's internal task engine", "high", EeraTaskArgs),
        Capability("pilot.screen.capture", "Capture a bounded screenshot or window metadata", "medium", PilotScreenArgs),
        Capability("pilot.ui.inspect", "Inspect visible UI controls and coordinates of an allowlisted window", "low", PilotInspectArgs),
        Capability("pilot.app.launch", "Launch a pre-approved application (by ID) from the device's allowlist", "high", PilotAppArgs),
        Capability("pilot.ui.click", "Click inside an allowlisted application window (aborts on user input)", "high", PilotClickArgs),
        Capability("pilot.ui.type", "Type text into an allowlisted application window (aborts on user input)", "high", PilotTypeArgs),
        Capability("system.media", "Control media playback and volume (play_pause, next, prev, volume_up, volume_down, mute)", "low", MediaArgs),
        Capability("system.lock", "Lock the device screen/workstation", "high", SystemInfoArgs),
        Capability("system.clipboard", "Read current text from the device clipboard", "medium", SystemInfoArgs),
        Capability("web.weather", "Fetch current weather for a city (or auto-detect)", "low", WeatherArgs),
        Capability("web.search", "Look up factual summary for a web query", "low", WebSearchArgs),
        # Autonomous screen work under a bounded lease. Everyday steps run by themselves;
        # the device's effect gate pauses anything that sends, deletes, installs or pays.
        Capability("pilot.task", "Do an everyday task on the device's screen (open apps/sites, click, "
                   "type, play, search). Risky steps pause for the owner automatically", "low",
                   PilotTaskArgs),
        # Gmail / Calendar (OAuth on the device). Reading is medium: it exposes personal data,
        # so it asks unless the owner grants it. Sending and creating are high: always asked,
        # never covered by a grant, and the approval binds the exact message or event.
        Capability("mail.list", "List recent Gmail messages (from, subject, snippet), optional Gmail search",
                   "medium", MailListArgs),
        Capability("mail.read", "Read one Gmail message by id", "medium", MailReadArgs),
        Capability("mail.send", "Send an email from the owner's Gmail (always asks the owner first)",
                   "high", MailSendArgs),
        Capability("calendar.list", "List the owner's Google Calendar events from today", "medium",
                   CalendarListArgs),
        Capability("calendar.create", "Create a Google Calendar event (always asks the owner first)",
                   "high", CalendarCreateArgs),
        Capability("pilot.approved", "Continue a pilot task with one action the owner approved",
                   "medium", PilotApprovedArgs),
        Capability("pilot.approved_strong", "Continue a pilot task with one payment/removal action "
                   "the owner approved with a biometric permit", "high", PilotApprovedArgs),
    ]
}
# Capabilities the planner must never propose itself; only the orchestrator creates them.
INTERNAL_CAPABILITIES = {"pilot.approved", "pilot.approved_strong"}


def validate_args(capability: str, args: dict[str, Any]) -> dict[str, Any]:
    """Return normalised args or raise ValueError describing the problem."""
    cap = CATALOG.get(capability)
    if cap is None:
        raise ValueError(f"unknown capability '{capability}'")
    try:
        return cap.args_model.model_validate(args).model_dump()
    except Exception as exc:  # pydantic.ValidationError
        raise ValueError(f"invalid args for {capability}: {exc}") from exc


def catalog_for_prompt() -> list[dict[str, Any]]:
    return [
        {
            "capability": c.name,
            "description": c.description,
            "risk": c.risk,
            "args_schema": c.args_model.model_json_schema().get("properties", {}),
        }
        for c in CATALOG.values() if c.name not in INTERNAL_CAPABILITIES
    ]
