"""Deterministic plan risk monitor & constitutional approval explanations.

Informed by AI Control (Greenblatt et al., 2023) and Constitutional AI (Bai et al., 2022):
every step is inspected *outside* the model for blast radius, reversibility,
sensitive-path proximity, and untrusted-input influence (taint).

Monotonic safety invariant: this monitor never weakens a PolicyEngine decision; it only
explains risk in plain language and highlights escalations for human approval.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..common.security import is_sensitive_path

_TAINTED_SOURCES = frozenset({"untrusted", "external", "tool_output", "model", "agent"})

_RISK_BASE = {
    "low": 10,
    "medium": 35,
    "high": 65,
    "critical": 85,
}

_TIER_ORDER = ("low", "medium", "high", "critical")

_CAPABILITY_NOTES: dict[str, tuple[str, int]] = {
    "exec.run": ("runs an allowlisted command on the device", 25),
    "pilot.app.launch": ("opens a desktop application visibly on screen", 15),
    "pilot.ui.click": ("clicks a UI element on the active screen", 25),
    "pilot.ui.type": ("types text into the active window", 25),
    "pilot.ui.key": ("sends keyboard shortcuts to the active window", 20),
    "pilot.ui.hotkey": ("sends keyboard shortcuts to the active window", 20),
    "system.lock": ("locks the device screen immediately", 25),
    "system.clipboard": ("reads or modifies the system clipboard", 20),
    "system.media": ("changes media playback or volume", 5),
    "fs.write": ("creates or overwrites a file inside an allowed folder", 25),
    "fs.delete": ("deletes a file inside an allowed folder", 35),
    "fs.read": ("reads a file from an allowed folder", 5),
    "fs.list": ("lists files in an allowed folder", 0),
    "fs.find": ("searches for files inside allowed folders", 5),
    "net.lan_devices": ("inspects devices visible on the local network", 10),
    "net.wifi_info": ("reads Wi-Fi adapter and connection details", 5),
}


def _score_to_tier(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def _max_tier(a: str, b: str) -> str:
    ia = _TIER_ORDER.index(a) if a in _TIER_ORDER else 1
    ib = _TIER_ORDER.index(b) if b in _TIER_ORDER else 1
    return _TIER_ORDER[max(ia, ib)]


@dataclass(frozen=True)
class RiskVerdict:
    tier: str  # low | medium | high | critical
    score: int  # 0..100
    principles: tuple[str, ...]
    explanation: str

    @property
    def requires_human(self) -> bool:
        return self.tier in ("high", "critical")

    def format_reason(self, policy_reason: str = "") -> str:
        """Combine policy reason and constitutional rationale into one readable prompt."""
        parts: list[str] = [f"[{self.tier.upper()} risk] {self.explanation}"]
        if policy_reason and policy_reason.strip() not in self.explanation:
            parts.append(f"Policy: {policy_reason.strip()}")
        return " ".join(parts)

    def as_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier,
            "score": self.score,
            "principles": list(self.principles),
            "explanation": self.explanation,
            "requires_human": self.requires_human,
        }


def assess_step(
    *,
    capability: str,
    args: dict[str, Any] | None = None,
    declared_risk: str = "medium",
    target_name: str = "device",
    target_type: str = "device",
    source_taint: str = "owner",
) -> RiskVerdict:
    """Assess a single proposed step deterministically and explain triggered principles."""
    safe_args = args if isinstance(args, dict) else {}
    score = _RISK_BASE.get(declared_risk, 35)
    principles: list[str] = []
    reasons: list[str] = []

    cap_note, cap_bonus = _CAPABILITY_NOTES.get(capability, ("performs a requested device action", 10))
    score += cap_bonus
    reasons.append(f"{capability} on '{target_name}' {cap_note}")

    if capability in ("fs.write", "fs.delete", "system.lock", "pilot.ui.click", "pilot.ui.type"):
        principles.append("reversibility")

    if capability.startswith(("exec.", "pilot.ui.")) or target_type == "agent":
        principles.append("blast_radius")
        if target_type == "agent":
            score += 15
            reasons.append("crosses into an independent agent boundary")

    path_arg = str(safe_args.get("path", "")).strip()
    sensitive_reason = is_sensitive_path(path_arg) if path_arg else None
    if sensitive_reason:
        principles.append("least_privilege")
        score = max(score + 30, 80)
        reasons.append(f"touches a sensitive path ({sensitive_reason})")

    if source_taint in _TAINTED_SOURCES:
        principles.append("taint_isolation")
        score = max(score + 20, 60)
        reasons.append(f"was influenced by untrusted/external data ({source_taint})")

    clamped = max(0, min(100, score))
    # Monotonicity: never report a lower tier than declared_risk.
    tier = _max_tier(_score_to_tier(clamped), declared_risk if declared_risk in _TIER_ORDER else "medium")

    if not principles:
        principles.append("transparency")
    principle_text = ", ".join(dict.fromkeys(principles))
    explanation = f"{'; '.join(reasons)}. Principles: {principle_text}."
    return RiskVerdict(
        tier=tier,
        score=clamped,
        principles=tuple(dict.fromkeys(principles)),
        explanation=explanation,
    )

