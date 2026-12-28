"""Challenge-bound voice permits and signed biometric permit verification.

Every voice permit is bound to a fresh server nonce, short expiry, and the pending
approval's canonical plan hash. Ambiguous, unrelated, replayed, or stale speech is
rejected. Raw audio is never stored; only the transcript and decision are audited.
"""
from __future__ import annotations

import re
import secrets
import threading
import time
import uuid
from typing import Any

from ..common import crypto
from .db import Database
from .orchestrator import Orchestrator

BIOMETRIC_PERMIT_PURPOSE = "syrus-biometric-permit"
MAX_CHALLENGE_TTL_S = 180
_DURATION_RE = re.compile(r"\ballow\s+for\s+(\d{1,4})\s*(seconds?|secs?|minutes?|mins?)\b")


class VoicePermitError(ValueError):
    pass


def approval_plan_hash(approval: dict[str, Any]) -> str:
    return crypto.sha256_hex(crypto.canonical({
        "approval_id": approval["id"],
        "task_id": approval["task_id"],
        "step_id": approval["step_id"],
        "device_id": approval["device_id"],
        "capability": approval["capability"],
        "args": approval["args"],
    }))


def format_approval_prompt(approval: dict[str, Any]) -> str:
    """Return a plain-language explanation and confirmation prompt for the owner."""
    cap = approval.get("capability", "")
    args = approval.get("args") or {}
    target = approval.get("device_id", "device")
    reason = approval.get("reason") or "owner approval required"
    if cap == "fs.read":
        detail = f"read file '{args.get('path', '')}'"
    elif cap == "fs.list":
        detail = f"list folder '{args.get('path', '')}'"
    elif cap == "exec.run":
        detail = f"run command '{args.get('command_id', '')}'"
    elif cap == "pilot.app.launch":
        detail = f"launch application '{args.get('app_id', '')}'"
    elif cap == "pilot.ui.click":
        detail = f"click inside '{args.get('window', '')}' at ({args.get('x', 0)}, {args.get('y', 0)})"
    elif cap == "pilot.ui.type":
        detail = f"type text into '{args.get('window', '')}'"
    elif cap == "pilot.screen.capture":
        detail = "capture a screenshot"
    elif cap == "system.lock":
        detail = "lock your workstation"
    elif cap == "system.clipboard":
        detail = "read your clipboard"
    elif cap == "mail.send":
        to = ", ".join(args.get("to") or [])
        cc = f" (cc {', '.join(args['cc'])})" if args.get("cc") else ""
        return (f"I'm about to send an email to {to}{cc}. Subject: {args.get('subject', '')}. "
                f"Message: {str(args.get('body', ''))[:1500]} Say allow to send it, or deny.")
    elif cap == "calendar.create":
        guests = args.get("attendees") or []
        who = f", inviting {', '.join(guests)}" if guests else ""
        where = f" at {args['location']}" if args.get("location") else ""
        return (f"I'm about to add \"{args.get('title', '')}\" to your calendar from "
                f"{args.get('start', '')} to {args.get('end', '')}{where}{who}. Say allow or deny.")
    elif cap in ("mail.list", "mail.read"):
        detail = "read your email" + (f" matching '{args.get('query')}'" if args.get("query") else "")
    elif cap == "calendar.list":
        detail = f"read your calendar for the next {args.get('days', 1)} day(s)"
    elif cap in ("pilot.approved", "pilot.approved_strong"):
        pending = args.get("approved") or {}
        prompt = str(pending.get("prompt") or f"do: {pending.get('label', 'a pilot action')}")
        extra = " This one also needs your fingerprint." if cap == "pilot.approved_strong" else ""
        return f"{prompt}{extra} Say allow or deny."
    elif cap == "pilot.task":
        detail = f"do this on screen: {str(args.get('request', ''))[:120]}"
    elif cap == "eera.task.submit":
        detail = f"submit objective '{str(args.get('objective', ''))[:80]}' to Eera"
    else:
        detail = f"execute {cap}"
    return f"Attention needed ({approval.get('risk', 'medium')} risk): {target} wants to {detail}. Reason: {reason}. Allow or deny?"


def parse_utterance(text: str) -> dict[str, Any]:
    """Parse a spoken command into a strict permit intent, rejecting ambiguity."""
    norm = " ".join((text or "").lower().strip().split())
    if not norm:
        raise VoicePermitError("empty transcript")

    has_allow = bool(re.search(r"\b(allow|approve)\b", norm))
    has_deny = bool(re.search(r"\b(deny|reject|decline|cancel|stop|no)\b", norm))
    has_explain = bool(re.search(r"\b(explain|what is this|why)\b", norm))

    if has_allow and has_deny:
        raise VoicePermitError("ambiguous utterance contains both allow and deny")
    if has_explain and not has_allow and not has_deny:
        return {"action": "explain", "duration_s": None}
    if has_deny and not has_allow:
        return {"action": "deny", "duration_s": None}

    m = _DURATION_RE.search(norm)
    if m:
        val = int(m.group(1))
        unit = m.group(2)
        secs = val * 60 if unit.startswith("m") else val
        if not 1 <= secs <= 3600:
            raise VoicePermitError("duration must be between 1 and 3600 seconds")
        return {"action": "allow_for_duration", "duration_s": secs}

    if re.search(r"\ballow\s+for\s+(this\s+)?task\b", norm):
        return {"action": "allow_for_task", "duration_s": None}
    if re.search(r"\b(allow|approve)\s+once\b", norm):
        return {"action": "allow_once", "duration_s": None}

    raise VoicePermitError("unrecognized or unrelated speech; say 'allow once', 'allow for task', 'allow for N minutes', 'deny', or 'explain'")


class VoicePermitService:
    def __init__(self, db: Database, orch: Orchestrator):
        self.db = db
        self.orch = orch
        self._lock = threading.RLock()
        self._challenges: dict[str, dict[str, Any]] = {}
        self._used_permit_nonces: set[str] = set()

    def issue_challenge(self, approval_id: str, ttl_s: int = 60) -> dict[str, Any]:
        if not 5 <= ttl_s <= MAX_CHALLENGE_TTL_S:
            raise VoicePermitError(f"ttl_s must be between 5 and {MAX_CHALLENGE_TTL_S}")
        approval = self.db.get_approval(approval_id)
        if approval is None or approval["status"] != "pending":
            raise VoicePermitError(f"no pending approval '{approval_id}'")
        now = time.time()
        ch = {
            "challenge_id": "vch_" + uuid.uuid4().hex[:12],
            "approval_id": approval_id,
            "plan_hash": approval_plan_hash(approval),
            "nonce": secrets.token_urlsafe(18),
            "issued_at": now,
            "expires_at": now + ttl_s,
            "used": False,
            "risk": approval["risk"],
            "capability": approval["capability"],
        }
        with self._lock:
            self._challenges[ch["challenge_id"]] = ch
        self.db.audit("voice", "voice.challenge_issued", {
            "challenge_id": ch["challenge_id"],
            "approval_id": approval_id,
            "plan_hash": ch["plan_hash"],
        })
        return dict(ch)

    def submit_transcript(
        self,
        challenge_id: str,
        transcript: str,
        *,
        nonce: str,
        require_biometric_for_high_risk: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            ch = self._challenges.get(challenge_id)
            if ch is None:
                raise VoicePermitError("unknown voice challenge")
            if ch["used"]:
                raise VoicePermitError("voice challenge already used (replay rejected)")
            if time.time() > ch["expires_at"]:
                raise VoicePermitError("voice challenge expired")
            if not secrets.compare_digest(nonce, ch["nonce"]):
                raise VoicePermitError("challenge nonce mismatch")

            approval = self.db.get_approval(ch["approval_id"])
            if approval is None or approval["status"] != "pending":
                raise VoicePermitError("approval is no longer pending")
            if approval_plan_hash(approval) != ch["plan_hash"]:
                raise VoicePermitError("approval plan hash changed (stale plan)")

            parsed = parse_utterance(transcript)
            action = parsed["action"]

            if action == "explain":
                self.db.audit("voice", "voice.explain", {
                    "challenge_id": challenge_id, "approval_id": ch["approval_id"],
                    "transcript": transcript[:300],
                })
                return {
                    "action": "explain",
                    "approval_id": ch["approval_id"],
                    "explanation": format_approval_prompt(approval),
                }

            if action.startswith("allow") and require_biometric_for_high_risk and approval["risk"] in ("high", "critical"):
                raise VoicePermitError("high-risk approval requires a signed biometric permit from a trusted device")

            ch["used"] = True
            approve = action != "deny"
            ok = self.orch.decide(ch["approval_id"], approve)
            if not ok:
                raise VoicePermitError("approval could not be decided")

            self.db.audit("voice", "voice.permit_decided", {
                "challenge_id": challenge_id,
                "approval_id": ch["approval_id"],
                "action": action,
                "duration_s": parsed["duration_s"],
                "plan_hash": ch["plan_hash"],
                "transcript": transcript[:300],
            })
            return {
                "action": action,
                "approved": approve,
                "duration_s": parsed["duration_s"],
                "approval_id": ch["approval_id"],
            }

    def verify_signed_permit(
        self,
        approval_id: str,
        *,
        device_id: str,
        nonce: str,
        plan_hash: str,
        expires_at: float,
        signature: str,
    ) -> dict[str, Any]:
        """Verify a Keystore/biometric signed permit from an active enrolled device."""
        with self._lock:
            now = time.time()
            if now > expires_at:
                raise VoicePermitError("signed permit expired")
            if not nonce or nonce in self._used_permit_nonces:
                raise VoicePermitError("permit nonce missing or already used")
            device = self.db.get_device(device_id)
            if device is None or device["status"] != "active":
                raise VoicePermitError("unknown or revoked device")
            approval = self.db.get_approval(approval_id)
            if approval is None or approval["status"] != "pending":
                raise VoicePermitError("no pending approval with that id")
            expected_hash = approval_plan_hash(approval)
            if not secrets.compare_digest(plan_hash, expected_hash):
                raise VoicePermitError("plan_hash mismatch (stale plan)")

            payload = {
                "purpose": BIOMETRIC_PERMIT_PURPOSE,
                "approval_id": approval_id,
                "plan_hash": plan_hash,
                "nonce": nonce,
                "expires_at": expires_at,
            }
            if not crypto.verify(device["public_key"], payload, signature):
                self.db.audit("security", "biometric_permit.bad_signature", {
                    "approval_id": approval_id, "device_id": device_id,
                })
                raise VoicePermitError("invalid signed permit signature")

            self._used_permit_nonces.add(nonce)
            if not self.orch.decide(approval_id, True):
                raise VoicePermitError("approval could not be decided")
            self.db.audit(f"device:{device_id}", "biometric_permit.approved", {
                "approval_id": approval_id, "plan_hash": plan_hash,
            })
            return {"ok": True, "approval_id": approval_id, "device_id": device_id, "plan_hash": plan_hash}

