"""Hands-free voice client loop: local STT/TTS + Voice ID + challenge-bound approvals."""
from __future__ import annotations

import subprocess
import sys
import time
from typing import Any, Callable, Protocol

import httpx

from .voice_id import OwnerVoiceVerifier


class SpeechInput(Protocol):
    def listen(self) -> tuple[str, Any | None]:
        """Return (transcript, optional_audio_samples)."""
        ...


class SpeechOutput(Protocol):
    def speak(self, text: str) -> None:
        ...


class ConsoleSpeechInput:
    """Fallback text input when no microphone/Whisper backend is installed."""

    def listen(self) -> tuple[str, Any | None]:
        try:
            text = input("You (voice/text): ").strip()
        except EOFError:
            return "", None
        return text, None


class WindowsSapiTTS:
    """Zero-dependency Windows SAPI speech output (falls back to print elsewhere)."""

    def speak(self, text: str) -> None:
        print(f"SYRUS: {text}")
        if sys.platform != "win32" or not text.strip():
            return
        safe = text.replace("'", "''")[:500]
        script = (
            "Add-Type -AssemblyName System.Speech; "
            "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
            f"$s.Speak('{safe}')"
        )
        try:
            subprocess.run(["powershell", "-NoProfile", "-Command", script],
                           capture_output=True, timeout=15, check=False)
        except Exception:
            pass


class HandsFreeClient:
    """Drives one or more hands-free turns against the SYRUS-NET control plane."""

    def __init__(
        self,
        client: httpx.Client,
        headers: dict[str, str],
        speech_in: SpeechInput,
        speech_out: SpeechOutput,
        *,
        voice_id: OwnerVoiceVerifier | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ):
        self.client = client
        self.headers = headers
        self.speech_in = speech_in
        self.speech_out = speech_out
        self.voice_id = voice_id
        self.sleep_fn = sleep_fn

    def _owner_ok(self, audio: Any | None) -> bool:
        if self.voice_id is None or audio is None:
            return True
        ok, _ = self.voice_id.verify_audio(audio)
        return ok

    def run_turn(self, timeout_s: float = 10.0) -> dict[str, Any]:
        transcript, audio = self.speech_in.listen()
        if not transcript:
            return {"status": "empty"}
        if not self._owner_ok(audio):
            return {"status": "ignored_non_owner"}

        res = self.client.post("/v1/tasks", json={"intent": transcript}, headers=self.headers)
        if res.status_code >= 400:
            self.speech_out.speak(f"Request failed: {res.text}")
            return {"status": "error", "detail": res.text}
        task_id = res.json()["id"]

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            task = self.client.get(f"/v1/tasks/{task_id}", headers=self.headers).json()
            if task["status"] == "awaiting_approval":
                return self._handle_pending_approval(task)
            if task.get("finished_at"):
                if task["status"] == "completed":
                    self.speech_out.speak("Done.")
                else:
                    self.speech_out.speak(f"Task {task['status']}: {task.get('error') or 'stopped'}")
                return task
            self.sleep_fn(0.05)

        self.speech_out.speak("Still running in the background.")
        return {"id": task_id, "status": "timeout"}

    def _handle_pending_approval(self, task: dict[str, Any]) -> dict[str, Any]:
        approvals = [a for a in self.client.get("/v1/approvals", headers=self.headers).json()
                     if a["task_id"] == task["id"]]
        if not approvals:
            return task
        apr = approvals[0]
        prompt = apr.get("plain_prompt") or (
            f"Approval needed for {apr['capability']} ({apr['risk']} risk). Allow or deny?"
        )
        self.speech_out.speak(prompt)

        ch_res = self.client.post("/v1/voice/challenges", json={"approval_id": apr["id"]}, headers=self.headers)
        if ch_res.status_code != 200:
            return task
        ch = ch_res.json()

        reply, audio = self.speech_in.listen()
        if not reply or not self._owner_ok(audio):
            self.speech_out.speak("No valid owner response received; leaving approval pending.")
            return {"id": task["id"], "status": "awaiting_approval", "approval_id": apr["id"]}

        vp = self.client.post("/v1/voice/permits", json={
            "challenge_id": ch["challenge_id"],
            "nonce": ch["nonce"],
            "transcript": reply,
        }, headers=self.headers)
        if vp.status_code != 200:
            detail = vp.json().get("detail", vp.text)
            self.speech_out.speak(f"Could not approve by voice: {detail}")
            return {"id": task["id"], "status": "awaiting_approval", "approval_id": apr["id"], "detail": detail}

        data = vp.json()
        if data.get("action") == "explain":
            self.speech_out.speak(data.get("explanation", ""))
        elif data.get("approved"):
            self.speech_out.speak("Approved. Continuing.")
        else:
            self.speech_out.speak("Denied.")
        return data
