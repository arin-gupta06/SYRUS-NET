"""Hands-free voice client loop: local STT/TTS + Voice ID + challenge-bound approvals."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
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


def record_utterance(
    sample_rate: int = 16000,
    *,
    energy_threshold: float = 0.015,
    silence_s: float = 1.2,
    max_record_s: float = 15.0,
    max_wait_s: float = 20.0,
) -> Any:
    """Record a single spoken utterance from the default microphone using energy VAD."""
    try:
        import numpy as np
        import sounddevice as sd  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "Microphone capture requires 'sounddevice' and 'numpy'. "
            "Install optional voice extras: pip install -e '.[voice]'"
        ) from exc

    block = int(sample_rate * 0.1)  # 100 ms frames
    chunks: list[Any] = []
    started = False
    silent_blocks = 0
    max_silent = max(1, int(silence_s / 0.1))
    deadline = time.monotonic() + max_wait_s
    record_deadline = None

    with sd.InputStream(samplerate=sample_rate, channels=1, dtype="float32", blocksize=block) as stream:
        while time.monotonic() < deadline:
            data, _ = stream.read(block)
            frame = data[:, 0].copy()
            rms = float(np.sqrt(np.mean(frame * frame)))
            if not started:
                if rms >= energy_threshold:
                    started = True
                    record_deadline = time.monotonic() + max_record_s
                    chunks.append(frame)
            else:
                chunks.append(frame)
                if rms < energy_threshold:
                    silent_blocks += 1
                    if silent_blocks >= max_silent:
                        break
                else:
                    silent_blocks = 0
                if record_deadline is not None and time.monotonic() >= record_deadline:
                    break

    if not chunks:
        return np.zeros((0,), dtype=np.float32)
    return np.concatenate(chunks)


class MicWhisperSpeechInput:
    """Live microphone capture + local faster-whisper speech-to-text."""

    def __init__(self, model_size: str = "base.en", device: str = "cpu", compute_type: str = "int8"):
        self.model_size = model_size
        self.device = device
        self.compute_type = compute_type
        self._model: Any = None

    def _get_model(self) -> Any:
        if self._model is None:
            try:
                from faster_whisper import WhisperModel  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "Local STT requires 'faster-whisper'. "
                    "Install optional voice extras: pip install -e '.[voice]'"
                ) from exc
            self._model = WhisperModel(self.model_size, device=self.device, compute_type=self.compute_type)
        return self._model

    def listen(self) -> tuple[str, Any | None]:
        audio = record_utterance()
        if len(audio) == 0:
            return "", None
        model = self._get_model()
        segments, _ = model.transcribe(audio, beam_size=1, vad_filter=True)
        text = " ".join(seg.text.strip() for seg in segments).strip()
        return text, audio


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


class PiperTTS:
    """Offline neural TTS via a local ``piper`` binary and ONNX voice model.

    Falls back to ``fallback`` (default ``WindowsSapiTTS``) if ``piper`` or the model
    file is not installed or synthesis fails, so voice stays usable offline with zero
    hard dependency. Invoked with argument lists (no shell).
    """

    def __init__(
        self,
        model_path: str | Path | None = None,
        *,
        piper_bin: str | None = None,
        fallback: SpeechOutput | None = None,
        timeout_s: float = 20.0,
    ):
        self.model_path = Path(model_path) if model_path else None
        self.piper_bin = piper_bin or shutil.which("piper")
        self.fallback = fallback if fallback is not None else WindowsSapiTTS()
        self.timeout_s = timeout_s

    def available(self) -> bool:
        return bool(self.piper_bin and self.model_path and self.model_path.is_file())

    def _play_wav(self, wav_path: Path) -> bool:
        if sys.platform == "win32":
            try:
                import winsound

                winsound.PlaySound(str(wav_path), winsound.SND_FILENAME)
                return True
            except Exception:
                return False
        player = shutil.which("aplay") or shutil.which("afplay")
        if not player:
            return False
        try:
            res = subprocess.run([player, str(wav_path)], capture_output=True,
                                 timeout=self.timeout_s, check=False)
            return res.returncode == 0
        except Exception:
            return False

    def speak(self, text: str) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        if not self.available():
            self.fallback.speak(cleaned)
            return
        assert self.piper_bin is not None and self.model_path is not None
        print(f"SYRUS: {cleaned}")
        try:
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
                wav_path = Path(tmp.name)
            try:
                res = subprocess.run(
                    [self.piper_bin, "--model", str(self.model_path), "--output_file", str(wav_path)],
                    input=cleaned.encode("utf-8"),
                    capture_output=True,
                    timeout=self.timeout_s,
                    check=False,
                )
                if res.returncode != 0 or not wav_path.exists() or wav_path.stat().st_size == 0:
                    self.fallback.speak(cleaned)
                    return
                if not self._play_wav(wav_path):
                    self.fallback.speak(cleaned)
            finally:
                wav_path.unlink(missing_ok=True)
        except Exception:
            self.fallback.speak(cleaned)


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
