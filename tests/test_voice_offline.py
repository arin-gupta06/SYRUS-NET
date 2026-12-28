"""Tests for offline PiperTTS synthesis and fallback behavior."""
from __future__ import annotations

import subprocess
from pathlib import Path

from syrus.agent.voice_client import PiperTTS


class _FakeFallback:
    def __init__(self):
        self.spoken: list[str] = []

    def speak(self, text: str) -> None:
        self.spoken.append(text)


def test_piper_falls_back_when_unavailable(tmp_path: Path):
    fb = _FakeFallback()
    tts = PiperTTS(model_path=tmp_path / "missing.onnx", piper_bin="nonexistent-piper", fallback=fb)
    assert not tts.available()
    tts.speak("Hello offline")
    assert fb.spoken == ["Hello offline"]


def test_piper_synthesizes_and_cleans_temp_wav(tmp_path: Path, monkeypatch):
    model = tmp_path / "voice.onnx"
    model.write_bytes(b"fake-model")
    fb = _FakeFallback()
    tts = PiperTTS(model_path=model, piper_bin="piper", fallback=fb)
    assert tts.available()

    seen_cmd: list[str] = []
    created_wav: list[Path] = []
    played: list[Path] = []

    def fake_run(cmd, **kwargs):
        seen_cmd.extend(cmd)
        out_path = Path(cmd[cmd.index("--output_file") + 1])
        out_path.write_bytes(b"RIFFfakewav")
        created_wav.append(out_path)
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(tts, "_play_wav", lambda p: (played.append(p), True)[1])

    tts.speak("System online")
    assert fb.spoken == []
    assert seen_cmd[0] == "piper"
    assert str(model) in seen_cmd
    assert len(played) == 1
    assert not created_wav[0].exists()


def test_piper_falls_back_on_nonzero_exit(tmp_path: Path, monkeypatch):
    model = tmp_path / "voice.onnx"
    model.write_bytes(b"fake-model")
    fb = _FakeFallback()
    tts = PiperTTS(model_path=model, piper_bin="piper", fallback=fb)

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 1, b"", b"err"),
    )
    tts.speak("Fallback test")
    assert fb.spoken == ["Fallback test"]
