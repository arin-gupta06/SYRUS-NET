"""Optional local owner Voice ID filter (Kaldi log-mel + ONNX speaker embedding).

Adapted from OpenUltron's WeSpeaker ResNet34 Voice ID concept. Used as a pre-filter
for hands-free audio so background speech/TV is ignored before reaching the control
plane. Never replaces cryptographic/biometric permits for high-risk actions.
"""
from __future__ import annotations

import math
from pathlib import Path
from typing import Any

SAMPLE_RATE = 16000
MIN_VERIFY_SECONDS = 0.8
DEFAULT_THRESHOLD = 0.30


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na > 0 and nb > 0 else 0.0


def mel_filterbank(sample_rate: int = SAMPLE_RATE, n_mels: int = 80, n_fft: int = 512) -> Any:
    """Kaldi-compatible triangular mel filterbank (requires numpy)."""
    import numpy as np

    def _mel(hz: Any) -> Any:
        return 1127.0 * np.log(1.0 + np.asarray(hz) / 700.0)

    edges = np.linspace(_mel(20.0), _mel(sample_rate / 2), n_mels + 2)
    bins = _mel(np.arange(n_fft // 2 + 1) * sample_rate / n_fft)
    lo, mid, hi = edges[:-2, None], edges[1:-1, None], edges[2:, None]
    up = (bins - lo) / (mid - lo)
    down = (hi - bins) / (hi - mid)
    return np.maximum(0.0, np.minimum(up, down))


def extract_fbank(audio: Any, sample_rate: int = SAMPLE_RATE) -> Any:
    """Compute (frames, 80) mean-normalized log-mel features."""
    import numpy as np

    x = np.asarray(audio, dtype=np.float64) * 32768.0
    if len(x) < 400:
        return np.zeros((1, 80), dtype=np.float32)
    n = 1 + (len(x) - 400) // 160
    frames = x[np.arange(400)[None, :] + 160 * np.arange(n)[:, None]]
    frames -= frames.mean(axis=1, keepdims=True)
    win = np.hamming(400)
    spec = np.abs(np.fft.rfft(frames * win, n=512)) ** 2
    fb = mel_filterbank(sample_rate)
    feats = np.log(np.maximum(spec @ fb.T, 1e-10))
    feats -= feats.mean(axis=0, keepdims=True)
    return feats.astype(np.float32)


def default_voice_dir() -> Path:
    return Path.home() / ".syrus" / "voice"


ENROLL_LINES = (
    "Syrus, check the status of my devices.",
    "Syrus, list the files in my workspace.",
    "Syrus, explain the pending approval before running it.",
)


class OwnerVoiceVerifier:
    """Verifies spoken audio against a local enrolled owner voiceprint."""

    def __init__(self, voiceprint_path: Path | None = None, model_path: Path | None = None,
                 threshold: float = DEFAULT_THRESHOLD):
        self.voiceprint_path = voiceprint_path
        self.model_path = model_path
        self.threshold = threshold
        self._session: Any = None
        self._owner: list[float] | None = None

    @property
    def enabled(self) -> bool:
        return bool(
            self.voiceprint_path and self.voiceprint_path.is_file()
            and self.model_path and self.model_path.is_file()
        )

    def _load(self) -> bool:
        if self._owner is not None and self._session is not None:
            return True
        if not self.enabled:
            return False
        try:
            import numpy as np
            import onnxruntime as ort  # type: ignore[import-not-found]

            self._owner = np.load(str(self.voiceprint_path)).astype(float).tolist()
            self._session = ort.InferenceSession(str(self.model_path), providers=["CPUExecutionProvider"])
            return True
        except Exception:
            return False

    def verify_embedding(self, embedding: list[float]) -> tuple[bool, float]:
        if self._owner is None:
            if not self._load():
                return True, 1.0  # unconfigured -> filter disabled
        assert self._owner is not None
        score = cosine_similarity(embedding, self._owner)
        return score >= self.threshold, score

    def verify_audio(self, audio: Any, sample_rate: int = SAMPLE_RATE) -> tuple[bool, float]:
        if len(audio) / sample_rate < MIN_VERIFY_SECONDS:
            return True, 1.0
        if not self._load():
            return True, 1.0
        feats = extract_fbank(audio, sample_rate)
        inp_name = self._session.get_inputs()[0].name
        emb = self._session.run(None, {inp_name: feats[None, :, :]})[0][0]
        return self.verify_embedding(emb.astype(float).tolist())

    def embed_audio(self, audio: Any, sample_rate: int = SAMPLE_RATE) -> list[float]:
        """Extract a normalized speaker embedding from ``audio`` using the ONNX model."""
        if not self.model_path or not self.model_path.is_file():
            raise FileNotFoundError(f"ONNX voice model not found at {self.model_path}")
        import onnxruntime as ort  # type: ignore[import-not-found]

        if self._session is None:
            self._session = ort.InferenceSession(str(self.model_path), providers=["CPUExecutionProvider"])
        feats = extract_fbank(audio, sample_rate)
        inp_name = self._session.get_inputs()[0].name
        emb = self._session.run(None, {inp_name: feats[None, :, :]})[0][0].astype(float).tolist()
        norm = math.sqrt(sum(x * x for x in emb)) or 1.0
        return [x / norm for x in emb]

    def enroll_samples(self, clips: list[Any], output_path: Path, sample_rate: int = SAMPLE_RATE) -> Path:
        """Average embeddings from spoken clips and save an owner voiceprint (``owner.npy``)."""
        if not clips:
            raise ValueError("at least one audio clip is required for enrollment")
        import numpy as np

        embeddings = [self.embed_audio(c, sample_rate) for c in clips]
        avg = np.mean(np.asarray(embeddings, dtype=np.float32), axis=0)
        norm = float(np.linalg.norm(avg)) or 1.0
        avg = (avg / norm).astype(np.float32)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        np.save(str(output_path), avg)
        self._owner = avg.astype(float).tolist()
        self.voiceprint_path = output_path
        return output_path

