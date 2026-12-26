"""The pilot's model client. Local only: it talks to Ollama on this machine, nothing else.

Screen contents never leave the device. The model only returns text; the loop parses it
into commands and the effect gate decides what runs.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import httpx

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class PilotBrainError(RuntimeError):
    pass


class OllamaPilotBrain:
    def __init__(self, url: str = "http://127.0.0.1:11434", model: str = "qwen3:8b",
                 timeout_s: float = 60.0):
        host = urlparse(url).hostname or ""
        if host not in LOOPBACK:
            raise PilotBrainError("the pilot model must run on this machine (loopback Ollama only)")
        self.url, self.model, self.timeout_s = url.rstrip("/"), model, timeout_s

    def next_commands(self, messages: list[dict[str, str]]) -> str:
        body: dict[str, Any] = {"model": self.model, "messages": messages, "stream": False,
                                "think": False, "keep_alive": "10m",
                                "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 200}}
        try:
            r = httpx.post(f"{self.url}/api/chat", json=body, timeout=self.timeout_s)
            r.raise_for_status()
            return str(r.json()["message"]["content"])
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise PilotBrainError(f"local pilot model unavailable: {exc}") from exc
