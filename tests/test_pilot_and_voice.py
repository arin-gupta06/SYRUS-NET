"""Tests for sensitive-path escalation, controlled pilot.* capabilities, Voice ID, and hands-free loop."""
from __future__ import annotations

import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.agent.host import HostAdapter, HostError
from syrus.agent.pilot_win import WindowsPilotDriver
from syrus.agent.voice_client import HandsFreeClient, MicWhisperSpeechInput
from syrus.agent.voice_id import OwnerVoiceVerifier, cosine_similarity
from syrus.common import crypto
from syrus.common.security import is_sensitive_path
from syrus.server.app import create_app
from syrus.server.fastpath import match_fastpath

from conftest import FakePlanner


class _FakePilotDriver:
    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    def capture_screen(self, window: str | None = None) -> dict:
        self.calls.append(("screen", {"window": window}))
        return {"window": window or "desktop", "width": 1920, "height": 1080}

    def click(self, window: str, x: int, y: int, button: str = "left") -> dict:
        self.calls.append(("click", {"window": window, "x": x, "y": y, "button": button}))
        return {"clicked": True, "window": window, "x": x, "y": y}

    def type_text(self, window: str, text: str, press_enter: bool = False) -> dict:
        self.calls.append(("type", {"window": window, "text": text, "press_enter": press_enter}))
        return {"typed": len(text), "window": window}


def _poll_until(fn, timeout: float = 3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = fn()
        if val:
            return val
        time.sleep(0.01)
    raise AssertionError("timed out waiting for condition")


# ------------------------------------------------ sensitive-path escalation

def test_is_sensitive_path_detects_secrets_and_allows_normal_files():
    assert is_sensitive_path("/home/user/notes.txt") is None
    assert is_sensitive_path("/home/user/project/.env") is not None
    assert is_sensitive_path("C:\\Users\\a\\.ssh\\id_rsa") is not None
    assert is_sensitive_path("/app/keys/server.pem") is not None
    assert is_sensitive_path("/app/db_credentials.json") is not None


def test_sensitive_path_forces_owner_approval_with_plain_prompt(data_dir: Path):
    # Policy allows low and medium, but sensitive fs.read must escalate to high -> confirm!
    (data_dir / "policy.yaml").write_text(
        "default: deny\nrules:\n"
        "  - name: allow-low-med\n    match: { risk: [low, medium] }\n    effect: allow\n"
        "  - name: confirm-high\n    match: { risk: high }\n    effect: confirm\n"
    )
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "fs.read",
        "args": {"path": "/workspace/.env"}, "depends_on": [], "purpose": "read env",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan]))

    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["test"]}, headers=admin).json()["token"]
        key = crypto.generate_identity()
        pub = crypto.public_b64(key)
        res = client.post("/v1/enroll", json={
            "name": "dev1", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": "dev1", "public_key": pub}),
            "capabilities": [{"name": "fs.read", "meta": {"roots": ["/workspace"]}}],
        })
        assert res.status_code == 200

        client.post("/v1/tasks", json={"intent": "read .env"}, headers=admin)
        pending = _poll_until(lambda: client.get("/v1/approvals", headers=admin).json())
        assert len(pending) == 1
        assert ".env" in pending[0]["plain_prompt"]
        assert "Sensitive path" in pending[0]["reason"]


# ------------------------------------------------ controlled pilot.*

def test_pilot_capabilities_allowlist_and_user_input_preemption(tmp_path: Path):
    driver = _FakePilotDriver()
    idle = {"ms": 5000}
    host = HostAdapter(
        [str(tmp_path)], {},
        pilot_apps={"notepad": ["notepad.exe"]},
        pilot_windows=["notepad", "calculator"],
        pilot_driver=driver,
        idle_ms_fn=lambda: idle["ms"],
    )
    assert {"pilot.app.launch", "pilot.screen.capture", "pilot.ui.click", "pilot.ui.type"} <= host.offered()

    # Allowed window succeeds when user is idle
    assert host.execute("pilot.ui.click", {"window": "Untitled - Notepad", "x": 100, "y": 200})["clicked"] is True
    assert host.execute("pilot.ui.type", {"window": "Calculator", "text": "42"})["typed"] == 2

    # Unallowlisted window and sensitive/blocked window refused
    with pytest.raises(HostError, match="allowlist"):
        host.execute("pilot.ui.click", {"window": "Terminal", "x": 10, "y": 10})
    with pytest.raises(HostError, match="blocked"):
        host.execute("pilot.ui.type", {"window": "1Password", "text": "abc"})
    with pytest.raises(HostError, match="allowlist"):
        host.execute("pilot.app.launch", {"app_id": "cmd"})

    # User input preemption (dead-man switch) aborts immediately
    idle["ms"] = 100
    with pytest.raises(HostError, match="user input detected"):
        host.execute("pilot.ui.click", {"window": "Notepad", "x": 50, "y": 50})
    with pytest.raises(HostError, match="user input detected"):
        host.execute("pilot.screen.capture", {})


# ------------------------------------------------ Voice ID & hands-free client

def test_owner_voice_id_similarity_and_threshold():
    v = OwnerVoiceVerifier(threshold=0.30)
    v._owner = [1.0, 0.0, 0.0, 0.0]
    ok_owner, score_owner = v.verify_embedding([0.95, 0.1, 0.0, 0.0])
    ok_other, score_other = v.verify_embedding([0.0, 1.0, 0.0, 0.0])
    assert ok_owner is True and score_owner > 0.9
    assert ok_other is False and score_other == pytest.approx(0.0)
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == pytest.approx(1.0)


def test_hands_free_client_asks_plain_prompt_before_proceeding(data_dir: Path):
    plan = {"clarification": None, "steps": [{
        "id": "s1", "device": "dev1", "agent": None, "capability": "exec.run",
        "args": {"command_id": "hostname"}, "depends_on": [], "purpose": "run",
    }], "needs_followup": False}
    app = create_app(data_dir, planner=FakePlanner([plan]))

    class _FakeIn:
        def __init__(self, items):
            self._items = list(items)

        def listen(self):
            return self._items.pop(0) if self._items else ("", None)

    class _FakeOut:
        def __init__(self):
            self.spoken: list[str] = []

        def speak(self, text: str) -> None:
            self.spoken.append(text)

    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        token = client.post("/v1/admin/enrollment-tokens", json={"tags": ["test"]}, headers=admin).json()["token"]
        key = crypto.generate_identity()
        pub = crypto.public_b64(key)
        client.post("/v1/enroll", json={
            "name": "dev1", "os": "windows", "token": token, "public_key": pub,
            "proof": crypto.sign(key, {"purpose": "syrus-enroll", "name": "dev1", "public_key": pub}),
            "capabilities": [{"name": "exec.run", "meta": {"commands": ["hostname"]}}],
        })

        out = _FakeOut()
        hf = HandsFreeClient(
            client, admin,
            _FakeIn([("run hostname on dev1", None), ("deny", None)]),
            out,
        )
        res = hf.run_turn()
        assert res["action"] == "deny" and res["approved"] is False
        assert any("Attention needed" in s and "hostname" in s for s in out.spoken)
        assert any("Denied" in s for s in out.spoken)


def test_mic_whisper_input_and_voice_enrollment_errors(monkeypatch, tmp_path: Path):
    import syrus.agent.voice_client as vc

    class _Seg:
        def __init__(self, text: str):
            self.text = text

    class _FakeModel:
        def transcribe(self, audio, beam_size=1, vad_filter=True):
            return [_Seg("check laptop status")], None

    fake_audio = [0.1] * 1600
    monkeypatch.setattr(vc, "record_utterance", lambda *a, **kw: fake_audio)
    mic = MicWhisperSpeechInput()
    mic._model = _FakeModel()
    text, audio = mic.listen()
    assert text == "check laptop status"
    assert audio == fake_audio

    v = OwnerVoiceVerifier(model_path=tmp_path / "missing.onnx")
    with pytest.raises(FileNotFoundError):
        v.embed_audio(fake_audio)


def test_fastpath_routes_unambiguous_network_and_system_queries():
    reg = {"devices": [{"name": "laptop", "online": True, "capabilities": [
        {"name": "system.info"}, {"name": "net.wifi_info"}, {"name": "net.lan_devices"},
        {"name": "pilot.app.launch", "meta": {"apps": ["calculator", "notepad"]}},
    ]}]}
    p1 = match_fastpath("get me wifi details", reg)
    p2 = match_fastpath("list connected devices on my network", reg)
    p3 = match_fastpath("check cpu and ram specs", reg)
    p4 = match_fastpath("open calculator", reg)
    assert p1 is not None and p1["steps"][0]["capability"] == "net.wifi_info"
    assert p2 is not None and p2["steps"][0]["capability"] == "net.lan_devices"
    assert p3 is not None and p3["steps"][0]["capability"] == "system.info"
    assert p4 is not None and p4["steps"][0]["capability"] == "pilot.app.launch" and p4["steps"][0]["args"] == {"app_id": "calculator"}
    # Complex/multi-step or unallowlisted requests fall back to the LLM planner
    assert match_fastpath("check wifi and read notes.txt", reg) is None
    assert match_fastpath("open unknownapp", reg) is None


def test_windows_pilot_driver_foreground_guard_and_voice_endpoints(data_dir: Path, monkeypatch):
    import syrus.agent.pilot_win as pw

    monkeypatch.setattr(pw, "foreground_window_title", lambda: "Other Window")
    drv = WindowsPilotDriver()
    with pytest.raises(RuntimeError, match="foreground window"):
        drv._require_foreground("Notepad")

    app = create_app(data_dir, planner=FakePlanner())
    with TestClient(app) as client:
        admin = {"Authorization": f"Bearer {(data_dir / 'admin_token').read_text().strip()}"}
        assert client.post("/v1/voice/tts", json={"text": ""}, headers=admin).status_code == 204
        assert client.post("/v1/voice/transcribe", json={"pcm_f32_b64": ""}, headers=admin).status_code == 400


def test_openultron_features_fastpath_and_web_handlers(monkeypatch):
    reg = {"devices": [{"name": "laptop", "online": True, "capabilities": [
        {"name": "system.media"}, {"name": "system.lock"}, {"name": "system.clipboard"},
        {"name": "web.weather"}, {"name": "web.search"},
    ]}]}
    assert match_fastpath("pause the music", reg)["steps"][0]["args"] == {"action": "play_pause"}
    assert match_fastpath("volume up", reg)["steps"][0]["args"] == {"action": "volume_up"}
    assert match_fastpath("lock my pc", reg)["steps"][0]["capability"] == "system.lock"
    assert match_fastpath("read clipboard", reg)["steps"][0]["capability"] == "system.clipboard"
    assert match_fastpath("what is the weather in Pune?", reg)["steps"][0]["args"] == {"location": "Pune"}
    assert match_fastpath("search quantum computing", reg)["steps"][0]["args"] == {"query": "quantum computing"}

    import syrus.agent.host as host_mod

    class _FakeResp:
        def __init__(self, payload):
            self._payload = payload

        def raise_for_status(self):
            pass

        def json(self):
            return self._payload

    def _fake_get(url, **_kw):
        if "wttr.in" in url:
            return _FakeResp({
                "current_condition": [{"temp_C": "26", "FeelsLikeC": "27", "humidity": "55",
                                       "weatherDesc": [{"value": "Partly cloudy"}]}],
                "nearest_area": [{"areaName": [{"value": "Pune"}]}],
            })
        return _FakeResp({"Heading": "Python", "AbstractText": "Python is a programming language.",
                          "AbstractURL": "https://example.com"})

    monkeypatch.setattr(host_mod.httpx, "get", _fake_get)
    h = HostAdapter([], {})
    assert h.execute("web.weather", {"location": "Pune"})["temp_c"] == "26"
    assert "programming language" in h.execute("web.search", {"query": "Python"})["summary"]


def test_fs_find_and_pilot_ui_inspect(tmp_path: Path):
    (tmp_path / "projects" / "n8n").mkdir(parents=True)
    (tmp_path / "projects" / "notes.txt").write_text("hi")

    class _InspectDriver(_FakePilotDriver):
        def inspect_window(self, window: str | None = None, max_controls: int = 40) -> dict:
            return {"window": window or "Calculator", "count": 1,
                    "controls": [{"id": 1, "name": "Equals", "class": "Button", "x": 100, "y": 200}]}

    host = HostAdapter([str(tmp_path)], {}, pilot_windows=["calculator"], pilot_driver=_InspectDriver(),
                       idle_ms_fn=lambda: 5000)
    assert {"fs.find", "pilot.ui.inspect"} <= host.offered()
    found = host.execute("fs.find", {"query": "n8n", "kind": "dir"})
    assert found["count"] == 1 and found["matches"][0]["name"] == "n8n"
    inspected = host.execute("pilot.ui.inspect", {"window": "Calculator"})
    assert inspected["count"] == 1 and inspected["controls"][0]["name"] == "Equals"
    with pytest.raises(HostError, match="sensitive"):
        host.execute("pilot.ui.inspect", {"window": "1Password"})

    reg = {"devices": [{"name": "laptop", "online": True, "capabilities": [
        {"name": "fs.find"}, {"name": "pilot.ui.inspect"},
    ]}]}
    fp = match_fastpath("open File Explorer and search for the 'n8n' folder", reg)
    assert fp is not None and fp["steps"][0]["capability"] == "fs.find"
    assert fp["steps"][0]["args"] == {"query": "n8n", "kind": "dir"}
