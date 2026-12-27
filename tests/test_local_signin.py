"""Token-free sign-in only for the dashboard opened on this laptop."""
from __future__ import annotations

import json

from fastapi.testclient import TestClient
from starlette.requests import Request

from syrus.server.app import create_app
from syrus.server.ui import local_signin_refusal

from conftest import FakePlanner


def _req(client="127.0.0.1", host="localhost:8443", origin="https://localhost:8443",
         fetch_site="same-origin") -> Request:
    headers = [(b"host", host.encode())]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    if fetch_site is not None:
        headers.append((b"sec-fetch-site", fetch_site.encode()))
    return Request({"type": "http", "method": "POST", "path": "/v1/session/local",
                    "headers": headers, "client": (client, 50000)})


def test_own_dashboard_on_this_laptop_is_allowed():
    assert local_signin_refusal(_req()) is None
    assert local_signin_refusal(_req(host="127.0.0.1:8443", origin="https://127.0.0.1:8443")) is None
    assert local_signin_refusal(_req(client="::1", host="[::1]:8443", origin="https://[::1]:8443")) is None
    assert local_signin_refusal(_req(fetch_site=None)) is None        # older browsers / Electron


def test_everyone_else_still_needs_the_token():
    assert local_signin_refusal(_req(client="192.168.1.20")) == "only available on this computer"
    # DNS rebinding: a website's own name pointed at 127.0.0.1
    assert local_signin_refusal(_req(host="evil.example:8443", origin="https://evil.example:8443"))
    # another website calling the local server
    assert local_signin_refusal(_req(origin="https://evil.example"))
    assert local_signin_refusal(_req(origin=None))                     # no Origin: not a page
    assert local_signin_refusal(_req(origin="http://localhost:8443"))  # not https
    assert local_signin_refusal(_req(fetch_site="cross-site"))
    assert local_signin_refusal(_req(), enabled=False)


def test_endpoint_issues_a_working_session_only_for_local(data_dir):
    app = create_app(data_dir, planner=FakePlanner())
    with TestClient(app, base_url="https://localhost:8443", client=("127.0.0.1", 50000)) as c:
        r = c.post("/v1/session/local", headers={"Origin": "https://localhost:8443"})
        assert r.status_code == 200 and r.json()["csrf"]
        assert c.get("/v1/devices").status_code == 200                  # cookie works
        events = [e["event"] for e in c.get("/v1/audit?limit=20").json()]
        assert "session.local_signin" in events
    # A TestClient lifespan closes the app database; build a fresh app for the remote peer check.
    remote_app = create_app(data_dir, planner=FakePlanner())
    with TestClient(remote_app, base_url="https://localhost:8443", client=("192.168.1.20", 50000)) as c:
        r = c.post("/v1/session/local", headers={"Origin": "https://localhost:8443"})
        assert r.status_code == 403 and c.get("/v1/devices").status_code == 401


def test_can_be_turned_off(data_dir):
    cfg = json.loads((data_dir / "config.json").read_text())
    cfg["local_signin"] = False
    (data_dir / "config.json").write_text(json.dumps(cfg))
    app = create_app(data_dir, planner=FakePlanner())
    with TestClient(app, base_url="https://localhost:8443", client=("127.0.0.1", 50000)) as c:
        assert c.post("/v1/session/local", headers={"Origin": "https://localhost:8443"}).status_code == 403
