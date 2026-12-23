from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from syrus.server.app import create_app

from conftest import FakePlanner


@pytest.fixture
def client(data_dir: Path):
    app = create_app(data_dir, planner=FakePlanner())
    with TestClient(app, base_url="https://testserver") as c:
        yield c


@pytest.fixture
def token(data_dir: Path) -> str:
    return (data_dir / "admin_token").read_text().strip()


def test_dashboard_is_served_without_token(client, token):
    r = client.get("/")
    assert r.status_code == 200
    assert "SYRUS-NET" in r.text
    assert token not in r.text


def test_session_cookie_and_csrf_protect_mutations(client, token):
    r = client.post("/v1/session", headers={"Authorization": f"Bearer {token}"}, json={})
    assert r.status_code == 200
    csrf = r.json()["csrf"]
    sid = r.cookies.get("syrus_session")
    assert sid
    client.cookies.set("syrus_session", sid)

    assert client.get("/v1/devices").status_code == 200
    body = {"device": "laptop", "capability": "system.info", "args": {}}
    assert client.post("/v1/tasks/direct", json=body).status_code == 403
    assert client.post("/v1/tasks/direct", json=body,
                       headers={"X-CSRF-Token": "wrong"}).status_code == 403
    accepted = client.post("/v1/tasks/direct", json=body, headers={"X-CSRF-Token": csrf})
    assert accepted.status_code == 202

    # Bearer-token clients (CLI) do not need CSRF.
    assert client.post("/v1/tasks/direct", json=body,
                       headers={"Authorization": f"Bearer {token}"}).status_code == 202

    assert client.post("/v1/session/logout", json={}).status_code == 200
    client.cookies.set("syrus_session", sid)
    assert client.get("/v1/devices").status_code == 401


def test_session_login_requires_valid_admin_token(client):
    assert client.post("/v1/session", headers={"Authorization": "Bearer wrong"}, json={}).status_code == 401
    assert client.get("/v1/devices").status_code == 401
