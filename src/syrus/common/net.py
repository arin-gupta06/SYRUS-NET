"""Network endpoint validation. Remote control traffic must use TLS."""
from __future__ import annotations

from urllib.parse import urlsplit

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class InsecureEndpoint(ValueError):
    pass


def validate_server_url(url: str, *, allow_http_loopback: bool = True) -> str:
    """Return a normalised server URL, rejecting plaintext non-loopback endpoints.

    A local development control plane may use HTTP on loopback. Any address that can leave
    the machine (including a LAN hostname) must use HTTPS; the agent uses the same endpoint
    for its authenticated WebSocket session.
    """
    url = url.strip().rstrip("/")
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise InsecureEndpoint("server URL must be an absolute http(s) URL")
    if p.username or p.password or p.query or p.fragment:
        raise InsecureEndpoint("server URL must not contain credentials, query or fragment")
    if p.scheme == "http" and not (allow_http_loopback and p.hostname.lower() in LOOPBACK_HOSTS):
        raise InsecureEndpoint(
            f"refusing plaintext control-plane endpoint {url!r}; use HTTPS for non-loopback devices"
        )
    return url


def websocket_url(server: str) -> str:
    p = urlsplit(validate_server_url(server))
    scheme = "wss" if p.scheme == "https" else "ws"
    return f"{scheme}://{p.netloc}/v1/agent/ws"
