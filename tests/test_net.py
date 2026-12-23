import pytest

from syrus.common.net import InsecureEndpoint, validate_server_url, websocket_url


@pytest.mark.parametrize("url", [
    "https://server.lan:8443",
    "https://192.168.1.10:8443/",
    "http://localhost:8443",
    "http://127.0.0.1:8443",
    "http://[::1]:8443",
])
def test_allowed_endpoints(url):
    assert validate_server_url(url)


@pytest.mark.parametrize("url", [
    "http://192.168.1.10:8443",
    "http://server.lan:8443",
    "ftp://server.lan",
    "https://user:pass@server.lan",
    "https://server.lan/path?x=1",
])
def test_rejects_insecure_or_malformed_endpoints(url):
    with pytest.raises(InsecureEndpoint):
        validate_server_url(url)


def test_websocket_scheme_matches_transport():
    assert websocket_url("https://server.lan:8443").startswith("wss://")
    assert websocket_url("http://127.0.0.1:8443").startswith("ws://")
