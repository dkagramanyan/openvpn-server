"""The relay and 3x-ui logs on the Relay and 3x-ui pages (5.3)."""
import io
from urllib.error import URLError

from app import relay_services, xray
from app.pki import PkiError


def test_relay_log_reads_the_relay_admin_port_only(client, monkeypatch):
    asked = []

    class Opener:
        def open(self, url, timeout):
            asked.append(url)
            return io.BytesIO(b"2026/12/15 10:00:00 Apple Network Relay HTTP/2 listening on [::]:8443\n")

    monkeypatch.setattr(relay_services, "build_opener", lambda *handlers: Opener())
    r = client.get("/api/relay/log?lines=5000")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert "HTTP/2 listening" in r.text
    assert asked == ["http://127.0.0.1:8446/log?lines=1000"]           # fixed address, clamped count

    def down(*handlers):
        raise URLError("connection refused")
    monkeypatch.setattr(relay_services, "build_opener", down)
    r = client.get("/api/relay/log")
    assert r.status_code == 400 and "relay is not reachable" in r.json()["detail"]


def test_xray_log_is_the_panel_log_oldest_first(client, monkeypatch):
    asked = []

    def call(method, path, body=None, form=None, host=None):
        asked.append((method, path, form))
        return ["2026/12/15 10:00:02 WARNING - XRAY: core: Xray 26.10.21 started",     # 3x-ui: newest first
                "2026/12/15 10:00:01 INFO - Web server running HTTP on [::]:2053"]
    monkeypatch.setattr(xray, "call", call)
    r = client.get("/api/xray/log?lines=99999")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert r.text.splitlines() == ["2026/12/15 10:00:01 INFO - Web server running HTTP on [::]:2053",
                                   "2026/12/15 10:00:02 WARNING - XRAY: core: Xray 26.10.21 started"]
    # Without "level" 3x-ui answers nothing.
    assert asked == [("POST", "panel/api/server/logs/2000", {"level": "info"})]

    def unreachable(*args, **kwargs):
        raise PkiError("3x-ui is not reachable: refused")
    monkeypatch.setattr(xray, "call", unreachable)
    r = client.get("/api/xray/log")
    assert r.status_code == 400 and r.json()["detail"] == "3x-ui is not reachable: refused"


def test_logs_need_an_admin_session(client):
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        assert client.get("/api/relay/log").status_code == 401
        assert client.get("/api/xray/log").status_code == 401
    finally:
        client.cookies.update(cookies)
