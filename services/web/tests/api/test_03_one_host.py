"""One public hostname: links for anyone, admin pages for trusted networks, the 3x-ui panel."""
import copy
import json
import threading

import pytest
from app.main import app
from fastapi.testclient import TestClient

from .env import TMP, H


def test_public_link_address_answers_only_links_and_enrolment_even_for_admin(client):
    restricted = {'X-OpenVPN-Portal-Only': '1'}
    for path in ('/', '/portal', '/api/me', '/api/clients', '/api/settings', '/api/relay/status', '/internal/relay-sign',
                 '/static/app.js', '/api/portal'):
        assert client.get(path, headers=restricted).status_code == 404, path
    # The header only restricts: a client's own value, alone or before the proxy's, does not lift it.
    for headers in ({'X-OpenVPN-Portal-Only': '0'}, [('X-OpenVPN-Portal-Only', '0'), ('X-OpenVPN-Portal-Only', '1')]):
        assert client.get('/api/clients', headers=headers).status_code == 404
        assert client.post('/api/login', json={'username': 'admin', 'password': 'x'}, headers=headers).status_code == 404
    assert client.get('/api/clients').status_code == 200


PROXY_CONFIG = {"proxy_cidrs": ["192.0.2.1/32"], "gateway": {"trusted_cidrs": ["198.51.100.0/24"]}}


def boundary_404(response) -> bool:
    return response.status_code == 404 and response.headers["content-type"].startswith("application/json") \
        and response.json() == {"detail": "Not found"}


def test_admin_pages_through_the_proxy_answer_only_trusted_networks(client, monkeypatch):
    from app.settings import settings
    from starlette.websockets import WebSocketDisconnect
    config = copy.deepcopy(PROXY_CONFIG)
    monkeypatch.setattr(settings, "read_network", lambda: config)
    proxy = TestClient(app, client=("192.0.2.1", 50000))
    trusted, outside = {"X-Forwarded-For": "198.51.100.7"}, {"X-Forwarded-For": "203.0.113.9"}
    assert proxy.get("/", headers=trusted).status_code == 200
    assert proxy.get("/api/me", headers=trusted).status_code == 401           # past the boundary: sign-in decides
    for path in ("/", "/api/me", "/static/app.js", "/healthz"):
        assert boundary_404(proxy.get(path, headers=outside)), path
    assert boundary_404(proxy.post("/api/login", json={"username": "admin", "password": "test-password"}, headers={**H, **outside}))
    # Links stay public: /p/ gets past the boundary (an unknown link is an HTML page, not the boundary's 404).
    assert proxy.get("/p/unknown-token", headers=outside).headers["content-type"].startswith("text/html")
    # A client's own X-Forwarded-For before the proxy's does not make it trusted.
    assert boundary_404(proxy.get("/", headers={"X-Forwarded-For": "198.51.100.7, 203.0.113.9"}))
    # From the proxy without X-Forwarded-For (X-Real-IP alone): unclear, so restricted.
    assert boundary_404(proxy.get("/", headers={"X-Real-IP": "198.51.100.7"}))
    # A proxy that is not a gateway address: its clients cannot be told apart, so nothing is trusted.
    assert boundary_404(TestClient(app, client=("192.0.2.50", 50000)).get("/", headers=trusted))
    # Straight to this server (no forwarding headers): as before.
    assert TestClient(app, client=("192.0.2.50", 50000)).get("/").status_code == 200
    with pytest.raises(WebSocketDisconnect) as closed:
        with proxy.websocket_connect("/anything", headers=outside):
            pass
    assert closed.value.code == 1008
    config["gateway"]["trusted_cidrs"] = []                                      # no trusted networks: links only
    assert boundary_404(proxy.get("/", headers=trusted))
    # An admin cookie does not help from outside.
    assert boundary_404(client.get("/api/clients", headers={"X-Forwarded-For": "198.51.100.7"}))


class PanelServer:
    """A stand-in for 3x-ui on 127.0.0.1: echoes HTTP requests and WebSocket text messages."""
    def __init__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        panel = self
        self.seen = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                if self.headers.get("Upgrade", "").lower() == "websocket":
                    return panel.websocket(self)
                panel.seen.append((self.command, self.path, dict(self.headers), b""))
                if self.path.endswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/AbC123xyz/panel/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"panel page"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "3x-ui=one; Path=/AbC123xyz/")
                self.send_header("Set-Cookie", "lang=en; Path=/")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                panel.seen.append((self.command, self.path, dict(self.headers), body))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "11")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def websocket(self, handler):
        from wsproto import ConnectionType, WSConnection
        from wsproto.events import AcceptConnection, CloseConnection, Request, TextMessage
        lines = [handler.requestline] + [f"{k}: {v}" for k, v in handler.headers.items()]
        ws = WSConnection(ConnectionType.SERVER)
        ws.receive_data(("\r\n".join(lines) + "\r\n\r\n").encode())
        sock = handler.connection
        while True:
            for event in ws.events():
                if isinstance(event, Request):
                    self.seen.append(("WS", event.target, dict(handler.headers), b""))
                    sock.sendall(ws.send(AcceptConnection()))
                    sock.sendall(ws.send(TextMessage(data="hello from the panel")))
                elif isinstance(event, TextMessage):
                    sock.sendall(ws.send(TextMessage(data="echo:" + event.data)))
                elif isinstance(event, CloseConnection):
                    sock.sendall(ws.send(event.response()))
                    return
            data = sock.recv(65536)
            if not data:
                return
            ws.receive_data(data)

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_the_3x_ui_panel_is_served_at_its_path_through_the_ui(client, monkeypatch):
    from app.settings import settings
    panel = PanelServer()
    state = TMP / "xui" / "openvpn-ui.json"
    monkeypatch.setattr(settings, "xui_port", panel.port)
    try:
        state.parent.mkdir(exist_ok=True)
        state.write_text(json.dumps({"base_path": "/AbC123xyz/", "token": "t"}))
        client.cookies.set("3x-ui", "session-of-the-panel")
        page = client.get("/AbC123xyz/panel/?tab=1", headers={"Origin": "https://access.example.test"})
        assert page.status_code == 200 and page.text == "panel page"
        assert page.headers.get_list("set-cookie") == ["3x-ui=one; Path=/AbC123xyz/", "lang=en; Path=/"]
        assert "content-security-policy" not in page.headers                    # the panel's own pages
        method, path, headers, _ = panel.seen[-1]
        assert (method, path) == ("GET", "/AbC123xyz/panel/?tab=1")
        assert "ovpn_session" not in headers.get("Cookie", "") and "3x-ui=session-of-the-panel" in headers["Cookie"]
        assert headers["X-Forwarded-For"] == "testclient"
        posted = client.post("/AbC123xyz/login", data={"username": "u", "password": "p"})
        assert posted.json() == {"ok": True} and panel.seen[-1][3] == b"username=u&password=p"
        moved = client.get("/AbC123xyz/redirect", follow_redirects=False)
        assert moved.status_code == 302 and moved.headers["location"] == "/AbC123xyz/panel/"
        with client.websocket_connect("/AbC123xyz/ws") as ws:
            assert ws.receive_text() == "hello from the panel"
            ws.send_text("ping")
            assert ws.receive_text() == "echo:ping"
        assert panel.seen[-1][:2] == ("WS", "/AbC123xyz/ws")
        assert "ovpn_session" not in panel.seen[-1][2].get("Cookie", "")
        # Other paths are the UI's own; outside the trusted networks the panel is hidden too.
        count = len(panel.seen)
        client.get("/AbC123xyzother")
        assert len(panel.seen) == count
        monkeypatch.setattr(settings, "read_network", lambda: copy.deepcopy(PROXY_CONFIG))
        proxy = TestClient(app, client=("192.0.2.1", 50000))
        assert boundary_404(proxy.get("/AbC123xyz/panel/", headers={"X-Forwarded-For": "203.0.113.9"}))
        assert proxy.get("/AbC123xyz/panel/", headers={"X-Forwarded-For": "198.51.100.7"}).text == "panel page"
        assert panel.seen[-1][2]["X-Forwarded-For"] == "198.51.100.7"
        panel.close()
        assert client.get("/AbC123xyz/panel/").status_code == 502                  # 3x-ui down
    finally:
        client.cookies.delete("3x-ui")
        state.unlink(missing_ok=True)
        panel.close()


class LoginPanel:
    """3x-ui's start page, CSRF token and login, as xui_proxy asks them (shapes of 3.12)."""
    def __init__(self, password):
        self.password, self.logins = password, []

    def __call__(self, method, url, headers, body):
        path, sent = url.split("/AbC123xyz/")[1], dict(headers)
        if path == "csrf-token":
            return 200, [("Set-Cookie", "3x-ui=anonymous; Path=/AbC123xyz/; HttpOnly")], b'{"success":true,"obj":"csrf"}'
        if path == "login":
            assert sent["x-csrf-token"] == "csrf" and sent["cookie"] == "3x-ui=anonymous" and sent["x-forwarded-for"]
            self.logins.append(json.loads(body))
            ok = self.logins[-1] == {"username": "admin-x", "password": self.password}
            return 200, [("Set-Cookie", "3x-ui=signed-in; Path=/AbC123xyz/; HttpOnly")] if ok else [], json.dumps({"success": ok}).encode()
        if path == "" and "3x-ui=signed-in" in sent.get("cookie", ""):
            return 307, [("Location", "/AbC123xyz/panel/")], b""
        return 200, [("Content-Type", "text/html")], b"login page" if path == "" else b"panel page"


def test_an_administrator_is_signed_in_to_the_3x_ui_panel(client, monkeypatch):
    from app import xui_proxy
    panel = LoginPanel("right")
    monkeypatch.setattr(xui_proxy, "_forward", panel)
    monkeypatch.setattr(xui_proxy, "_refused", (None, 0.0))
    state = TMP / "xui" / "openvpn-ui.json"
    state.parent.mkdir(exist_ok=True)

    def login(password):
        state.write_text(json.dumps({"base_path": "/AbC123xyz/", "token": "t", "username": "admin-x", **password}))
    try:
        login({"password": "right"})
        r = client.get("/AbC123xyz/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/AbC123xyz/panel/" and r.headers["cache-control"] == "no-store"
        assert "3x-ui=signed-in" in r.headers["set-cookie"] and "anonymous" not in r.headers["set-cookie"]
        assert client.get("/AbC123xyz/", follow_redirects=False).status_code == 307 and len(panel.logins) == 1      # a session: the panel's own answer
        client.cookies.delete("3x-ui")
        # Without a session of this UI: the login page, and no attempt.
        stranger = TestClient(app)
        for cookies in ({}, {"ovpn_session": "made-up"}):
            r = stranger.get("/AbC123xyz/", cookies=cookies)
            assert r.text == "login page" and "set-cookie" not in r.headers and len(panel.logins) == 1
        # The login was changed in the panel: one attempt, then the login page (3x-ui blocks an address after a few).
        panel.password = "changed"
        for _ in range(3):
            assert client.get("/AbC123xyz/").text == "login page"
        assert len(panel.logins) == 2
        monkeypatch.setattr(xui_proxy, "_refused", (xui_proxy._refused[0], xui_proxy._refused[1] - xui_proxy.REFUSED_WAIT))
        assert client.get("/AbC123xyz/").text == "login page" and len(panel.logins) == 3        # later once more: it may have been a block
        login({})                       # two-factor login: start.sh kept none
        assert client.get("/AbC123xyz/").text == "login page" and len(panel.logins) == 3
        # Signing out here ends the panel's session in this browser too.
        other = TestClient(app)
        out = other.post("/api/logout", headers=H).headers.get_list("set-cookie")
        assert any(c.startswith('3x-ui=""') and "Path=/AbC123xyz/" in c and "Max-Age=0" in c for c in out)
    finally:
        client.cookies.delete("3x-ui") if "3x-ui" in client.cookies else None
        state.unlink(missing_ok=True)


def test_a_new_password_ends_the_sessions_of_the_3x_ui_panel(client, monkeypatch):
    from app import pki, xray
    state, sent = TMP / "xui" / "openvpn-ui.json", []
    state.parent.mkdir(exist_ok=True)

    def call(method, path, body=None, **kwargs):
        sent.append((path, body))
        if body["oldPassword"] == "changed in the panel":
            raise pki.PkiError("3x-ui: wrong password")

    def change():
        assert client.post("/api/me/password", json={"current": "test-password", "new": "test-password"}, headers=H).status_code == 200
        return json.loads(state.read_text())
    monkeypatch.setattr(xray, "call", call)
    try:
        kept = {"base_path": "/AbC123xyz/", "token": "t", "username": "admin-x"}
        state.write_text(json.dumps({**kept, "password": "old"}))
        new = change()
        assert {k: v for k, v in new.items() if k != "password"} == kept and len(new["password"]) == 24
        assert sent == [("panel/api/setting/updateUser", {"oldUsername": "admin-x", "oldPassword": "old", "newUsername": "admin-x", "newPassword": new["password"]})]
        assert state.stat().st_mode & 0o777 == 0o600 and not state.with_suffix(".tmp").exists()
        # A login that is not ours to change: the password of this UI changes all the same.
        for password in ("changed in the panel", ""):
            state.write_text(json.dumps({**kept, "password": password}))
            assert change()["password"] == password
        assert len(sent) == 2
    finally:
        state.unlink(missing_ok=True)
