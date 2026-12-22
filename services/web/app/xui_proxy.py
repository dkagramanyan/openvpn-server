"""The 3x-ui panel at its base path on this website: HTTP and WebSocket requests under that path go
on to the panel at 127.0.0.1:XUI_PORT. PortalBoundary runs first, so through the reverse proxy
only the trusted networks get here. An administrator signed in to this UI is signed in to the panel
too, with the login services/xui/start.sh keeps; anyone else sees the panel's own login page."""
import asyncio
import json
import logging
import os
import secrets
import time
import urllib.error
import urllib.request

import anyio
from starlette.concurrency import run_in_threadpool
from starlette.requests import cookie_parser
from starlette.responses import JSONResponse, Response

from . import auth, xray
from .core import COOKIE as UI_COOKIE       # the UI's session never goes to the panel
from .core import db
from .pki import PkiError
from .settings import settings

log = logging.getLogger("access.xui")
PANEL_COOKIE = "3x-ui"              # the panel's session
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
              "trailers", "transfer-encoding", "upgrade", "content-length", "x-forwarded-for",
              "x-forwarded-proto", "x-forwarded-host", "x-real-ip", "forwarded"}


def base_path() -> str | None:
    try:
        base = xray._state()["base_path"]
    except (PkiError, KeyError, TypeError):
        return None
    return base if isinstance(base, str) and base.startswith("/") and base.endswith("/") and len(base) > 2 else None


def request_headers(scope) -> list[tuple[str, str]]:
    """The client's headers for the panel: no hop-by-hop headers, no UI session cookie, and the
    forwarding headers set by us (the client this UI resolved)."""
    out = []
    for key, value in scope.get("headers", []):
        name, text = key.decode("latin-1").lower(), value.decode("latin-1")
        if name in HOP_BY_HOP or name.startswith("sec-websocket-"):
            continue
        if name == "cookie":
            text = "; ".join(part.strip() for part in text.split(";")
                             if part.strip() and part.split("=", 1)[0].strip() != UI_COOKIE)
            if not text:
                continue
        out.append((name, text))
    client = (scope.get("client") or ("",))[0]
    out += [("x-forwarded-for", client), ("x-real-ip", client),
            ("x-forwarded-proto", "https" if scope.get("scheme") in ("https", "wss") else "http")]
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None          # the browser follows the panel's redirects itself


_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def _forward(method: str, url: str, headers: list[tuple[str, str]], body: bytes):
    request = urllib.request.Request(url, data=body or None, method=method)
    for name, value in headers:
        request.add_header(name.title(), value)
    try:
        answer = _opener.open(request, timeout=60)
    except urllib.error.HTTPError as answer_error:        # 3xx, 4xx and 5xx are answers too
        answer = answer_error
    with answer:
        return answer.status if hasattr(answer, "status") else answer.code, list(answer.headers.items()), answer.read()


REFUSED_WAIT = 1200                 # seconds: 3x-ui blocks an address for 15 minutes after 5 failures
_refused = (None, 0.0)              # a password the panel did not take, and when


def _sign_in(base: str, headers: list[tuple[str, str]]) -> list[str]:
    """The Set-Cookie headers of a new panel session, or [] when the panel does not take the kept login
    (changed in the panel, or two-factor login is on there)."""
    global _refused
    state = xray._state()
    if not state.get("password") or (state["password"] == _refused[0] and time.monotonic() - _refused[1] < REFUSED_WAIT):
        return []
    url, own = f"http://127.0.0.1:{settings.xui_port}{base}", [(n, v) for n, v in headers if n in ("host", "user-agent", "x-forwarded-for", "x-real-ip", "x-forwarded-proto")]
    _, answer, token = _forward("GET", url + "csrf-token", own, b"")
    cookies = [value.partition(";")[0] for name, value in answer if name.lower() == "set-cookie"]
    try:
        status, answer, body = _forward("POST", url + "login", own + [
            ("cookie", "; ".join(cookies)), ("x-csrf-token", json.loads(token)["obj"]), ("content-type", "application/json")],
            json.dumps({"username": state["username"], "password": state["password"]}).encode())
        accepted = status == 200 and json.loads(body).get("success")
    except (ValueError, KeyError):      # not the answers of 3x-ui 3.12
        accepted = False
    if not accepted:
        _refused = (state["password"], time.monotonic())
        log.warning("xui: the panel did not take the kept login (changed in the panel, or two-factor login is on)")
        return []
    return [value for name, value in answer if name.lower() == "set-cookie"]


def end_sessions() -> None:
    """End every panel session, by a new panel password: 3x-ui keeps no list of them. For a changed
    password of this UI, whose sessions opened the panel."""
    path = settings.openvpn_dir / "xui" / "openvpn-ui.json"
    try:
        state = xray._state()
        if not state.get("password"):
            return
        new = secrets.token_urlsafe(18)
        xray.call("POST", "panel/api/setting/updateUser", body={
            "oldUsername": state["username"], "oldPassword": state["password"], "newUsername": state["username"], "newPassword": new})
        draft = path.with_suffix(".tmp")
        with open(os.open(draft, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
            json.dump({**state, "password": new}, fh)
        os.replace(draft, path)
    except (PkiError, OSError) as exc:
        log.warning("xui: open sessions of the 3x-ui panel were not ended: %s", exc)


def _administrator(scope) -> bool:
    cookie = "; ".join(v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"cookie")
    return auth.get_session_user(db, cookie_parser(cookie).get(UI_COOKIE), settings.session_ttl) is not None


class PanelProxy:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        base = base_path() if scope["type"] in ("http", "websocket") else None
        if not base or not (scope["path"] + "/").startswith(base):
            await self.app(scope, receive, send)
            return
        target = scope.get("raw_path", scope["path"].encode()).decode("latin-1")
        if scope.get("query_string"):
            target += "?" + scope["query_string"].decode("latin-1")
        if scope["type"] == "websocket":
            await websocket(scope, receive, send, target)
        else:
            await http(scope, receive, send, target, base)


async def http(scope, receive, send, target, base):
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    try:
        status, headers, content = await run_in_threadpool(
            _forward, scope["method"], f"http://127.0.0.1:{settings.xui_port}{target}", request_headers(scope), body)
        # The panel's start page answers 200 only as the login page: with a session it leads on.
        if scope["method"] == "GET" and scope["path"] == base and status == 200 and await run_in_threadpool(_administrator, scope):
            cookies = await run_in_threadpool(_sign_in, base, request_headers(scope))
            if cookies:
                status, content = 303, b""
                headers = [("Location", base + "panel/"), ("Cache-Control", "no-store")] + [("Set-Cookie", c) for c in cookies]
    except (OSError, urllib.error.URLError):
        await JSONResponse({"detail": "The 3x-ui panel is not reachable"}, status_code=502)(scope, receive, send)
        return
    response = Response(content, status_code=status)
    for name, value in headers:
        if name.lower() not in HOP_BY_HOP:
            response.headers.append(name, value)
    await response(scope, receive, send)


async def websocket(scope, receive, send, target):
    from wsproto import ConnectionType, WSConnection
    from wsproto.connection import ConnectionState
    from wsproto.events import AcceptConnection, BytesMessage, CloseConnection, Ping, Request, TextMessage

    await receive()                                   # websocket.connect
    headers = request_headers(scope)
    host = next((value for name, value in headers if name == "host"), "127.0.0.1")
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", settings.xui_port)
    except OSError:
        await send({"type": "websocket.close", "code": 1011})
        return
    ws = WSConnection(ConnectionType.CLIENT)
    writer.write(ws.send(Request(host=host, target=target, subprotocols=list(scope.get("subprotocols", [])),
                                 extra_headers=[(n.encode(), v.encode("latin-1")) for n, v in headers if n != "host"])))
    accepted, pending = None, []         # pending: messages that came with the handshake answer
    while accepted is None:
        try:
            data = await asyncio.wait_for(reader.read(65536), 30)
        except asyncio.TimeoutError:
            data = b""
        if not data:
            break
        ws.receive_data(data)
        for event in ws.events():
            if accepted is None:         # the first event answers the handshake: accept or reject
                accepted = event if isinstance(event, AcceptConnection) else False
            elif accepted:
                pending.append(event)
    if not accepted:
        writer.close()
        await send({"type": "websocket.close", "code": 1011})
        return
    await send({"type": "websocket.accept", "subprotocol": accepted.subprotocol})

    parts = {TextMessage: [], BytesMessage: []}

    async def handle(event) -> bool:
        """False once the panel closed the connection."""
        if isinstance(event, (TextMessage, BytesMessage)):
            kind = type(event)
            parts[kind].append(event.data)
            if event.message_finished:
                joined = ("" if kind is TextMessage else b"").join(parts[kind])
                parts[kind].clear()
                await send({"type": "websocket.send", "text" if kind is TextMessage else "bytes": joined})
        elif isinstance(event, Ping):
            writer.write(ws.send(event.response()))
        elif isinstance(event, CloseConnection):
            if ws.state == ConnectionState.REMOTE_CLOSING:
                writer.write(ws.send(event.response()))
            await send({"type": "websocket.close", "code": event.code})
            return False
        return True

    async def from_panel():
        for event in pending:
            if not await handle(event):
                return
        while True:
            data = await reader.read(65536)
            ws.receive_data(data or None)
            for event in ws.events():
                if not await handle(event):
                    return
            if not data:
                await send({"type": "websocket.close", "code": 1011})
                return
            await writer.drain()

    async def from_browser():
        while True:
            message = await receive()
            if message["type"] == "websocket.disconnect":
                if ws.state == ConnectionState.OPEN:
                    writer.write(ws.send(CloseConnection(code=message.get("code", 1000))))
                return
            if message.get("text") is not None:
                writer.write(ws.send(TextMessage(data=message["text"])))
            elif message.get("bytes") is not None:
                writer.write(ws.send(BytesMessage(data=message["bytes"])))
            await writer.drain()

    try:
        async with anyio.create_task_group() as group:
            async def until_one_ends(pump):
                await pump()
                group.cancel_scope.cancel()          # either side ended: stop the other
            group.start_soon(until_one_ends, from_panel)
            group.start_soon(until_one_ends, from_browser)
    finally:
        writer.close()
