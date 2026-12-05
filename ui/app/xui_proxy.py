"""The 3x-ui panel at its base path on this website: HTTP and WebSocket requests under that path go
on to the panel at 127.0.0.1:XUI_PORT. PortalBoundary runs first, so through the reverse proxy
only the trusted networks get here; the panel keeps its own login."""
import asyncio
import urllib.error
import urllib.request

import anyio
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

from . import xray
from .pki import PkiError
from .settings import settings

UI_COOKIE = "ovpn_session"          # main.COOKIE: the UI's session never goes to the panel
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
            await http(scope, receive, send, target)


async def http(scope, receive, send, target):
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    try:
        status, headers, content = await run_in_threadpool(
            _forward, scope["method"], f"http://127.0.0.1:{settings.xui_port}{target}", request_headers(scope), body)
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
