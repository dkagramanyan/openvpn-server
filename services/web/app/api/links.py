"""One-time profile links (/p/) and the clients' Xray links (/s/)."""
from __future__ import annotations

import html

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from .. import xray_link
from ..core import db, limiter
from ..pki import PkiError
from ..share_links import (
    SHARE_CSP,
    SHARE_PAGES,
    share_base,
    share_content,
    share_errors,
    shared_link,
    xray_page,
)
from ..web import client_ip

router = APIRouter()


@router.get("/p/{token}")
@share_errors
def shared_profile_page(token: str, request: Request):
    """Public: the page behind a one-time link. It only offers the profile, so that a messenger
    fetching the link for a preview does not use the link up. /p/ is the only path meant to be
    exposed by a proxy."""
    _, kind = shared_link(token, request)
    url = f"{share_base(request)[0]}/p/{token}/download"
    page = SHARE_PAGES[kind].replace("IMPORT_URL", html.escape("openvpn://import-profile/" + url, quote=True)).replace(
        "DOWNLOAD_URL", html.escape(url, quote=True))
    return HTMLResponse(page, headers={"Content-Security-Policy": SHARE_CSP})


@router.get("/p/{token}/download")
@share_errors
def shared_profile(token: str, request: Request):
    """Public: the profile itself, once (the same file again for SHARE_GRACE seconds)."""
    name, kind = shared_link(token, request)
    content = share_content(token, name, kind, request)
    if kind == "xray":
        return HTMLResponse(xray_page(content.decode()), headers={"Content-Security-Policy": SHARE_CSP})
    if kind == "relay":
        return Response(content, media_type="application/x-apple-aspen-config",
                        headers={"Content-Disposition": f'attachment; filename="{name}-relay.mobileconfig"'})
    return PlainTextResponse(content.decode(), media_type="application/x-openvpn-profile",
                             headers={"Content-Disposition": f'attachment; filename="{name}.ovpn"'})


@router.get("/s/{token}")
def xray_subscription(token: str, request: Request):
    """Public: the client's Xray link. An app gets its keys, a browser the page that says how to add it."""
    key = f"xray-link|{client_ip(request)}"
    wait = limiter.attempt(key)
    if wait:
        raise HTTPException(429, f"Too many attempts, try again in {wait}s", headers={"Retry-After": str(wait)})
    row = xray_link.find(db, token)
    if row is None:
        raise HTTPException(404, "No such link")
    limiter.success(key)
    if not {"x-hwid", "x-device-id"} & set(request.headers.keys()) and "text/html" in request.headers.get("accept", ""):
        return HTMLResponse(xray_page(f"{share_base(request)[0]}/s/{token}"), headers={"Content-Security-Policy": SHARE_CSP})
    try:
        text, headers = xray_link.content(db, row, request.headers)
    except PkiError as exc:
        # 403 and 503 are no list: the app keeps the servers it has.
        raise HTTPException(503 if str(exc).startswith("3x-ui") else 403, "Not available now") from None
    title = "base64:" + xray_link.encoded(("VPN · " + row["client_name"])[:25])       # the apps show 25 characters
    return PlainTextResponse(xray_link.encoded(text), headers={"profile-title": title, **headers})
