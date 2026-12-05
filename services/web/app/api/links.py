"""One-time profile links (/p/)."""
from __future__ import annotations

import html

from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse

from .. import pki
from ..share_links import (
    SHARE_CSP,
    SHARE_PAGES,
    XRAY_KEY_HEAD,
    XRAY_KEY_TAIL,
    share_base,
    share_content,
    share_errors,
    shared_link,
)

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
        content = content.decode()
        page = (XRAY_KEY_HEAD + '<textarea readonly rows="6" aria-label="Ключ Xray">' + html.escape(content) + "</textarea>"
                + pki.qr_svg(content, inline=True) + XRAY_KEY_TAIL)
        return HTMLResponse(page, headers={"Content-Security-Policy": SHARE_CSP})
    if kind == "relay":
        return Response(content, media_type="application/x-apple-aspen-config",
                        headers={"Content-Disposition": f'attachment; filename="{name}-relay.mobileconfig"'})
    return PlainTextResponse(content.decode(), media_type="application/x-openvpn-profile",
                             headers={"Content-Disposition": f'attachment; filename="{name}.ovpn"'})
