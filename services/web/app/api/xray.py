"""Admin API: xray."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from fastapi.responses import PlainTextResponse

from .. import network, xray
from ..core import db
from ..pki import PkiError
from ..schemas import XrayBody
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/xray/settings")
def get_xray_settings(user: dict[str, Any] = Authed):
    """The saved choice, and what 3x-ui offers (or why it cannot be asked)."""
    try:
        inbounds, error = xray.inbounds(), None
    except PkiError as exc:
        inbounds, error = [], str(exc)
    xui = xray.panel(network.get_settings(db)["gateway"])
    return {**xray.get_settings(db), "inbounds": inbounds, "error": error, "panel_url": xui["url"] if xui else None}


@router.put("/api/xray/settings", dependencies=[Csrf])
def set_xray_settings(body: XrayBody, user: dict[str, Any] = Authed):
    saved = xray.save_settings(db, body.enabled, body.inbound_id)
    xray.reconcile(db)          # the routing rule now, not in an hour
    event("xray_settings_changed", user, None, "on" if body.enabled else "off")
    return saved


@router.get("/api/xray/log")
def xray_log(lines: int = 300, user: dict[str, Any] = Authed):
    """The 3x-ui panel log (Xray's warnings and errors included). The Xray access log stays off."""
    return PlainTextResponse(xray.panel_log(max(10, min(lines, 2000))))
