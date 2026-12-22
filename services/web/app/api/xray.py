"""Admin API: xray."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from .. import network, xray
from ..core import db
from ..pki import PkiError
from ..schemas import XrayBody, XrayProtocolBody
from ..settings import settings
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/xray/settings")
def get_xray_settings(user: dict[str, Any] = Authed):
    """The saved choice, and what 3x-ui offers (or why it cannot be asked)."""
    try:
        inbounds, error = [{**row, "title": xray.title(row)} for row in xray.inbounds()], None
    except PkiError as exc:
        inbounds, error = [], str(exc)
    xui = xray.panel(network.get_settings(db)["gateway"])
    return {**xray.get_settings(db), "inbounds": inbounds, "error": error, "panel_url": xui["url"] if xui else None}


@router.put("/api/xray/settings", dependencies=[Csrf])
def set_xray_settings(body: XrayBody, user: dict[str, Any] = Authed):
    saved = xray.save_settings(db, body.enabled, body.inbound_ids)
    xray.reconcile(db)          # the routing rule now, not in an hour
    event("xray_settings_changed", user, None, "on" if body.enabled else "off")
    return saved


@router.post("/api/xray/protocols", dependencies=[Csrf])
def add_xray_protocol(body: XrayProtocolBody, user: dict[str, Any] = Authed):
    """A new inbound in 3x-ui with keys and settings made here, given to every client."""
    saved = xray.add_protocol(db, body.kind, body.port, settings.relay_cert_domain)
    xray.reconcile(db)          # the routing rule first, then the clients' keys
    event("xray_protocol_added", user, None, f"{body.kind}, port {body.port}")
    return saved
