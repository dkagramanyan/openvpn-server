"""Admin API: xray."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from .. import xray
from ..core import db
from ..pki import PkiError
from ..schemas import XrayBody
from ..settings import settings
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/xray/settings")
def get_xray_settings(user: dict[str, Any] = Authed):
    """On or off, and what 3x-ui has for clients (or why it cannot be asked). missing: ready-made
    protocols it does not have; note: why those with our own certificate cannot be added."""
    try:
        rows, error = xray.inbounds(), None
    except PkiError as exc:
        rows, error = [], str(exc)
    missing = [] if error else xray.missing(rows)
    note = xray.no_certificate(settings.relay_cert_domain) if set(xray.OWN_CERTIFICATE) & set(missing) else None
    return {**xray.get_settings(db), "error": error, "note": note,
            "inbounds": [{**row, "title": xray.title(row)} for row in rows if row["protocol"] in xray.SHARED],
            "missing": [xray.READY_MADE[kind][0] for kind in missing if not (kind in xray.OWN_CERTIFICATE and note)]}


@router.put("/api/xray/settings", dependencies=[Csrf])
def set_xray_settings(body: XrayBody, user: dict[str, Any] = Authed):
    saved = xray.save_settings(db, body.enabled, settings.relay_cert_domain)
    xray.reconcile(db)          # the routing rule now, not in an hour
    event("xray_settings_changed", user, None, "on" if body.enabled else "off")
    return saved


@router.post("/api/xray/protocols", dependencies=[Csrf])
def add_missing_protocols(user: dict[str, Any] = Authed):
    """The ready-made protocols 3x-ui does not have."""
    added = xray.add_missing(settings.relay_cert_domain)
    xray.reconcile(db)          # the routing rule first, then the clients' keys
    for text in added:
        event("xray_protocol_added", user, None, text)
    return {"added": added}
