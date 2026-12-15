"""Admin API: relay."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel

from .. import relay, relay_history, relay_services
from ..core import db
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/relay/settings")
def get_relay_settings(user: dict[str, Any] = Authed):
    return relay.get_settings(db)


@router.get("/api/relay/status")
def relay_status(user: dict[str, Any] = Authed):
    return {**relay_services.runtime_status(), "sessions": relay_history.sessions(db),
            "session_idle_seconds": relay_history.IDLE_SECONDS, "debug": relay_services.debug_wanted(db)}


class RelayDebug(BaseModel):
    debug: bool


@router.put("/api/relay/debug", dependencies=[Csrf])
def put_relay_debug(body: RelayDebug, user: dict[str, Any] = Authed):
    """The complete relay log on or off, at once and without a restart."""
    db.set_setting("relay_debug", "1" if body.debug else "0")
    event("relay_debug_changed", user, detail="on" if body.debug else "off")
    return {"debug": body.debug, "applied": relay_services.set_runtime_debug(body.debug)}


@router.get("/api/relay/signing")
def relay_signing(user: dict[str, Any] = Authed):
    return relay_services.signing_status(db)


@router.put("/api/relay/signing", dependencies=[Csrf])
def save_relay_signing(body: relay_services.SigningSettings, user: dict[str, Any] = Authed):
    status = relay_services.save_signing(db, body)
    event("relay_signing_changed", user)  # No URL/token/profile contents in audit detail.
    return status


@router.put("/api/relay/settings", dependencies=[Csrf])
def put_relay_settings(body: relay.RelaySettings, user: dict[str, Any] = Authed):
    if body.devices and "devices" in body.model_fields_set and not relay.get_settings(db)["devices"]:
        relay.device_self_test(db, {**relay.get_settings(db), **body.model_dump(exclude_unset=True)})
    relay.check_settings(db, body)
    config = relay.save_settings(db, body)
    event("relay_settings_changed", user)
    return config

