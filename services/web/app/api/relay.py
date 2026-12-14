"""Admin API: relay."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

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
            "session_idle_seconds": relay_history.IDLE_SECONDS}


@router.get("/api/relay/log")
def relay_log(lines: int = 300, user: dict[str, Any] = Authed):
    return PlainTextResponse(relay_services.runtime_log(max(10, min(lines, 1000))))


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
    config = relay.save_settings(db, body)
    event("relay_settings_changed", user)
    return config


@router.post("/api/relay/authorize")
def authorize_relay(request: Request):
    # Machine endpoint: a relay credential, never an admin cookie, authorizes it.
    policy, reason, client = relay.check(db, request.headers.get("authorization", ""))
    if policy is None:
        return JSONResponse({"detail": "Relay access denied", "reason": reason, "client": client}, status_code=403)
    return policy
