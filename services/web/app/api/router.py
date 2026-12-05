"""Admin API: router."""
from __future__ import annotations

import json
import subprocess
from typing import Any

from fastapi import APIRouter, HTTPException

from .. import sections
from ..core import db, log, section_collector
from ..schemas import RouterBody, RouterKeyBody
from ..web import Authed, Csrf, event

router = APIRouter()


def router_status() -> dict[str, Any]:
    config = sections.get_router(db)
    status = section_collector.status
    pending = db.one("SELECT COUNT(*) AS n, MIN(queued_at) AS oldest FROM section_pending")
    return {"address": config.get("address", ""), "key": sections.key_path().is_file(),
            "line": sections.authorized_line(), "command": sections.router_command(), "last_ok": status.get("last_ok"), "last_error": status.get("last_error"),
            "error": status.get("error"), "agent": status.get("agent"), "sections": section_collector.sections,
            "subnets": len(section_collector.ranges) if section_collector.ranges is not None else None,
            "pending": int(pending["n"]) if pending else 0, "unmapped": status.get("unmapped", 0)}


@router.get("/api/router")
def get_router(user: dict[str, Any] = Authed):
    return router_status()


@router.put("/api/router", dependencies=[Csrf])
def put_router(body: RouterBody, user: dict[str, Any] = Authed):
    try:
        address = sections.validate_address(body.address)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    db.set_setting("router_sections", json.dumps({"address": address}))
    event("router_sections_changed", user, detail=address or "off")
    if address and not sections.key_path().is_file():      # the command for the router is ready at once
        try:
            sections.create_key()
            event("router_key_created", user)
        except (OSError, ValueError, subprocess.SubprocessError):
            log.warning("could not create the router key")
    return router_status()


@router.post("/api/router/key", dependencies=[Csrf])
def create_router_key(body: RouterKeyBody, user: dict[str, Any] = Authed):
    """A new key for the router lookup. Only the public half and its authorized_keys line leave the server."""
    try:
        sections.create_key(replace=body.replace)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from None
    except (OSError, subprocess.SubprocessError):
        raise HTTPException(500, "Could not create the key (is ssh-keygen installed?)") from None
    event("router_key_created", user)
    return router_status()


@router.post("/api/router/test", dependencies=[Csrf])
def test_router(user: dict[str, Any] = Authed):
    address = sections.get_router(db).get("address")
    if not address:
        raise HTTPException(400, "Set the router address first")
    try:
        data = sections.ssh_call(address, {"domains": [], "addresses": [], "subnets": True})
    except sections.SectionsUnavailable as exc:
        return {"ok": False, "error": str(exc)}
    names = [s for s in data.get("sections") or [] if isinstance(s, str)]
    return {"ok": True, "agent": data.get("agent"), "sections": names, "subnets": len(data.get("subnets") or []), "boot_id": bool(data.get("boot_id"))}
