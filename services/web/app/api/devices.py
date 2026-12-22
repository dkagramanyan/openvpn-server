"""Admin API: devices."""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from .. import configs, core, pki, relay, relay_devices, relay_history, relay_services, share_links, xray, xray_link
from ..clients_view import find_client
from ..core import db, log
from ..db import RELAY_FLOW_RETENTION
from ..schemas import XrayLinkBody
from ..web import Authed, Csrf, event, profile_download_csrf, profile_download_token

router = APIRouter()


@router.get("/api/clients/{name}/relay-flows")
def client_relay_flows(name: str, limit: int = 100, offset: int = 0, q: str = "", user: dict[str, Any] = Authed):
    """The client's saved relay connections (kept 7 days), newest first, and the open ones."""
    pki.validate_name(name)
    total, rows = relay_history.flows(db, name, q=q.strip()[:253], limit=max(1, min(limit, 500)), offset=max(0, offset))
    status = relay_services.runtime_status(client=name)
    return {"total": total, "flows": rows, "retention_days": RELAY_FLOW_RETENTION // 86400,
            "ready": bool(status.get("ready")),
            "active": [f for f in status.get("active", []) if f.get("client") == name]}


@router.get("/api/clients/{name}/relay-download")
def relay_download_form(name: str, request: Request, user: dict[str, Any] = Authed):
    find_client(name)
    path = "/api/clients/" + name + "/relay.mobileconfig"
    return {"url": path, "csrf": profile_download_token(request, path)}


@router.post("/api/clients/{name}/relay.mobileconfig", dependencies=[Depends(profile_download_csrf)])
def download_relay_profile(name: str, user: dict[str, Any] = Authed):
    find_client(name)
    content = relay.profile(db, name)
    event("relay_profile_downloaded", user, name)
    return Response(content, media_type="application/x-apple-aspen-config",
                    headers={"Content-Disposition": f'attachment; filename="{name}-relay.mobileconfig"', "Cache-Control": "no-store", "X-Profile-Signed": "false" if content.startswith(b"<?xml") else "true"})


@router.delete("/api/clients/{name}/relay", dependencies=[Csrf])
def revoke_relay(name: str, user: dict[str, Any] = Authed):
    find_client(name)
    relay.revoke(db, name)
    event("relay_access_revoked", user, name)
    return {"ok": True}


@router.get("/api/clients/{name}/relay-devices")
def relay_device_list(name: str, user: dict[str, Any] = Authed):
    """The client's device-bound relay profiles, and whether its unbound profiles still work."""
    find_client(name)
    config = relay.get_settings(db)
    online = xray.online_keys() if xray.enabled(db) else None
    return {"bound": config["devices"], "limit": configs.limit(db, name), "default_limit": configs.default_limit(db),
            "own_limit": configs.override(db, name), "used": configs.used(db, name),
            "shared": relay.has_shared(db, name), "devices": relay_devices.listing(db, name),
            "xray": xray.enabled(db), "xray_keys": [{**k, "online": None if online is None else k["id"] in online} for k in xray.keys(db, name)]}


@router.post("/api/clients/{name}/xray-link", dependencies=[Csrf])
def show_xray_link(name: str, body: XrayLinkBody, request: Request, user: dict[str, Any] = Authed):
    """The client's Xray link. renew: a new one; devices already added keep working."""
    row = find_client(name)
    if row["state"] != "valid":
        raise HTTPException(400, "Only a client with a valid certificate gets an Xray link")
    if not xray.enabled(db):
        raise HTTPException(400, "Xray is off (3x-ui → Settings)")
    if body.renew:
        xray_link.close(db, name)
    url, public = share_links.xray_url(name, request)
    event("xray_link_renewed" if body.renew else "xray_link_shown", user, name)
    return {"url": url, "public": public, "qr_svg": pki.qr_svg(url)}


@router.post("/api/clients/{name}/xray-keys", dependencies=[Csrf])
def new_xray_key(name: str, user: dict[str, Any] = Authed):
    """A single Xray key, for an app that cannot use the client's link, shown with its QR code."""
    row = find_client(name)
    if row["state"] != "valid":
        raise HTTPException(400, "Only a client with a valid certificate gets Xray keys")
    link = xray.link(db, name)
    event("xray_key_issued", user, name)
    return {"link": link, "qr_svg": pki.qr_svg(link)}


@router.get("/api/clients/{name}/xray-keys/{key}")
def show_xray_key(name: str, key: str, user: dict[str, Any] = Authed):
    find_client(name)
    link = xray.key_link(db, name, key)
    event("xray_key_shown", user, name)
    return {"link": link, "qr_svg": pki.qr_svg(link)}


@router.delete("/api/clients/{name}/xray-keys/{key}", dependencies=[Csrf])
def remove_xray_key(name: str, key: str, user: dict[str, Any] = Authed):
    find_client(name)
    xray_link.remove(db, name, key)
    event("xray_key_removed", user, name)
    return {"ok": True}


@router.delete("/api/clients/{name}/relay-devices/{device}", dependencies=[Csrf])
def revoke_relay_device(name: str, device: str, user: dict[str, Any] = Authed):
    find_client(name)
    if not relay_devices.revoke(db, name, device) and not any(d["id"] == device for d in relay_devices.listing(db, name)):
        raise HTTPException(404, "No such device")
    event("relay_device_revoked", user, name, device)
    return {"ok": True}


def expire_relay_devices() -> None:
    """Hourly: device-bound relay profiles not used for the days set in Relay → Settings are
    removed as on the client page (iOS reports nothing when a profile is deleted)."""
    config = relay.get_settings(db)
    if not config["enabled"]:
        return      # no device can connect now: not seeing one says nothing
    newest = db.one("SELECT MAX(last_seen) AS t FROM relay_sessions")["t"]
    if not newest or newest < time.time() - 86400:
        return      # the relay or its status reader has been silent for a day: not seeing a device says nothing
    removed = relay_devices.expire_inactive(db, config["inactive_days"])
    for name, device, seen in removed:
        log.info("relay device %s of %s removed: not seen since %s", device, name,
                 time.strftime("%Y-%m-%d", time.gmtime(seen)))
        db.add_event("relay_device_revoked", name, None, f"{device}: not seen for {config['inactive_days']} days")
        core.bot.notify_client(name, f"Профиль Apple Relay удалён: устройство не подключалось {config['inactive_days']} дн. "
                                "Новый можно получить в боте.")
    if removed and core.bot.configured:
        core.bot.notify_admin(f"Удалены Apple Relay устройства, не подключавшиеся {config['inactive_days']} дн.: "
                         + ", ".join(sorted({name for name, _, _ in removed})) + ".")


@router.delete("/api/clients/{name}/relay-shared", dependencies=[Csrf])
def revoke_relay_shared(name: str, user: dict[str, Any] = Authed):
    """Profiles without device binding stop working; device-bound ones keep working."""
    find_client(name)
    relay.revoke_shared(db, name)
    event("relay_shared_revoked", user, name)
    return {"ok": True}
