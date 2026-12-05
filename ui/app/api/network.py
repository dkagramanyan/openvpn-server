"""Admin API: network."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .. import network, network_discovery, pki, relay, xray
from ..core import db
from ..schemas import NetworkUpdate
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/network/settings")
def get_network_settings(user: dict[str, Any] = Authed):
    return JSONResponse(network.get_settings(db), headers={"Cache-Control": "no-store"})


@router.post("/api/network/discovery", dependencies=[Csrf])
def discover_network(body: network.NetworkSettings, request: Request, user: dict[str, Any] = Authed):
    data = network.with_defaults(body.model_dump(), db)
    peer = getattr(request.state, "network_peer", None)
    return JSONResponse(network_discovery.discover(data, peer=peer, proxied=bool(request.headers.get("x-forwarded-proto"))),
                        headers={"Cache-Control": "no-store"})


@router.put("/api/network/settings", dependencies=[Csrf])
def put_network_settings(body: NetworkUpdate, user: dict[str, Any] = Authed):
    # Validate every part before changing anything.
    relay_config = relay.validate_settings(body.relay_settings) if body.relay_settings is not None else None
    if (relay_config is not None and body.relay_settings.devices and "devices" in body.relay_settings.model_fields_set
            and not relay.get_settings(db)["devices"]):
        relay.device_self_test(db, {**relay.get_settings(db), **body.relay_settings.model_dump(exclude_unset=True)})
    if relay_config is not None:
        body.gateway.relay_public_url = relay_config["url"]
    if body.remote is not None:
        pki.validate_remote(body.remote.host, body.remote.ports)
    result = network.save_settings(network.NetworkSettings(**body.model_dump(exclude={"relay_settings", "remote"})))
    if relay_config is not None:
        result["relay"] = relay.save_settings(db, body.relay_settings)
    if body.remote is not None:
        current = pki.get_remote()
        ports = {item["proto"]: int(item["port"]) for item in current["remotes"]}
        if current["host"] != body.remote.host.strip() or any(ports.get(proto) != port for proto, port in body.remote.ports.items()):
            pki.set_remote(body.remote.host, body.remote.ports)
        result["remote"] = pki.get_remote()
    event("network_settings_changed", user)  # Never put network values in audit events.
    return result


@router.get("/api/network/traefik.json")
def download_gateway_network(user: dict[str, Any] = Authed):
    exported = network.export_gateway(db)
    xui = xray.panel(network.get_settings(db)["gateway"])
    if xui:         # the gateway routes the 3x-ui panel next to the OpenVPN website
        exported["xui_panel"] = {"path": xui["path"], "backend": xui["backend"]}
    return JSONResponse(exported, headers={"Cache-Control": "no-store",
        "Content-Disposition": 'attachment; filename="network.private.json"'})
