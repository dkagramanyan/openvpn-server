"""Admin API: server."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from .. import __version__, backup, pki
from ..core import _mgmt_host, _mgmt_port, collector, mgmt
from ..schemas import ConfigBody, ControlChannelBody, RemoteBody, TfaEnforceBody
from ..settings import settings
from ..startup import remember_pushed_routes
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/server")
def server_info(user: dict[str, Any] = Authed):
    live = collector.snapshot()
    conf = settings.server_conf
    try:
        mtime = int(conf.stat().st_mtime)
    except OSError:
        mtime = None
    return {
        "live": live,
        "pki": pki.pki_status(),
        "tfa_enforced": pki.tfa_enforced(),
        "control_channel": pki.control_channel(),
        "remote": pki.get_remote(),
        "listen": pki.server_listen(),
        "config_mtime": mtime,
        "dco": (live.get("stats") or {}).get("dco_enabled"),
        "backup": backup.status(),
        "management": {"host": _mgmt_host, "port": _mgmt_port, "password": bool(mgmt.password)},
        "ui_version": __version__,
    }


@router.get("/api/server/config/{which}")
def get_config(which: str, user: dict[str, Any] = Authed):
    return {"which": which, "path": str(pki.config_path(which)), "content": pki.read_config(which)}


@router.put("/api/server/config/{which}", dependencies=[Csrf])
def put_config(which: str, body: ConfigBody, user: dict[str, Any] = Authed):
    with pki.lock:
        pki.check_edit(which, body.content)
        pki.write_config(which, body.content)
    event("config_saved", user, None, which)
    if which == "client":
        pki.regenerate_profiles()
    elif which == "server" and pki.sync_remotes():
        # server.conf changed the protocols, so the profiles have to follow them.
        event("remote_changed", user, None, "protocols now " + ", ".join(l["proto"] for l in pki.server_listen()))
    return {"ok": True, "restart_required": which == "server"}


@router.post("/api/server/restart", dependencies=[Csrf])
def restart(user: dict[str, Any] = Authed):
    result = mgmt.signal("SIGTERM")
    event("server_restart", user, None, result)
    remember_pushed_routes()      # the firewall reads server.conf again at this restart too
    return {"result": result, "note": "OpenVPN is restarting; clients reconnect automatically"}


@router.get("/api/server/log")
def server_log(which: str = "openvpn", lines: int = 200, user: dict[str, Any] = Authed):
    files = {"openvpn": settings.log_dir / "openvpn.log", "oath": settings.log_dir / "oath.log",
             "status": settings.log_dir / "openvpn-status.log"}
    if which not in files:
        raise HTTPException(400, "Unknown log")
    return PlainTextResponse(pki.tail_file(files[which], max(10, min(lines, 2000))))


@router.post("/api/server/crl", dependencies=[Csrf])
def regenerate_crl(user: dict[str, Any] = Authed):
    pki.gen_crl()
    event("crl_regenerated", user)
    return {"crl": pki.crl_info()}


@router.post("/api/server/backup", dependencies=[Csrf])
def backup_now(user: dict[str, Any] = Authed):
    try:
        path = backup.create()
    except (OSError, ValueError) as exc:
        raise HTTPException(500, f"The backup failed: {exc}")
    event("backup_created", user, None, path.name)
    return {"backup": backup.status()}


@router.put("/api/server/tfa", dependencies=[Csrf])
def enforce_tfa(body: TfaEnforceBody, user: dict[str, Any] = Authed):
    pki.set_tfa_enforced(body.enforced)
    pki.regenerate_profiles()
    event("tfa_enforced" if body.enforced else "tfa_unenforced", user)
    return {"enforced": body.enforced, "restart_required": True}


@router.put("/api/server/control-channel", dependencies=[Csrf])
def control_channel(body: ControlChannelBody, user: dict[str, Any] = Authed):
    pki.set_control_channel(body.per_client)
    event("control_channel_changed", user, None, pki.control_channel())
    return {"control_channel": pki.control_channel(), "restart_required": True}


@router.get("/api/settings")
def get_settings(user: dict[str, Any] = Authed):
    return {"remote": pki.get_remote(), "listen": pki.server_listen(), "tfa_issuer": settings.tfa_issuer,
            "poll_interval": settings.poll_interval, "version": __version__}


@router.put("/api/settings", dependencies=[Csrf])
def put_settings(body: RemoteBody, user: dict[str, Any] = Authed):
    pki.set_remote(body.host, body.ports)
    remote = pki.get_remote()
    event("remote_changed", user, None, remote["host"] + " " + ", ".join(f"{r['port']}/{r['proto']}" for r in remote["remotes"]))
    return {"remote": remote, "listen": pki.server_listen()}
