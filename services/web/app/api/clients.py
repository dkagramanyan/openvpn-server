"""Admin API: clients."""
from __future__ import annotations

import time
from typing import Any

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import PlainTextResponse

from .. import configs, core, mail, pki, relay, relay_devices, sections, telegram_bot, xray, xray_link
from ..clients_view import clients_payload, drop_share_links, find_client, merged_sessions, release_telegram
from ..core import db, log, mgmt
from ..mgmt import ManagementError
from ..periods import Period, fill_series
from ..pki import PkiError
from ..schemas import (
    AccessBody,
    ConfigLimitBody,
    DaysBody,
    DisconnectBody,
    EmailKeysBody,
    NewClientBody,
    NoteBody,
    ReasonBody,
    ShareBody,
    StaticIpBody,
    SuspendBody,
    TelegramBody,
    TfaBody,
)
from ..settings import settings
from ..share_links import create_share_link, share_base
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/clients/{name}/telegram")
def telegram_account(name: str, user: dict[str, Any] = Authed):
    """The client's Telegram username and binding."""
    find_client(name)
    tg = db.one("SELECT telegram, telegram_id, telegram_name FROM clients WHERE name = ?", (name,)) or {}
    return {"telegram": tg.get("telegram") or "", "telegram_linked": tg.get("telegram_id") is not None,
            "telegram_name": tg.get("telegram_name") or "",
            "bot": core.bot.configured, "bot_username": core.bot.username}


@router.put("/api/clients/{name}/telegram", dependencies=[Csrf])
def set_telegram(name: str, body: TelegramBody, user: dict[str, Any] = Authed):
    """The client's Telegram username; empty removes it. A new username unbinds the old account
    and closes the Xray link, which that account has in its chat: devices already added keep working."""
    row = find_client(name)
    try:
        username = telegram_bot.normalize(body.username) if body.username.strip() else None
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if username and row["state"] == "revoked":
        raise HTTPException(400, "This client is revoked; set the username on a client with access")
    release_telegram()      # a client revoked outside the UI may still hold the username
    try:
        with db.tx() as conn:
            taken = conn.execute("SELECT name FROM clients WHERE telegram = ? AND name != ?", (username, name)).fetchone() if username else None
            if taken:
                raise HTTPException(400, f"@{username} is already set for {taken['name']}")
            old = conn.execute("SELECT telegram FROM clients WHERE name = ? AND telegram_id IS NOT NULL", (name,)).fetchone()
            conn.execute("INSERT INTO clients (name, created_at, telegram) VALUES (?, ?, ?) ON CONFLICT(name) DO UPDATE SET "
                         "telegram_id = CASE WHEN clients.telegram IS NOT DISTINCT FROM excluded.telegram THEN clients.telegram_id END, "
                         "telegram_name = CASE WHEN clients.telegram IS NOT DISTINCT FROM excluded.telegram THEN clients.telegram_name END, "
                         "telegram = excluded.telegram", (name, int(time.time()), username))
    except psycopg.errors.UniqueViolation:      # the same username saved for another client at the same moment
        raise HTTPException(400, f"@{username} is already set for another client")
    if old and old["telegram"] != username:
        xray_link.close(db, name)
    event("telegram_set", user, name, f"@{username}" if username else "removed")
    return telegram_account(name, user)


@router.get("/api/clients")
def list_clients(period: Period = Depends(), user: dict[str, Any] = Authed):
    return {**period.info(), "clients": clients_payload(period, extras=True)}


@router.post("/api/clients", status_code=201, dependencies=[Csrf])
def create_client(body: NewClientBody, user: dict[str, Any] = Authed):
    with pki.lock:      # a second click waits here and then finds the client created
        return _create_client(body, user)


def _create_client(body: NewClientBody, user: dict[str, Any]) -> dict[str, Any]:
    name = pki.validate_name(body.name.strip())
    existing = pki.list_clients(set()).get(name)
    if existing and existing["cert"]["state"] == "valid":
        raise HTTPException(409, "A client with this name already exists")
    if existing and existing["cert"]["state"] == "expired":
        raise HTTPException(409, "This client's certificate has expired - renew it on the client's page")
    static_ip = (body.static_ip or "").strip() or None
    if body.guest and static_ip:
        raise HTTPException(400, "Guests get an address from the guest range for each device, not a static IP")
    pki.create_client(name, body.days, body.passphrase or None, static_ip)
    # A new certificate is a new client: history, access and 2FA of an earlier one with this name stay behind.
    db.archive_client_history(name)
    drop_share_links(name)
    xray.forget(db, name)
    # Also relay devices of an earlier client revoked outside the UI (services/openvpn/bin/revoke.sh), which
    # would otherwise log in for the new certificate.
    relay_devices.forget(db, name)
    pki.set_guest(name, body.guest)
    pki.set_suspended(name, False)          # nor a suspension
    if not static_ip:
        pki.set_static_ip(name, None)
    db.execute("INSERT INTO clients (name, note, created_at) VALUES (?, ?, ?) "
               # A reused name is a new person: the old Telegram binding and number of configs must not carry over.
               "ON CONFLICT(name) DO UPDATE SET note = excluded.note, created_at = excluded.created_at, "
               "telegram = NULL, telegram_id = NULL, telegram_name = NULL, config_limit = NULL, added_by = NULL",
               (name, body.note.strip(), int(time.time())))
    tfa_uri = None
    if body.tfa:
        tfa_uri = pki.enable_tfa(name)
    elif name in pki.tfa_secrets():
        pki.disable_tfa(name)
    event("client_created", user, name, f"static_ip={static_ip or '-'} guest={body.guest} tfa={body.tfa}")
    return {"client": find_client(name), "tfa_uri": tfa_uri}


@router.get("/api/clients/{name}")
def client_detail(name: str, tz: int = 0, user: dict[str, Any] = Authed):
    row = find_client(name)
    now = int(time.time())
    start = now - 30 * 86400
    row["sessions"] = merged_sessions(name, "all", 100, 0)[1]
    row["daily"] = fill_series(db.series(start, now + 1, 86400, name, tz), start, now + 1, 86400, tz)
    row["tfa_uri"] = pki.tfa_uri(name) if row["tfa"] else None
    row["rejections"] = db.rejections(now - 30 * 86400, name)
    return row


@router.get("/api/clients/{name}/sections")
def client_sections(name: str, period: Period = Depends(), user: dict[str, Any] = Authed):
    """A client's traffic by podkop section; top domains while the period lies in the last 7 days."""
    pki.validate_name(name)
    return {**period.info(), **sections.report(db, period.start, period.end, name, domains=True)}


@router.get("/api/clients/{name}/ovpn")
def download_profile(name: str, user: dict[str, Any] = Authed):
    pki.validate_name(name)
    if not (settings.pki_dir / "issued" / f"{name}.crt").exists():
        raise HTTPException(404, "This client has no valid certificate")
    content = pki.build_profile(name)
    event("profile_downloaded", user, name)
    return PlainTextResponse(content, headers={"Content-Disposition": f'attachment; filename="{name}.ovpn"'},
                             media_type="application/x-openvpn-profile")


@router.get("/api/clients/{name}/tfa/qr.svg")
def tfa_qr(name: str, user: dict[str, Any] = Authed):
    pki.validate_name(name)
    uri = pki.tfa_uri(name)
    if not uri:
        raise HTTPException(404, "2FA is not enabled for this client")
    return Response(pki.qr_svg(uri), media_type="image/svg+xml", headers={"Cache-Control": "no-store"})


@router.put("/api/clients/{name}/config-limit", dependencies=[Csrf])
def set_config_limit(name: str, body: ConfigLimitBody, user: dict[str, Any] = Authed):
    """How many configs (relay devices and Xray keys together) this client may have."""
    find_client(name)
    configs.set_override(db, name, body.limit)
    event("config_limit_changed", user, name, "default" if body.limit is None else str(body.limit))
    return {"limit": configs.limit(db, name), "own_limit": body.limit}


@router.post("/api/clients/{name}/tfa", dependencies=[Csrf])
def set_tfa(name: str, body: TfaBody, user: dict[str, Any] = Authed):
    find_client(name)
    if body.enabled:
        uri = pki.enable_tfa(name)
        event("tfa_enabled", user, name)
        return {"enabled": True, "tfa_uri": uri}
    pki.disable_tfa(name)
    event("tfa_disabled", user, name)
    return {"enabled": False, "tfa_uri": None}


@router.post("/api/clients/{name}/revoke", dependencies=[Csrf])
def revoke(name: str, body: ReasonBody, user: dict[str, Any] = Authed):
    row = find_client(name)
    if row["state"] == "revoked":
        raise HTTPException(400, "Already revoked")
    pki.revoke_client(name, body.reason or None)
    relay.revoke(db, name)
    drop_share_links(name)
    release_telegram()
    xray.forget(db, name)
    killed = ""
    try:
        killed = mgmt.kill(name)
    except ManagementError as exc:
        if "not found" not in str(exc).lower():
            log.warning("could not disconnect %s after revocation: %s", name, exc)
    event("client_revoked", user, name, body.reason or None)
    return {"client": find_client(name), "disconnected": killed}


@router.post("/api/clients/{name}/renew", dependencies=[Csrf])
def renew(name: str, body: DaysBody, user: dict[str, Any] = Authed):
    row = find_client(name)
    if row["state"] == "revoked":
        raise HTTPException(400, "Cannot renew a revoked certificate; create a new client instead")
    try:
        pki.renew_client(name, body.days)
    finally:    # a failure after the new certificate was signed must not lock the relay profile out
        relay.renewed(db, name, row["cert"]["serial"])
    event("client_renewed", user, name)
    return {"client": find_client(name)}


@router.post("/api/clients/{name}/revoke-previous", dependencies=[Csrf])
def revoke_previous(name: str, user: dict[str, Any] = Authed):
    row = find_client(name)
    if not row["previous"]:
        raise HTTPException(400, "No previous certificate pending revocation")
    pki.revoke_previous(name)
    event("previous_cert_revoked", user, name)
    return {"client": find_client(name)}


@router.delete("/api/clients/{name}", dependencies=[Csrf])
def delete_client(name: str, user: dict[str, Any] = Authed):
    """Remove the client. Its certificates are revoked first: a deleted client must not connect."""
    row = find_client(name)
    if row["state"] != "revoked":
        row = revoke(name, ReasonBody(), user)["client"]
    pki.remove_client(name)
    pki.set_suspended(name, False)
    relay.revoke(db, name)
    relay_devices.forget(db, name)     # a new client with this name starts without them
    drop_share_links(name)
    xray.forget(db, name)
    serials = [row["cert"]["serial"]] + [h["serial"] for h in row["history"]]
    with db.tx() as conn:
        for serial in serials:
            conn.execute("INSERT INTO hidden_certs (serial, name, hidden_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                         (serial, name, int(time.time())))
        conn.execute("DELETE FROM clients WHERE name = ?", (name,))
    event("client_deleted", user, name)
    return {"ok": True}


@router.post("/api/clients/{name}/disconnect", dependencies=[Csrf])
def disconnect(name: str, body: DisconnectBody, user: dict[str, Any] = Authed):
    pki.validate_name(name)
    result = mgmt.client_kill(body.cid) if body.cid is not None else mgmt.kill(name)
    event("client_disconnected", user, name, result)
    return {"result": result}


@router.put("/api/clients/{name}/static-ip", dependencies=[Csrf])
def static_ip(name: str, body: StaticIpBody, user: dict[str, Any] = Authed):
    find_client(name)
    ip = (body.ip or "").strip() or None
    pki.set_static_ip(name, ip)
    event("static_ip_set", user, name, ip or "removed")
    return {"static_ip": ip, "note": "Applies the next time the client connects"}


@router.put("/api/clients/{name}/access", dependencies=[Csrf])
def set_access(name: str, body: AccessBody, user: dict[str, Any] = Authed):
    find_client(name)
    changed = relay.is_guest(name) != body.guest
    pki.set_guest(name, body.guest)
    event("access_changed", user, name, "guest" if body.guest else "full")
    # One rule for both ways in. The relay re-reads it within seconds; an OpenVPN device keeps the
    # address range of its old role until it connects again, so its connections are ended now
    # (the device reconnects by itself).
    reconnected = False
    if changed:
        try:
            mgmt.kill(name)
            reconnected = True
        except ManagementError as exc:
            if "not found" not in str(exc).lower():
                log.warning("could not reconnect %s after an access change: %s", name, exc)
    note = "Applies to OpenVPN, the relay and Xray alike: connected OpenVPN devices reconnect now, the others follow within seconds"
    pending = False
    if changed:
        try:
            xray.apply_access(db, name)
        except PkiError as exc:
            pending = True
            log.warning("xray: the access of %s not changed yet: %s", name, exc)
            note += "; Xray follows at the next hourly check (3x-ui did not answer)"
    return {"guest": body.guest, "reconnected": reconnected, "xray_pending": pending, "note": note}


@router.put("/api/clients/{name}/suspend", dependencies=[Csrf])
def set_suspended(name: str, body: SuspendBody, user: dict[str, Any] = Authed):
    """Suspend: OpenVPN and the relay refuse the client and its Xray keys are switched off, with its
    certificate, profiles and keys kept. Resume undoes it; nothing has to be installed again."""
    row = find_client(name)
    if row["state"] != "valid":
        raise HTTPException(400, "Only a client with a valid certificate can be suspended or resumed")
    pki.set_suspended(name, body.suspended)
    if body.suspended:
        drop_share_links(name)
        try:
            mgmt.kill(name)
        except ManagementError as exc:
            if "not found" not in str(exc).lower():
                log.warning("could not disconnect %s after suspending it: %s", name, exc)
    note = "Applies to OpenVPN and the relay now"
    try:
        xray.apply_suspension(db, name)
    except PkiError as exc:
        log.warning("xray: keys of %s not switched yet: %s", name, exc)
        note += "; Xray follows at the next hourly check (3x-ui did not answer)"
    event("client_suspended" if body.suspended else "client_resumed", user, name)
    return {"suspended": body.suspended, "note": note}


@router.post("/api/clients/{name}/share", dependencies=[Csrf])
def share_profile(name: str, body: ShareBody, request: Request, user: dict[str, Any] = Authed):
    """A one-time link to the OpenVPN or the Apple relay profile, with a QR code."""
    row = find_client(name)
    if row["state"] != "valid":
        raise HTTPException(400, "Only a client with a valid certificate can be shared")
    link = create_share_link(name, body.kind, body.hours, user["username"], request)
    event("profile_link_created", user, name, f"{body.kind}, valid {body.hours} h")
    return {**link, "qr_svg": pki.qr_svg(link["import_url"] or link["url"])}


@router.post("/api/clients/{name}/email", dependencies=[Csrf])
def email_keys(name: str, body: EmailKeysBody, request: Request, user: dict[str, Any] = Authed):
    """One-time links to the chosen profiles, sent to an email address, with an invitation to the bot
    while the client has no Telegram account bound."""
    to = mail.address(body.to)
    row = find_client(name)
    if row["state"] != "valid":
        raise HTTPException(400, "Only a client with a valid certificate can get links")
    if not share_base(request)[1]:
        raise HTTPException(400, "Set the public address of links first (OVPN_PROFILE_BASE_URL or the website hostname "
                                 "in Settings → Network): a link to this admin address would not open for the client")
    if not mail.status(db)["configured"]:
        raise HTTPException(400, "Email is not set up (Settings → Email)")
    links, skipped = [], []
    for kind in dict.fromkeys(body.kinds):
        try:
            links.append(create_share_link(name, kind, body.hours, user["username"], request))
        except HTTPException as exc:
            skipped.append({"kind": kind, "reason": str(exc.detail)})
        except PkiError as exc:
            skipped.append({"kind": kind, "reason": str(exc)})
    if not links:
        raise HTTPException(400, "No link could be made: " + "; ".join(s["reason"] for s in skipped))
    bound = db.one("SELECT telegram_id FROM clients WHERE name = ?", (name,))
    start = core.bot.start_link(name) if core.bot.configured and not (bound and bound["telegram_id"]) else None
    mail.send(db, to, "Доступ к VPN", mail.keys_text(name, links, start))
    kinds = ", ".join(link["kind"] for link in links)
    event("keys_emailed", user, name, f"{to}: {kinds}, valid {body.hours} h")
    return {"to": to, "sent": [link["kind"] for link in links], "skipped": skipped, "bot_invite": bool(start)}


@router.put("/api/clients/{name}/note", dependencies=[Csrf])
def set_note(name: str, body: NoteBody, user: dict[str, Any] = Authed):
    find_client(name)
    db.execute("INSERT INTO clients (name, note, created_at) VALUES (?, ?, ?) "
               "ON CONFLICT(name) DO UPDATE SET note = excluded.note", (name, body.note.strip(), int(time.time())))
    return {"note": body.note.strip()}
