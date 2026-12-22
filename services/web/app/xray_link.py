"""The client's one Xray link (/s/<token>): Happ, INCY or v2RayTun adds it once and loads it again every
few hours. Each device that adds it gets a key of its own on every chosen protocol, and takes one of the
client's configs, so removing a device ends that device only.

A device is told apart by the X-HWID header these apps send; its hash is stored. Removing a device
closes the link: devices already added keep it, and a new one needs the new link. So a lost phone
that still has the old link cannot come back.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
import urllib.parse

from . import configs, pki, relay, xray
from .pki import PkiError

UPDATE_HOURS = 6                    # how often the apps load the link again
# (name, what adds the link in the app): shown on the link's page
APPS = [("Happ", "happ://add/{url}"), ("INCY", "incy://add/{url}"), ("v2RayTun", "v2raytun://import/{url}")]
NOTES = {
    "no_id": "Включите отправку HWID в настройках приложения или установите Happ",
    "closed": "Эта ссылка закрыта. Получите новую в боте или у администратора",
    "full": "Все места заняты: {used} из {limit}. Удалите старое устройство в боте и получите там новую ссылку",
}


def current(db, name: str) -> str:
    """The token of the client's open link, made at the first call."""
    with db.tx() as conn:
        conn.execute("INSERT INTO xray_links (token, client_name, created_at) VALUES (?, ?, ?) "
                     "ON CONFLICT (client_name) WHERE closed_at IS NULL DO NOTHING", (secrets.token_urlsafe(24), name, int(time.time())))
        return conn.execute("SELECT token FROM xray_links WHERE client_name = ? AND closed_at IS NULL", (name,)).fetchone()["token"]


def close(db, name: str) -> None:
    db.execute("UPDATE xray_links SET closed_at = ? WHERE client_name = ? AND closed_at IS NULL", (int(time.time()), name))


def remove(db, name: str, email: str) -> None:
    """Remove a key. A device's key: the link it has adds no device again."""
    with xray._lock:                # a device loading its link right now waits, and then finds it closed
        key = db.one("SELECT hwid FROM xray_keys WHERE email = ? AND client_name = ? AND hwid IS NOT NULL", (email, name))
        if key:
            close(db, name)
            db.execute("DELETE FROM xray_devices WHERE client_name = ? AND hwid = ?", (name, key["hwid"]))
        xray.remove_key(db, name, email)


def find(db, token: str) -> dict | None:
    if "\x00" in token:             # PostgreSQL refuses it
        return None
    return db.one("SELECT token, client_name, closed_at FROM xray_links WHERE token = ?", (token,))


def _clean(value: str | None) -> str:
    return " ".join("".join(c if c.isprintable() else " " for c in value or "").split())[:32]


def _note(text: str, *headers: str) -> tuple[str, dict]:
    """A list with one server that leads nowhere and is named by the message: the apps show it."""
    return ("vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?type=tcp&security=none#" + urllib.parse.quote(text),
            {"announce": "base64:" + encoded(text), **{header: "true" for header in headers}})


def _device(db, row: dict, hwid: str, label: str) -> str:
    """The id of the device's key; made now for a new device, and for a known one whose key is gone (its
    certificate had expired, or 3x-ui lost it)."""
    name = row["client_name"]
    with xray._lock:                # an app that asks twice at once is one device
        key = db.one("SELECT email FROM xray_keys WHERE client_name = ? AND hwid = ?", (name, hwid))
        if key:
            return key["email"]
        link = find(db, row["token"])       # again: it may have been closed since the request began
        known = db.one("SELECT 1 AS x FROM xray_devices WHERE client_name = ? AND hwid = ?", (name, hwid))
        if link is None or (link["closed_at"] and not known):
            raise Closed()
        email = xray.issue(db, name, label or None, hwid)
        db.execute("INSERT INTO xray_devices (client_name, hwid) VALUES (?, ?) ON CONFLICT DO NOTHING", (name, hwid))
        db.add_event("xray_device_added", name, None, label or email)
        return email


class Closed(PkiError):
    """The link adds no new devices."""


def content(db, row: dict, headers) -> tuple[str, dict]:
    """(share links, one per line; extra headers) for the app that loads the link. Raises PkiError when the
    client may not connect now: the app then keeps what it has."""
    name = row["client_name"]
    cert = relay.eligible(name)
    if not xray.enabled(db) or not cert or pki.is_suspended(name):
        raise PkiError("No Xray access now")
    raw = (headers.get("x-hwid") or headers.get("x-device-id") or "").strip()     # INCY on Android may send the second
    if not 6 <= len(raw) <= 256:
        return _note(NOTES["no_id"], "x-hwid-not-supported")
    hwid = hashlib.sha256(raw.encode()).hexdigest()
    label = _clean(headers.get("x-device-model")) or _clean(headers.get("x-device-os"))
    try:
        email = _device(db, row, hwid, label)
        try:
            links = xray.key_links(db, name, email)
        except xray.KeyGone:        # 3x-ui lost it (its data was restored or made new): the device gets another one
            xray.sync(db)
            email = _device(db, row, hwid, label)
            links = xray.key_links(db, name, email)
    except configs.ConfigLimit:
        return _note(NOTES["full"].format(used=configs.used(db, name), limit=configs.limit(db, name)),
                     "x-hwid-active", "x-hwid-limit", "x-hwid-max-devices-reached")
    except Closed:
        return _note(NOTES["closed"], "x-hwid-active", "x-hwid-limit")
    db.execute("UPDATE xray_keys SET last_seen = ? WHERE email = ?", (int(time.time()), email))
    used = db.one("SELECT COALESCE(seen_up, 0) AS up, COALESCE(seen_down, 0) AS down FROM xray_keys WHERE email = ?", (email,))
    titles = [xray.title(target) for target, _ in links]
    lines = []
    for (target, link), title in zip(links, titles):
        name_in_app = title if titles.count(title) == 1 else f"{title} {target['port']}"
        # a vmess link is one base64 block with the name inside
        lines.append(link if link.startswith("vmess://") else link.partition("#")[0] + "#" + urllib.parse.quote(name_in_app))
    return "\n".join(lines), {
        "x-hwid-active": "true", "subscription-always-hwid-enable": "1", "profile-update-interval": str(UPDATE_HOURS),
        "subscription-userinfo": f"upload={used['up']}; download={used['down']}; total=0; expire={int(cert['not_after'])}"}


def encoded(text: str) -> str:
    return base64.b64encode(text.encode()).decode()
