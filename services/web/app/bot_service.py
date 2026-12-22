"""The Telegram bot and what it may do on the server."""
from __future__ import annotations

import datetime

import psycopg
from fastapi import HTTPException

from . import __version__, configs, core, key_usage, pki, relay, relay_devices, telegram_bot, xray, xray_link
from .api.clients import _create_client, email_keys, renew, revoke, set_access, set_config_limit, set_suspended
from .api.server import restart
from .api.telegram import (
    add_telegram_admin,
    remove_telegram_admin,
    set_telegram_admin_quota,
    telegram_admins,
    telegram_config,
)
from .clients_view import admin_client_counts, clients_payload, find_client, release_telegram
from .core import collector, db
from .mgmt import ManagementError
from .periods import SOURCES, range_bounds, split
from .pki import PkiError
from .schemas import (
    AccessBody,
    AdminQuotaBody,
    ConfigLimitBody,
    DaysBody,
    EmailKeysBody,
    NewClientBody,
    ReasonBody,
    SuspendBody,
    TelegramAdminBody,
)
from .share_links import create_share_link, share_base, xray_url
from .web import event


def online_now(name: str) -> dict:
    """Devices of the client connected now: OpenVPN connections, relay credentials with an open
    flow, Xray keys with recent traffic (None: unknown)."""
    live = collector.snapshot()
    relay_now = next((c for c in live.get("relay", []) if c["client"] == name), None)
    xray_now = xray.online() if xray.enabled(db) else None
    return {"openvpn": sum(1 for c in live["clients"] if c["cn"] == name),
            "relay": (relay_now or {}).get("devices", 0), "xray": None if xray_now is None else xray_now.get(name, 0)}


def bot_info(name: str) -> dict:
    cert = relay.eligible(name)
    config = relay.get_settings(db)
    return {"valid": bool(cert), "guest": relay.is_guest(name), "expires_at": cert["not_after"] if cert else None,
            "suspended": pki.is_suspended(name),
            "relay": config["enabled"], "xray": xray.enabled(db), "configs": (config["enabled"] and config["devices"]) or xray.enabled(db),
            "site": share_base()[0], "online": online_now(name), "used": configs.used(db, name), "limit": configs.limit(db, name)}


def bot_link(name: str, kind: str, label: str | None = None) -> dict:
    if not share_base()[1]:         # no public address: a link would be useless, so none is made
        return {"public": False}
    link = create_share_link(name, kind, 1, "telegram", label=label)
    db.add_event("profile_link_created", name, "telegram", f"{kind}, valid 1 h")
    return link


def bot_xray_link(name: str) -> dict:
    """The client's own Xray link: the same for all its devices, and it does not expire."""
    url, public = xray_url(name)
    return {"url": url, "public": public}


def bot_configs(name: str) -> dict:
    """The client's relay devices and Xray keys for the main menu, oldest first. key: what the
    bot's buttons carry (64 bytes at most): the device id, or the part of the Xray key after "~".
    device: it has the client's Xray link (a single key has not). online: connected now (None:
    unknown); label: the device's name, if it has one. last_seen: None for Xray, where only the
    last load of the link is known, which is no connection."""
    relay_on = set(next((c.get("credentials") or [] for c in collector.snapshot().get("relay", []) if c["client"] == name), []))
    xray_on = xray.online_keys() if xray.enabled(db) else None
    items = [{"kind": "relay", "id": d["id"], "key": d["id"], "state": d["state"], "label": d["label"],
              "since": d["enrolled_at"] or d["created_at"], "last_seen": d["last_seen"], "online": "device:" + d["id"] in relay_on}
             for d in relay_devices.listing(db, name) if d["state"] in ("active", "waiting")]
    items += [{"kind": "xray", "id": k["id"], "key": k["id"].partition("~")[2] or "-", "state": "active", "label": k["label"],
               "device": k["device"],
               "since": k["created_at"], "last_seen": None, "online": None if xray_on is None else k["id"] in xray_on}
              for k in xray.keys(db, name)]
    items.sort(key=lambda item: item["since"])
    return {"used": configs.used(db, name), "limit": configs.limit(db, name), "items": items}


def bot_remove_config(name: str, kind: str, key: str) -> bool:
    """True when the device or key was there and is gone now."""
    if kind == "relay":
        return relay_devices.revoke(db, name, key) > 0
    if kind == "xray":
        email = name if key == "-" else f"{name}~{key}"
        if not any(k["id"] == email for k in xray.keys(db, name)):
            return False
        xray_link.remove(db, name, email)
        return True
    return False


def bot_rename_config(name: str, kind: str, key: str, label: str) -> bool:
    """A new name for the client's relay device or Xray key (False: it is not there)."""
    if kind == "relay":
        return db.execute("UPDATE relay_devices SET label = ? WHERE client_name = ? AND id = ? AND revoked_at IS NULL",
                          (label, name, key)).rowcount > 0
    if kind == "xray":
        email = name if key == "-" else f"{name}~{key}"
        return db.execute("UPDATE xray_keys SET label = ? WHERE client_name = ? AND email = ?", (label, name, email)).rowcount > 0
    return False


def bot_add_client(name: str, username: str | None, guest: bool = False, days: int | None = None, limit: int | None = None,
                   added_by: int | None = None) -> str:
    """A client added in the bot (/add, or a bot admin's "Добавить пользователя"): made as POST
    /api/clients makes it, with this Telegram username, access, validity and number of configs.
    added_by: the bot admin's Telegram ID (None: the owner), who then manages it. username None: the
    person gets an invite link instead."""
    # Asked before the client is made: a refusal leaves no certificate behind.
    release_telegram()      # a client revoked outside the UI may still hold the username
    taken = username and db.one("SELECT name FROM clients WHERE telegram = ? AND name != ?", (username, name.strip()))
    if taken:
        raise telegram_bot.AddRefused("username_taken", taken["name"])
    quota = db.one("SELECT max_clients FROM telegram_admins WHERE telegram_id = ?", (added_by,)) if added_by is not None else None
    if quota and quota["max_clients"] is not None and admin_client_counts().get(added_by, 0) >= quota["max_clients"]:
        raise telegram_bot.AddRefused("quota", str(quota["max_clients"]))
    try:
        body = NewClientBody(name=name, guest=guest, days=days)
        name = pki.validate_name(body.name.strip())
    except (ValueError, PkiError):          # pydantic's ValidationError is a ValueError
        raise telegram_bot.AddRefused("name") from None
    try:
        with pki.lock:
            _create_client(body, {"username": "telegram"})
    except HTTPException as exc:
        if exc.status_code == 409:
            raise telegram_bot.AddRefused("name_taken") from None
        raise
    try:
        db.execute("UPDATE clients SET telegram = ?, added_by = ?, config_limit = ? WHERE name = ?", (username, added_by, limit, name))
    except psycopg.errors.UniqueViolation:  # the same username saved for another client at the same moment
        other = db.one("SELECT name FROM clients WHERE telegram = ?", (username,))
        raise telegram_bot.AddRefused("username_taken", other["name"] if other else "?") from None
    if username:
        db.add_event("telegram_set", name, "telegram", f"@{username}")
    return name


class BotAdmin:
    """What bot admins do from the bot, through the same code as the web UI's endpoints.
    scope None: every client (the owner); a Telegram ID: the clients that admin added."""

    @staticmethod
    def default_limit() -> int:
        return configs.default_limit(db)

    @staticmethod
    def clients(scope: int | None) -> list[dict]:
        own = None if scope is None else {r["name"] for r in db.query("SELECT name FROM clients WHERE added_by = ?", (scope,))}
        rows = [r for r in clients_payload() if own is None or r["name"] in own]
        rows.sort(key=lambda r: ({"valid": 0, "expired": 1}.get(r["state"], 2), r["name"].lower()))
        held = lambda r: sum(r["devices"]["configs"].get(k) or 0 for k in ("relay", "waiting", "xray"))
        telegram = {r["name"]: r["telegram"] for r in db.query("SELECT name, telegram FROM clients WHERE telegram IS NOT NULL")}
        return [{"name": r["name"], "state": r["state"], "guest": r["guest"], "expires_at": r["expires"], "online": r["online"],
                 "suspended": r["suspended"], "used": held(r), "limit": r["devices"]["configs"]["limit"],
                 "telegram": telegram.get(r["name"])} for r in rows]

    @staticmethod
    def card(name: str) -> dict:
        row = find_client(name)
        tg = db.one("SELECT telegram, telegram_id, added_by, created_at FROM clients WHERE name = ?", (name,)) or {}
        admin = db.one("SELECT username, telegram_id FROM telegram_admins WHERE telegram_id = ?", (tg["added_by"],)) \
            if tg.get("added_by") is not None else None
        return {"state": row["state"], "guest": row["guest"], "expires_at": row["expires"], "previous": row["previous"],
                "suspended": row["suspended"], "created_at": tg.get("created_at"),
                "telegram": tg.get("telegram"), "telegram_linked": tg.get("telegram_id") is not None,
                "online": online_now(name), "used": configs.used(db, name), "limit": configs.limit(db, name),
                "added_by": ("@" + admin["username"] if admin and admin["username"] else f"ID {tg['added_by']}")
                if tg.get("added_by") is not None else None}

    @staticmethod
    def _run(call):
        try:
            return call()
        except HTTPException as exc:
            raise telegram_bot.Refused(str(exc.detail)) from None
        except PkiError as exc:
            raise telegram_bot.Refused(str(exc)) from None

    def renew(self, name: str, days: int, actor: dict) -> int:
        """The new end of the client's access."""
        return self._run(lambda: renew(name, DaysBody(days=days), actor))["client"]["expires"]

    def access(self, name: str, guest: bool, actor: dict) -> bool:
        """False: Xray has not followed yet."""
        return not self._run(lambda: set_access(name, AccessBody(guest=guest), actor))["xray_pending"]

    def limit(self, name: str, value: int, actor: dict) -> None:
        self._run(lambda: set_config_limit(name, ConfigLimitBody(limit=value), actor))

    def revoke(self, name: str, actor: dict) -> None:
        self._run(lambda: revoke(name, ReasonBody(reason="Telegram"), actor))

    def suspend(self, name: str, value: bool, actor: dict) -> None:
        self._run(lambda: set_suspended(name, SuspendBody(suspended=value), actor))

    def email(self, name: str, to: str, actor: dict) -> dict:
        """The client's one-time links (every kind it may use) sent to an email address."""
        info = bot_info(name)
        kinds = ["openvpn"] + (["relay"] if info["relay"] else []) + (["xray"] if info["xray"] else [])
        return self._run(lambda: email_keys(name, EmailKeysBody(to=to, kinds=kinds), None, actor))

    # -- the owner's (the admin chat of Settings) -----------------------------------------
    @staticmethod
    def health() -> dict:
        """Each part: True works, False does not, None unknown or not in use (the relay off in Settings,
        Xray not set up). Before its first poll the collector knows nothing: unknown, not down."""
        live = collector.snapshot()
        return {"openvpn": None if live["updated_at"] is None else live["connected"],
                "relay": live["relay_ready"] if relay.get_settings(db)["enabled"] else None,
                "xray": xray.running() if xray.enabled(db) else None}

    @staticmethod
    def server() -> dict:
        """The owner's server screen: health, what is connected now, traffic today, the version."""
        live = collector.snapshot()
        xray_on = xray.online() if xray.enabled(db) else None
        tz = int(datetime.datetime.now().astimezone().utcoffset().total_seconds())
        start, end = range_bounds("today", tz)
        today = split({source: db.totals(start, end, None, source) for source in SOURCES})
        return {**BotAdmin.health(), "used": {"relay": relay.get_settings(db)["enabled"], "xray": xray.enabled(db)},
                "now": {"openvpn": len(live["clients"]), "relay": sum(c.get("devices", 0) for c in live["relay"]),
                        "xray": None if xray_on is None else sum(xray_on.values())},
                "traffic": today["bytes_in"] + today["bytes_out"], "version": __version__}

    def restart(self, what: str, actor: dict) -> None:
        if what == "openvpn":
            try:
                restart(actor)
            except ManagementError as exc:
                raise telegram_bot.Refused(f"OpenVPN не ответил: {exc}") from None
            return
        self._run(xray.restart)
        event("xray_restarted", actor)

    @staticmethod
    def admins() -> list[dict]:
        counts = admin_client_counts()
        return [{**a, "active": counts.get(a["telegram_id"], 0)} for a in telegram_admins()]

    def add_admin(self, account: str, actor: dict) -> None:
        try:
            add_telegram_admin(TelegramAdminBody(account=account), actor)
        except HTTPException as exc:
            raise telegram_bot.Refused("этот аккаунт уже админ" if exc.status_code == 409 else
                                       "нужно @имя или числовой Telegram ID") from None
        except ValueError:          # pydantic: empty or too long
            raise telegram_bot.Refused("нужно @имя или числовой Telegram ID") from None

    def remove_admin(self, admin_id: int, actor: dict) -> None:
        self._run(lambda: remove_telegram_admin(admin_id, actor))

    def admin_quota(self, admin_id: int, value: int | None, actor: dict) -> None:
        self._run(lambda: set_telegram_admin_quota(admin_id, AdminQuotaBody(max_clients=value), actor))

    @staticmethod
    def recipients(target: str) -> list[int]:
        """Telegram chats for a broadcast: bound clients whose access works now. target: "all", "xray"
        (with an Xray key), "relay" (with a relay device) or "a<Telegram ID>" (added by that admin)."""
        working = {r["name"] for r in clients_payload() if r["state"] == "valid" and not r["suspended"]}
        rows = db.query("SELECT name, telegram_id, added_by FROM clients WHERE telegram_id IS NOT NULL ORDER BY name")
        if target == "xray":
            have = {r["client_name"] for r in db.query("SELECT DISTINCT client_name FROM xray_keys")}
        elif target == "relay":
            have = {r["client_name"] for r in db.query("SELECT DISTINCT client_name FROM relay_devices WHERE revoked_at IS NULL")}
        elif target.startswith("a") and target[1:].isdigit():
            have = {r["name"] for r in rows if r["added_by"] == int(target[1:])}
        else:
            have = None
        return [r["telegram_id"] for r in rows if r["name"] in working and (have is None or r["name"] in have)]


_tg = telegram_config()
core.bot = telegram_bot.Bot(telegram_bot.Api(_tg["token"]) if _tg["token"] else None, db, link=bot_link,
                            info=bot_info, admin_chat=_tg["admin_chat_id"],
                            configs=bot_configs, remove=bot_remove_config, add_client=bot_add_client, admin=BotAdmin(),
                            rename=bot_rename_config, xray_link=bot_xray_link)

# 5.2: the first use of a key is an event in the log only, no message to the admins
key_watch = key_usage.Watcher(db, lambda item: None)
