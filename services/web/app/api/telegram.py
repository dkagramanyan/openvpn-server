"""Admin API: telegram."""
from __future__ import annotations

import json
import re
import time
from typing import Any

import psycopg
from fastapi import APIRouter, HTTPException

from .. import core, telegram_bot
from ..core import db
from ..schemas import AdminQuotaBody, TelegramAdminBody, TelegramSettingsBody
from ..settings import settings
from ..web import Authed, Csrf, event

router = APIRouter()


def telegram_config() -> dict:
    """Settings → Telegram; the token from OVPN_TELEGRAM_BOT_TOKEN until one is saved there."""
    saved = json.loads(db.get_setting("telegram", "{}"))
    return {"token": saved.get("token") or settings.telegram_token, "admin_chat_id": saved.get("admin_chat_id"),
            "token_from_env": not saved.get("token") and bool(settings.telegram_token)}


@router.get("/api/telegram/settings")
def get_telegram_settings(user: dict[str, Any] = Authed):
    config = telegram_config()      # the token itself never goes back to the browser
    return {"configured": core.bot.configured, "bot_username": core.bot.username, "token_from_env": config["token_from_env"],
            "admin_chat_id": config["admin_chat_id"]}


@router.put("/api/telegram/settings", dependencies=[Csrf])
def set_telegram_settings(body: TelegramSettingsBody, user: dict[str, Any] = Authed):
    saved = json.loads(db.get_setting("telegram", "{}"))
    token = saved.get("token", "") if body.token is None else body.token.strip()
    username = None
    effective = token or settings.telegram_token
    if effective:
        try:        # a wrong token is refused here, not found out by the poller later
            username = telegram_bot.Api(effective).call("getMe").get("username")
        except telegram_bot.ApiError as exc:
            raise HTTPException(400, f"Telegram refused this token ({exc})")
    db.set_setting("telegram", json.dumps({"token": token, "admin_chat_id": body.admin_chat_id}))
    core.bot.configure(telegram_bot.Api(effective) if effective else None, body.admin_chat_id, username)
    event("telegram_settings_changed", user, None, "token changed" if body.token is not None else None)
    return get_telegram_settings(user)


@router.post("/api/telegram/test", dependencies=[Csrf])
def test_telegram(user: dict[str, Any] = Authed):
    if not core.bot.configured or core.bot.admin_chat is None:
        raise HTTPException(400, "Save a bot token and your chat ID first")
    try:
        core.bot.send(core.bot.admin_chat, "Тестовое сообщение от сервера доступа. Уведомления будут приходить в этот чат.")
    except telegram_bot.ApiError as exc:
        raise HTTPException(400, f"Telegram did not deliver it ({exc}). Open the bot and press Start first.")
    return {"sent": True}


def telegram_admins() -> list[dict]:
    return db.query("SELECT a.id, a.username, a.telegram_id, a.name, a.added_at, a.max_clients, "
                    "(SELECT COUNT(*) FROM clients c WHERE c.added_by = a.telegram_id) AS clients "
                    "FROM telegram_admins a ORDER BY a.added_at, a.id")


@router.get("/api/telegram/admins")
def get_telegram_admins(user: dict[str, Any] = Authed):
    """Bot admins: they add clients in the bot and manage the ones they added."""
    return {"admins": telegram_admins()}


@router.post("/api/telegram/admins", dependencies=[Csrf])
def add_telegram_admin(body: TelegramAdminBody, user: dict[str, Any] = Authed):
    account = body.account.strip()
    if re.fullmatch(r"\d{1,15}", account):
        username, telegram_id = None, int(account)
    else:
        try:
            username, telegram_id = telegram_bot.normalize(account), None
        except ValueError as exc:
            raise HTTPException(400, f"{exc}, or a numeric Telegram ID") from None
    try:
        db.execute("INSERT INTO telegram_admins (username, telegram_id, added_at) VALUES (?, ?, ?)",
                   (username, telegram_id, int(time.time())))
    except psycopg.errors.UniqueViolation:
        raise HTTPException(409, "This account is a bot admin already") from None
    event("telegram_admin_added", user, None, "@" + username if username else str(telegram_id))
    return {"admins": telegram_admins()}


@router.put("/api/telegram/admins/{admin_id}", dependencies=[Csrf])
def set_telegram_admin_quota(admin_id: int, body: AdminQuotaBody, user: dict[str, Any] = Authed):
    """How many clients (not revoked) this bot admin may add; the ones they have stay."""
    row = db.execute("UPDATE telegram_admins SET max_clients = ? WHERE id = ? RETURNING username, telegram_id",
                     (body.max_clients, admin_id)).fetchone()
    if not row:
        raise HTTPException(404, "No such bot admin")
    event("telegram_admin_limit", user, None, ("@" + row["username"] if row["username"] else str(row["telegram_id"]))
          + f" {'no limit' if body.max_clients is None else body.max_clients}")
    return {"admins": telegram_admins()}


@router.delete("/api/telegram/admins/{admin_id}", dependencies=[Csrf])
def remove_telegram_admin(admin_id: int, user: dict[str, Any] = Authed):
    """The clients this admin added stay; from now on only the web UI and the owner's chat manage them."""
    row = db.execute("DELETE FROM telegram_admins WHERE id = ? RETURNING username, telegram_id", (admin_id,)).fetchone()
    if not row:
        raise HTTPException(404, "No such bot admin")
    event("telegram_admin_removed", user, None, "@" + row["username"] if row["username"] else str(row["telegram_id"]))
    return {"admins": telegram_admins()}
