"""Admin API: auth."""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response

from .. import __version__, auth, network, xray
from ..core import COOKIE, db, limiter
from ..schemas import LoginBody, PasswordBody
from ..settings import settings
from ..web import Authed, Csrf, client_ip, cookie_secure, event, portal_only

router = APIRouter()


IP_ATTEMPTS = 20        # failed logins from one address, whatever the user name, before it has to wait


# Administrators only: clients use the Telegram bot and one-time links. The public
# address of the links (X-OpenVPN-Portal-Only) refuses every sign-in.
@router.post("/api/login", dependencies=[Csrf])
def login(body: LoginBody, request: Request, response: Response):
    ip = client_ip(request)
    key = f"{ip}|{body.username.lower()}"
    wait = limiter.attempt({ip: IP_ATTEMPTS, key: limiter.threshold})
    if wait:
        raise HTTPException(429, f"Too many attempts, try again in {wait}s", headers={"Retry-After": str(wait)})
    row = db.one("SELECT * FROM users WHERE username = ? AND client_name IS NULL", (body.username,))
    if row is None:
        auth.verify_unknown_user(body.password)
    if row is None or not auth.verify_password(body.password, row["password_hash"]) or portal_only(request):
        db.add_event("login_failed", None, body.username[:64], ip)
        raise HTTPException(401, "Invalid username or password")
    limiter.success(ip)
    limiter.success(key)
    if auth.needs_rehash(row["password_hash"]):
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (auth.hash_password(body.password), row["id"]))
    token = auth.create_session(db, row["id"], settings.session_ttl, client_ip(request),
                                request.headers.get("user-agent"))
    db.execute("UPDATE users SET last_login = ? WHERE id = ?", (int(time.time()), row["id"]))
    db.add_event("login", None, row["username"], client_ip(request))
    response.set_cookie(COOKIE, token, max_age=settings.session_ttl, httponly=True, samesite="strict",
                        secure=cookie_secure(request), path="/")
    return {"username": row["username"], "guest_sub": settings.guest_sub, "role": "admin", "xui_url": xui_url()}


def xui_url() -> str | None:
    """Where the gateway serves the 3x-ui panel (next to this website), for the admin sidebar."""
    xui = xray.panel(network.get_settings(db)["gateway"])
    return xui["url"] if xui else None


@router.post("/api/logout", dependencies=[Csrf])
def logout(request: Request, response: Response):
    auth.delete_session(db, request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/api/me")
def me(user: dict[str, Any] = Authed):
    return {"username": user["username"], "version": __version__, "guest_sub": settings.guest_sub,
            "role": "admin", "xui_url": xui_url()}


@router.post("/api/me/password", dependencies=[Csrf])
def change_password(body: PasswordBody, request: Request, user: dict[str, Any] = Authed):
    row = db.one("SELECT password_hash FROM users WHERE id = ?", (user["id"],))
    if row is None or not auth.verify_password(body.current, row["password_hash"]):
        raise HTTPException(400, "Current password is incorrect")
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (auth.hash_password(body.new), user["id"]))
    auth.delete_user_sessions(db, user["id"], keep_token=request.cookies.get(COOKIE))
    event("password_changed", user)
    return {"ok": True}
