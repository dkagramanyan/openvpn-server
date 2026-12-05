"""Request helpers: who is signed in, CSRF, profile download tokens, the event log."""
from __future__ import annotations

import hashlib
import hmac
from typing import Any
from urllib.parse import parse_qs, urlsplit

from fastapi import Depends, HTTPException, Request

from . import auth
from .core import COOKIE, db
from .portal_boundary import restricted
from .settings import settings


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def cookie_secure(request: Request) -> bool:
    if settings.secure_cookies in ("true", "1", "yes"):
        return True
    if settings.secure_cookies in ("false", "0", "no"):
        return False
    return request.url.scheme == "https"


def portal_only(request: Request) -> bool:
    """A request that may reach only /p/ and /acme/ (PortalBoundary): through the reverse proxy from
    outside the trusted networks, or with the link address's X-OpenVPN-Portal-Only header."""
    return restricted(request.scope)


def current_user(request: Request) -> dict[str, Any]:
    user = auth.get_session_user(db, request.cookies.get(COOKIE), settings.session_ttl)
    if user is None or user["role"] != "admin" or portal_only(request):
        raise HTTPException(401, "Not authenticated")
    return user


def csrf_check(request: Request) -> None:
    if request.headers.get("x-requested-with") != "fetch":
        raise HTTPException(403, "Missing X-Requested-With header")
    origin = request.headers.get("origin")
    if origin and origin != "null":
        if urlsplit(origin).netloc.lower() != request.headers.get("host", "").lower():
            raise HTTPException(403, "Cross-origin request rejected")


Authed = Depends(current_user)
Csrf = Depends(csrf_check)


def profile_download_token(request, path):
    # A session-bound form token; never expose the HttpOnly session cookie.
    return hmac.new(request.cookies.get(COOKIE, "").encode(), ("profile-download:" + path).encode(), hashlib.sha256).hexdigest()


async def profile_download_csrf(request: Request):
    if request.headers.get("x-requested-with") == "fetch":
        csrf_check(request)
        return
    request.state.native_profile_download = request.headers.get("content-type", "").startswith("application/x-www-form-urlencoded")
    origin = request.headers.get("origin")
    if origin and origin != "null" and urlsplit(origin).netloc.lower() != request.headers.get("host", "").lower():
        raise HTTPException(403, "Cross-origin request rejected")
    body = bytearray()
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > 256:
            raise HTTPException(413, "Refresh the page before downloading your profile")
    try:
        token = parse_qs(body.decode("utf-8"), max_num_fields=1).get("csrf", [""])[0]
    except (ValueError, UnicodeError):
        token = ""
    if not request.cookies.get(COOKIE) or not hmac.compare_digest(token.encode(), profile_download_token(request, request.url.path).encode()):
        raise HTTPException(403, "Refresh the page before downloading your profile")
    request.state.native_profile_download = True


def event(kind: str, user: dict[str, Any] | None, client: str | None = None, detail: str | None = None) -> None:
    db.add_event(kind, client, user["username"] if user else None, detail)
