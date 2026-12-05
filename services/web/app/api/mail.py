"""Admin API: mail."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter

from .. import mail
from ..core import db
from ..schemas import MailTestBody
from ..web import Authed, Csrf, event

router = APIRouter()


@router.get("/api/mail/settings")
def get_mail_settings(user: dict[str, Any] = Authed):
    return mail.status(db)


@router.put("/api/mail/settings", dependencies=[Csrf])
def set_mail_settings(body: mail.MailSettings, user: dict[str, Any] = Authed):
    result = mail.save(db, body)
    event("mail_settings_changed", user, None, "password changed" if body.password is not None else None)
    return result


@router.post("/api/mail/test", dependencies=[Csrf])
def test_mail(body: MailTestBody, user: dict[str, Any] = Authed):
    to = mail.address(body.to)
    mail.send(db, to, "Проверка почты VPN-сервера", "Это проверочное письмо. Почта настроена.\n")
    event("mail_test_sent", user, None, to)
    return {"to": to}
