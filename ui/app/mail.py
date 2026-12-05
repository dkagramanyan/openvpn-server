"""Email from this server: an administrator sends a client its one-time links (Settings → Email).

The SMTP password is write-only, like the Telegram token: it is saved here and never sent back.
"""
from __future__ import annotations

import json
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
from typing import Literal

from pydantic import BaseModel, Field

from .pki import PkiError

ADDRESS = re.compile(r"[^@\s<>\"',;]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
TIMEOUT = 20
KIND_NAMES = {"openvpn": "OpenVPN", "relay": "Apple Relay (iPhone, iPad, Mac)", "xray": "Xray"}


class MailSettings(BaseModel):
    host: str = Field(default="", max_length=253)
    port: int = Field(default=587, ge=1, le=65535)
    security: Literal["starttls", "tls", "none"] = "starttls"
    username: str = Field(default="", max_length=256)
    password: str | None = Field(default=None, max_length=256)     # None keeps the saved one, "" removes it
    sender: str = Field(default="", max_length=256)                # the From address
    sender_name: str = Field(default="", max_length=100)


def address(value: str) -> str:
    value = value.strip()
    local, _, domain = value.rpartition("@")
    value = f"{local}@{domain.lower()}"
    if len(value) > 254 or not ADDRESS.fullmatch(value):
        raise PkiError("Enter an email address, such as name@example.com")
    return value


def config(db) -> dict:
    return {**MailSettings().model_dump(), **json.loads(db.get_setting("mail", "{}"))}


def status(db) -> dict:
    """Settings → Email without the password."""
    saved = config(db)
    return {**{k: v for k, v in saved.items() if k != "password"},
            "password_set": bool(saved.get("password")), "configured": bool(saved["host"] and saved["sender"])}


def save(db, body: MailSettings) -> dict:
    data = body.model_dump()
    data["host"] = data["host"].strip().lower()
    if data["host"] and (not re.fullmatch(r"[a-z0-9.-]{1,253}", data["host"]) or data["host"].startswith(("-", "."))):
        raise PkiError("SMTP server: enter a hostname without a scheme or port")
    data["sender"] = address(data["sender"]) if data["sender"].strip() else ""
    data["sender_name"] = " ".join(data["sender_name"].split())
    data["username"] = data["username"].strip()
    if data["password"] is None:
        data["password"] = config(db).get("password", "")
    if data["host"] and not data["sender"]:
        raise PkiError("Enter the sender address")
    db.set_setting("mail", json.dumps(data))
    return status(db)


def send(db, to: str, subject: str, text: str) -> None:
    """One plain-text message. A failure raises PkiError with what the server said, never the password."""
    saved = config(db)
    if not saved["host"] or not saved["sender"]:
        raise PkiError("Email is not set up (Settings → Email)")
    message = EmailMessage()
    message["From"] = formataddr((saved["sender_name"], saved["sender"]))
    message["To"] = address(to)
    message["Subject"] = subject
    message["Date"] = time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime())
    message["Message-ID"] = make_msgid(domain=saved["sender"].rpartition("@")[2])
    message.set_content(text)
    context = ssl.create_default_context()
    try:
        if saved["security"] == "tls":
            server = smtplib.SMTP_SSL(saved["host"], saved["port"], timeout=TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(saved["host"], saved["port"], timeout=TIMEOUT)
        with server:
            if saved["security"] == "starttls":
                server.starttls(context=context)
            if saved["username"]:
                server.login(saved["username"], saved.get("password") or "")
            server.send_message(message)
    except smtplib.SMTPAuthenticationError:
        raise PkiError("The mail server refused the login and password") from None
    except smtplib.SMTPRecipientsRefused:
        raise PkiError("The mail server refused this recipient address") from None
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise PkiError(f"Could not send the email: {exc.__class__.__name__}: {str(exc)[:200]}") from None


def keys_text(name: str, links: list[dict], start_link: str | None) -> str:
    """The message with a client's one-time links, in Russian like the bot."""
    until = time.strftime("%d.%m.%Y %H:%M", time.localtime(max(link["expires_at"] for link in links)))
    lines = ["Здравствуйте.", "", f"Ссылки для подключения к VPN ({name}). Каждая ссылка открывается один раз "
             f"и действует до {until}. Откройте её на том устройстве, где будет работать VPN.", ""]
    for link in links:
        lines += [KIND_NAMES[link["kind"]] + ":", link["url"], ""]
    if start_link:
        lines += ["Управлять подключениями можно в Telegram-боте:", start_link, ""]
    lines.append("Если ссылка не открывается, напишите тому, кто вас добавил.")
    return "\n".join(lines) + "\n"
