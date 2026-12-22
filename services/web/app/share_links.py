"""One-time profile links (/p/): creation, claiming and the pages they show."""
from __future__ import annotations

import base64
import functools
import hashlib
import html
import secrets
import time

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse

from . import auth, configs, network, pki, relay, relay_services, xray, xray_link
from .core import db, limiter
from .pki import PkiError
from .settings import settings
from .web import client_ip


def create_share_link(name: str, kind: str, hours: int, created_by: str, request: Request | None = None,
                      label: str | None = None) -> dict:
    """{"url", "import_url", "expires_at", "public"}: a one-time link to one profile of a valid client.
    label: the name of the device the relay profile or Xray key will be for."""
    if kind == "relay" and not relay.get_settings(db)["enabled"]:
        raise HTTPException(400, "Apple relay profiles are not offered (Relay → Settings)")
    if kind == "xray" and not xray.enabled(db):
        raise HTTPException(400, "Xray is off (3x-ui → Settings)")
    if pki.is_suspended(name):
        raise HTTPException(400, "This client is suspended; resume it first")
    if kind == "xray" or (kind == "relay" and relay.get_settings(db)["devices"]):
        configs.check(db, name)     # no link to a config the client has no room for
    token = secrets.token_urlsafe(24)
    now = int(time.time())
    db.execute("INSERT INTO share_tokens (token_hash, client_name, created_at, expires_at, created_by, kind, label) "
               "VALUES (?, ?, ?, ?, ?, ?, ?)", (auth.token_hash(token), name, now, now + hours * 3600, created_by, kind, label))
    base, public = share_base(request)
    url = f"{base}/p/{token}"
    return {"url": url, "import_url": f"openvpn://import-profile/{url}/download" if kind == "openvpn" else "",
            "expires_at": now + hours * 3600, "public": public, "kind": kind}


def share_base(request: Request | None = None) -> tuple[str, bool]:
    """(base address of one-time links, whether it is a public one). OVPN_PROFILE_BASE_URL, else the
    website hostname of Settings → Network (the gateway routes /p/ there from anywhere), else the
    address the admin is using."""
    if settings.profile_base_url:
        return settings.profile_base_url, True
    host = network.get_settings(db)["gateway"]["openvpn_host"]
    if host:
        return "https://" + host, True
    return (str(request.base_url).rstrip("/") if request else ""), False


def xray_url(name: str, request: Request | None = None) -> tuple[str, bool]:
    """(the client's Xray link, whether its address is a public one)."""
    base, public = share_base(request)
    return f"{base}/s/{xray_link.current(db, name)}", public


# A spent link keeps handing out the same file for a few minutes: iOS fetches a relay profile twice
# (Safari, then the profile installer), and a page closed by mistake can be opened again.
SHARE_GRACE = 600
# A request that spent a link but never finished its file (the UI stopped) gives the link back
# after this long; making the file takes seconds.
SHARE_CLAIM = 120


def shared_link(token: str, request: Request) -> tuple[str, str]:
    """(client, kind) of a one-time link that is unused, or spent less than SHARE_GRACE ago.
    Wrong links from one address are slowed down."""
    key = f"share|{client_ip(request)}"
    wait = limiter.attempt(key)
    if wait:
        raise HTTPException(429, f"Too many attempts, try again in {wait}s", headers={"Retry-After": str(wait)})
    now = int(time.time())
    row = db.one("SELECT client_name, kind FROM share_tokens WHERE token_hash = ? AND "
                 "((expires_at > ? AND (used_at IS NULL OR claimed_at < ?)) OR served_until >= ?)",
                 (auth.token_hash(token), now, now - SHARE_CLAIM, now))
    if row is None or not (settings.pki_dir / "issued" / f"{row['client_name']}.crt").exists():
        raise HTTPException(404, "This link is invalid, expired or already used")
    limiter.success(key)
    return row["client_name"], row["kind"]


def share_content(token: str, name: str, kind: str, request: Request) -> bytes:
    """The file behind a link: made once, by the request that spends the link; the same bytes to
    every request within SHARE_GRACE. A failure leaves the link unused: a request waiting for the
    first one then makes the file itself, as it does when the first never finishes."""
    token_hash = auth.token_hash(token)
    deadline = time.monotonic() + 30
    while True:
        now = int(time.time())
        with db.tx() as conn:
            claimed = conn.execute("UPDATE share_tokens SET used_at = ?, claimed_at = ?, served_until = ? WHERE token_hash = ? "
                                   "AND expires_at > ? AND (used_at IS NULL OR claimed_at < ?)",
                                   (now, now, now + SHARE_GRACE, token_hash, now, now - SHARE_CLAIM)).rowcount
            if claimed:         # in the same transaction: a link is never spent without a trace
                db.add_event("profile_link_used", name, None, client_ip(request), conn=conn)
        if claimed:
            break
        # Spent already: wait for what the first request makes (it may still be signing).
        row = db.one("SELECT content, used_at FROM share_tokens WHERE token_hash = ? AND "
                     "((used_at IS NULL AND expires_at > ?) OR served_until >= ?)", (token_hash, now, now))
        if row is None:
            raise HTTPException(404, "This link is invalid, expired or already used")
        if row["content"] is not None:
            return bytes(row["content"])
        if row["used_at"] is None:
            continue        # the first request failed and gave the link back: claim it
        if time.monotonic() > deadline:
            raise HTTPException(503, "The file is not ready yet, try again in a minute")
        time.sleep(0.5)
    try:
        label = db.one("SELECT label FROM share_tokens WHERE token_hash = ?", (token_hash,))["label"]
        if kind == "xray":
            configs.check(db, name)         # a new device would be refused: say so here, with what to do
            content = xray_url(name, request)[0].encode()
        elif kind == "relay":
            try:
                content = relay.profile(db, name, label)
            except configs.ConfigLimit:
                raise
            except PkiError:
                if relay_services.signing_config(db)["required"] or relay_services.signing_config(db)["url"]:
                    raise HTTPException(503, "The profile is temporarily unavailable. Please retry in a minute.")
                raise
        else:
            content = pki.build_profile(name).encode()
    except BaseException:
        # Only this request's claim: a later one may have taken over the link meanwhile.
        db.execute("UPDATE share_tokens SET used_at = NULL, served_until = NULL, claimed_at = NULL "
                   "WHERE token_hash = ? AND claimed_at = ?", (token_hash, now))
        raise
    db.execute("UPDATE share_tokens SET content = ?, claimed_at = NULL WHERE token_hash = ? AND claimed_at = ?",
               (content, token_hash, now))
    return content


SHARE_CSS = ("body{font:17px/1.5 system-ui,sans-serif;max-width:26rem;margin:12vh auto;padding:0 20px;"
             "color:#17263f;background:#fff}h1{font-size:1.4rem}a{display:block;margin:14px 0;padding:13px 16px;"
             "border-radius:8px;text-align:center;text-decoration:none;font-weight:600;color:#fff;background:#1f6feb}"
             "a+a{color:#1f6feb;background:none;border:1px solid}"
             "textarea{width:100%;box-sizing:border-box;font:13px/1.4 ui-monospace,monospace;padding:8px}"
             "svg{display:block;width:100%;max-width:18rem;margin:16px auto;background:#fff}"
             "@media(prefers-color-scheme:dark){body{color:#e9eef7;background:#0b1526}}")
SHARE_HEAD = ('<!doctype html><html lang="ru"><head><meta charset="utf-8">'
              '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
              "<title>TITLE</title><style>" + SHARE_CSS + "</style></head><body><h1>TITLE</h1>")
# The pages behind one-time links are for the people who get them: Russian, step by step.
SHARE_PAGES = {
    "openvpn": SHARE_HEAD.replace("TITLE", "Профиль OpenVPN")
    + "<p>Откройте эту страницу на том устройстве, где будет работать VPN. "
      "Сначала установите приложение OpenVPN Connect.</p>"
      '<a href="IMPORT_URL">Открыть в OpenVPN Connect</a><a href="DOWNLOAD_URL">Скачать файл .ovpn</a>'
      "<p>Если кнопка «Открыть» не сработала, скачайте файл и откройте его в OpenVPN Connect. "
      "Профиль выдаётся один раз.</p></body></html>",
    "relay": SHARE_HEAD.replace("TITLE", "Профиль Apple Relay")
    + "<p>Откройте эту страницу в Safari на iPhone, iPad или Mac, где будет работать защита.</p>"
      "<p>Если на устройстве уже есть профиль «… Relay · имя» от этого сервера, сначала удалите его: Настройки → "
      "Основные → VPN и управление устройством. На Mac: Системные настройки → Основные → Управление устройством.</p>"
      '<a href="DOWNLOAD_URL">Установить профиль</a>'
      "<p>Затем откройте Настройки → «Профиль загружен» → «Установить». На Mac: Системные настройки → Основные → "
      "Управление устройством. "
      "Профиль выдаётся один раз.</p></body></html>",
    "xray": SHARE_HEAD.replace("TITLE", "Ссылка Xray")
    + "<p>Откройте эту страницу на том устройстве, где будет работать Xray. "
      "Не закрывайте следующую страницу, пока не добавите ссылку в приложение.</p>"
      '<a href="DOWNLOAD_URL">Показать мою ссылку</a></body></html>',
}


def xray_page(url: str) -> str:
    """How to add the client's Xray link to an app: shown behind a one-time link, and at the link itself in a browser."""
    buttons = "".join(f'<a href="{html.escape(target.format(url=url), quote=True)}">Добавить в {app}</a>' for app, target in xray_link.APPS)
    return (SHARE_HEAD.replace("TITLE", "Ссылка Xray")
            + "<ol><li>Установите Happ, INCY или v2RayTun из магазина приложений.</li>"
              "<li>Нажмите кнопку вашего приложения.</li>"
              "<li>В приложении выберите сервер и подключитесь. Если один не работает, выберите другой.</li></ol>"
            + buttons
            + "<p>Если кнопка не сработала, скопируйте ссылку и добавьте её в приложении из буфера обмена:</p>"
              '<textarea readonly rows="3" aria-label="Ссылка Xray">' + html.escape(url) + "</textarea>"
              "<p>Или отсканируйте QR-код приложением на другом устройстве.</p>" + pki.qr_svg(url, inline=True)
            + "<p>Ссылка личная, не пересылайте её. Каждое устройство занимает одно место.</p></body></html>")


SHARE_ERRORS = {
    404: ("Ссылка недействительна", "Она уже использована или прошёл час. Запросите новую ссылку в боте или у администратора."),
    429: ("Слишком много попыток", "Подождите немного и откройте ссылку снова."),
}
SHARE_LIMIT = ("Слишком много устройств", "У вас уже столько подключений (Apple Relay и Xray), сколько разрешено. "
               "Каждое устройство занимает одно место. Удалите ненужное в Telegram-боте: "
               "нажмите на него в главном меню. Потом откройте ссылку снова.")
SHARE_FAILED = ("Профиль сейчас не готов", "Попробуйте ещё раз через минуту. Если не получится — напишите администратору.")


def share_errors(handler):
    """A failed one-time link shows a short page in the recipient's language, not an API error."""
    @functools.wraps(handler)
    def page(token: str, request: Request):
        try:
            return handler(token, request)
        except HTTPException as exc:
            status, headers = exc.status_code, dict(exc.headers or {})
        except configs.ConfigLimit:
            status, headers = 409, {}
        except PkiError:
            status, headers = 400, {}
        title, text = SHARE_LIMIT if status == 409 else SHARE_ERRORS.get(status, SHARE_FAILED)
        return HTMLResponse(SHARE_HEAD.replace("TITLE", title) + f"<p>{text}</p></body></html>", status_code=status,
                            headers={**headers, "Content-Security-Policy": SHARE_CSP})
    return page


SHARE_CSP = ("default-src 'none'; style-src 'sha256-" + base64.b64encode(hashlib.sha256(SHARE_CSS.encode()).digest()).decode()
             + "'; frame-ancestors 'none'; base-uri 'none'")
