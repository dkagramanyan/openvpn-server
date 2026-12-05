"""Telegram bot: a client gets its own profile links and portal password.

The admin writes the client's Telegram username on the client page. The first message from that
username binds its numeric Telegram id, which alone is trusted from then on (usernames can be
changed and taken by someone else). A one-time start link from /add binds whoever opens it.
Long polling: no port to open, one poller per bot token; updates are handled by a few workers,
one at a time per chat.

One menu message per chat (a "screen"): a press on a button under it edits it in place; a typed
command sends a new screen and deletes the old one (or takes its buttons away when Telegram no longer
lets it be deleted). Bot admins (Settings → Telegram) add clients and manage the ones they added;
the owner's admin chat manages every client.
"""
from __future__ import annotations

import collections
import hashlib
import http.client
import io
import json
import logging
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

import segno

from .configs import ConfigLimit

log = logging.getLogger("telegram")

USERNAME = re.compile(r"^[a-z0-9_]{5,32}$")
ACTIONS_PER_HOUR = 20       # links and passwords one Telegram account may ask for
STALE = 60                  # seconds: a message older than this, found after a start or an outage, is dropped
PASSWORD_REPEAT = 60        # seconds in which a second press does not make another password
DELETE_AFTER = 600          # seconds after which the bot deletes the message with a password
START_DAYS = 7              # a start link from /add works this long, once
MAX_RETRY_AFTER = 60        # a 429 asking to wait longer than this is not waited for
WORKERS = 4
UNKNOWN_LIMIT = 10000       # unknown accounts remembered for an hour; beyond this they get no answer

# Typed commands, and the labels of the keyboards of 2.7-2.13 (persistent ones stay on phones).
ALIASES = {"openvpn": "openvpn", "/openvpn": "openvpn", "🔐 openvpn": "openvpn",
           "apple relay": "relay", "/relay": "relay", "🍏 apple relay": "relay",
           "xray": "xray", "/xray": "xray", "🚀 xray": "xray",
           "пароль от сайта": "password", "portal password": "password", "🔑 пароль от портала": "password", "/password": "password",
           "мой доступ": "home", "status": "home", "ℹ️ мой доступ": "home", "/status": "home",
           "мои подключения": "devices", "/configs": "devices", "/devices": "devices",
           "помощь": "help", "❓ помощь": "help", "/help": "help", "/start": "home", "/menu": "home",
           "/connect": "connect", "/users": "users"}
COMMANDS = [{"command": "start", "description": "Меню"},
            {"command": "connect", "description": "Подключить устройство"},
            {"command": "devices", "description": "Мои устройства"},
            {"command": "password", "description": "Новый пароль от сайта"},
            {"command": "help", "description": "Помощь"}]
KINDS = {"openvpn": "OpenVPN", "relay": "Apple Relay", "xray": "Xray"}
HOME, BACK = ("Главное меню", "home"), ("Назад", "home")
PAGE = 10                   # clients per page in the admin's list (two a row)
WIZARD_TTL = 900            # seconds an unfinished "add a user" waits for the admin
DAYS = ((30, "30 дн."), (90, "90 дн."), (365, "1 год"))

# The steps after a link, when the bot does not know the device (a typed /openvpn, a button of 2.14).
LINK_STEPS = {
    "openvpn": ("1. Поставьте приложение OpenVPN Connect.\n"
                "2. Откройте ссылку на этом же устройстве и нажмите «Открыть в OpenVPN Connect».\n"
                "3. Включите профиль в приложении.\n\n"
                "Если приложение не открылось, скачайте на той же странице файл .ovpn и откройте его в OpenVPN Connect. "
                "Один профиль работает на всех ваших устройствах."),
    "relay": ("1. Откройте ссылку в Safari (если она открылась в Telegram, нажмите значок компаса).\n"
              "2. Нажмите «Установить профиль».\n"
              "3. В Настройках нажмите вверху «Профиль загружен» и установите его.\n\n"
              "Профиль работает на одном устройстве."),
    "xray": ("1. Поставьте v2RayTun (на компьютер — Hiddify).\n"
             "2. Откройте ссылку, нажмите «Показать мой ключ» и скопируйте ключ.\n"
             "3. В v2RayTun нажмите «+», выберите «Импорт из буфера обмена» и подключитесь.\n\n"
             "Ключ показывается по ссылке 10 минут после первого открытия, так что добавьте его сразу. "
             "Ключ работает на одном устройстве."),
}
# Setting up a device (2.15): what it is decides the way to connect; the others stay one tap away.
PLATFORMS = {"ios": "iPhone / iPad", "android": "Android", "mac": "Mac", "win": "Windows", "linux": "Linux / роутер"}
PLATFORM_LABELS = {"ios": "iPhone/iPad", "android": "Android", "mac": "Mac", "win": "Windows", "linux": "Linux"}
APPS = {("openvpn", "ios"): ("OpenVPN Connect", "Открыть App Store", "https://apps.apple.com/app/id590379981"),
        ("openvpn", "mac"): ("OpenVPN Connect", "Скачать OpenVPN Connect", "https://openvpn.net/client/"),
        ("openvpn", "android"): ("OpenVPN Connect", "Открыть Google Play",
                                 "https://play.google.com/store/apps/details?id=net.openvpn.openvpn"),
        ("openvpn", "win"): ("OpenVPN Connect", "Скачать OpenVPN Connect", "https://openvpn.net/client/"),
        ("xray", "ios"): ("v2RayTun", "Открыть App Store", "https://apps.apple.com/app/id6476628951"),
        ("xray", "mac"): ("v2RayTun", "Открыть App Store", "https://apps.apple.com/app/id6476628951"),
        ("xray", "android"): ("v2RayTun", "Открыть Google Play", "https://play.google.com/store/apps/details?id=com.v2raytun.android"),
        ("xray", "win"): ("Hiddify", "Скачать Hiddify", "https://github.com/hiddify/hiddify-app/releases"),
        ("xray", "linux"): ("Hiddify", "Скачать Hiddify", "https://github.com/hiddify/hiddify-app/releases")}
ABOUT = {"relay": "без приложений, встроен в iPhone, iPad и Mac; профиль на одно устройство.",
         "openvpn": "приложение OpenVPN Connect; один профиль на все ваши устройства.",
         "xray": "приложение v2RayTun или Hiddify; работает, когда OpenVPN не подключается. Ключ на одно устройство."}
KEY_STEPS = {
    "openvpn": ("Откройте ссылку на этом устройстве и нажмите «Открыть в OpenVPN Connect», затем включите профиль. "
                "Если приложение не открылось, скачайте там файл .ovpn и откройте его в приложении."),
    "relay": ("1. Откройте ссылку в Safari (если она открылась в Telegram, нажмите значок компаса).\n"
              "2. Нажмите «Установить профиль».\n"
              "3. В Настройках нажмите вверху «Профиль загружен» и установите его."),
    "xray": ("Откройте ссылку, нажмите «Показать мой ключ» и скопируйте ключ. В приложении нажмите «+» → "
             "«Импорт из буфера обмена» и подключитесь. Ключ показывается 10 минут после первого открытия."),
}
WHAT = {"relay": "профиль", "xray": "ключ"}
HELP = {
    "conn": ("Не подключается\n\n1. Проверьте, что VPN включён в приложении, и откройте любой сайт.\n"
             "2. Переключите сеть: Wi-Fi или мобильный интернет.\n"
             "3. Попробуйте другой способ: на iPhone и Mac — Apple Relay, на других устройствах — Xray.\n"
             "4. Не помогло — перевыпустите профиль или ключ в «Мои устройства»."),
    "site": ("Не открывается сайт или приложение\n\n1. Выключите и снова включите VPN.\n"
             "2. Попробуйте другой способ подключения.\n"
             "3. Если не открывается только один сайт, напишите администратору его адрес."),
    "slow": ("Медленно\n\n1. Переключите сеть: Wi-Fi или мобильный интернет.\n"
             "2. Попробуйте другой способ подключения: в разных сетях быстрее разные.\n"
             "3. Выключите VPN на устройствах, где он сейчас не нужен."),
}
ONCE = "\n\nСсылка одноразовая и работает час."
ENDED = "Ваш доступ закончился или отозван. Чтобы его вернуть, напишите администратору."
SUSPENDED = ("Доступ приостановлен администратором: устройства сейчас не подключаются. Профили и ключи сохранены, "
             "когда доступ вернут, всё заработает без новой настройки.")
TOO_MANY = "Слишком много запросов. Попробуйте через час."
ADD_REFUSED = {"name": "Имя клиента не подходит: до 64 латинских букв, цифр и знаков _ . @ -, первый знак — буква или цифра.",
               "name_taken": "Клиент {name} уже есть.",
               "username": "Имя в Telegram не подходит: 5–32 латинские буквы, цифры или _.",
               "username_taken": "@{username} уже указан у клиента {other}.",
               "quota": "Вы уже добавили столько пользователей, сколько разрешено ({other}). Попросите владельца сервера "
                        "поднять лимит или отзовите доступ тому, кому он больше не нужен."}


def normalize(username: str) -> str:
    """Telegram username as stored: no "@", lower case. Raises ValueError when invalid."""
    value = username.strip().removeprefix("@").lower()
    if not USERNAME.match(value):
        raise ValueError("A Telegram username has 5–32 letters, digits or underscores")
    return value


def day(ts: float) -> str:
    return time.strftime("%d.%m.%Y", time.localtime(ts))


def clock(ts: float) -> str:
    return time.strftime("%H:%M", time.localtime(ts))


def size(n: int) -> str:
    for unit, scale in (("ГБ", 1 << 30), ("МБ", 1 << 20), ("КБ", 1 << 10)):
        if n >= scale:
            return f"{n / scale:.1f} {unit}".replace(".", ",")
    return f"{n} Б"


def usable(info: dict) -> bool:
    """The client may connect now: a valid certificate and not suspended."""
    return bool(info["valid"]) and not info.get("suspended")


def ago(ts: float) -> str:
    seconds = max(0, time.time() - ts)
    if seconds < 120:
        return "только что"
    if seconds < 3600:
        return f"{int(seconds // 60)} мин назад"
    if seconds < 86400:
        return f"{int(seconds // 3600)} ч назад"
    return f"{int(seconds // 86400)} дн. назад"


class ApiError(Exception):
    def __init__(self, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.retry_after = retry_after      # seconds, from a 429 "Too Many Requests"


class Refused(Exception):
    """An admin action the server refused; the message is shown to the admin as it is."""


class AddRefused(Exception):
    """/add could not create the client. reason: a key of ADD_REFUSED; other: the client that has the username."""
    def __init__(self, reason: str, other: str = ""):
        super().__init__(reason)
        self.reason, self.other = reason, other


class Api:
    """The Bot API over HTTPS. The token is part of the URL: never log a URL or a request."""
    bot_id: int | None = None       # from getMe, once the poller starts with this token

    def __init__(self, token: str, base: str = "https://api.telegram.org"):
        self._url = f"{base.rstrip('/')}/bot{token}/"

    def call(self, method: str, http_timeout: float = 15, files: dict | None = None, **params):
        """files: {field: (filename, bytes)}, sent as a form upload (a photo); the rest as JSON."""
        # http_timeout, not timeout: "timeout" is a parameter of getUpdates itself (the long poll).
        if files:
            boundary = secrets.token_hex(16)
            parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'.encode()
                     + (value if isinstance(value, str) else json.dumps(value)).encode() + b"\r\n" for key, value in params.items()]
            parts += [f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"; filename="{filename}"\r\n'
                      "Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n"
                      for key, (filename, data) in files.items()]
            body, kind = b"".join(parts) + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"
        else:
            body, kind = json.dumps(params).encode(), "application/json"
        request = urllib.request.Request(self._url + method, data=body, headers={"Content-Type": kind})
        try:
            with urllib.request.urlopen(request, timeout=http_timeout) as response:
                body = json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                body = json.load(exc)
            except ValueError:
                raise ApiError(f"{method}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            raise ApiError(f"{method}: {getattr(exc, 'reason', exc)}") from None
        if not body.get("ok"):
            raise ApiError(f"{method}: {body.get('description', 'error')}", (body.get("parameters") or {}).get("retry_after"))
        return body["result"]


class Bot:
    """link(name, kind, label=None) -> {"url", "expires_at", "public"}: label names the device;
    password(name) -> (username, password, save): save() makes that password the valid one;
    info(name) -> {"valid", "guest", "expires_at", "relay", "xray", "configs", "portal_url"};
    configs(name) -> {"used", "limit", "items": [{"kind", "id", "key", "state", "label", "since", "last_seen", "online"}]};
    remove(name, kind, key) -> bool: the client's relay device or Xray key ends (False: it was not there);
    rename(name, kind, key, label) -> bool: a new name for one of them;
    add_client(name, username, guest=False, days=None, limit=None, added_by=None) -> name: a new client,
    or AddRefused;
    admin: the operations of bot admins (see main.BotAdmin): clients(scope), card(name), renew(name, days, actor),
    access(name, guest, actor), limit(name, value, actor), revoke(name, actor); they raise Refused."""

    def __init__(self, api: Api | None, db, link: Callable, password: Callable, info: Callable, admin_chat: int | None = None,
                 configs: Callable | None = None, remove: Callable | None = None, add_client: Callable | None = None,
                 admin=None, rename: Callable | None = None):
        self.api, self.db, self.admin_chat = api, db, admin_chat
        self.link, self.password, self.info = link, password, info
        self.configs, self.remove, self.add_client, self.admin, self.rename = configs, remove, add_client, admin, rename
        self.username: str | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pool = ThreadPoolExecutor(WORKERS, thread_name_prefix="telegram")
        self._lock = threading.Lock()               # the dicts below and the per-chat queues
        self._deleting = threading.Lock()           # the list of messages to delete, in the database
        self._queues: dict[int | None, collections.deque] = {}
        self._local = threading.local()             # .api: the bot that received the update being handled
        self._recent: dict[int, collections.deque] = {}
        self._asked: dict[int, float] = {}          # when an unknown account was last answered
        self._passwords: dict[str, float] = {}      # when a client was last sent a password
        self._wizards: dict[int, dict] = {}         # chat -> an admin's unfinished "add a user"
        self._asks: dict[int, dict] = {}            # chat -> what the bot asked to type (a device's name)
        self._links: dict[int, tuple] = {}          # chat -> (the last link shown, when): for its QR code
        self._full: dict[str, float] = {}           # client -> when its admin was told all its places are taken
        self._confirms: dict[int, tuple] = {}       # owner's chat -> (what to restart, nonce, when asked)
        self._search: dict[int, str] = {}           # admin's chat -> the last search in the users list
        self._drafts: dict[int, dict] = {}          # owner's chat -> a broadcast waiting for "Отправить"
        self._broadcasting = False                  # one broadcast at a time
        self.spawn: Callable = lambda job: threading.Thread(target=job, name="telegram-broadcast", daemon=True).start()
        self._housekept = 0.0

    @property
    def configured(self) -> bool:
        return self.api is not None

    def configure(self, api: Api | None, admin_chat: int | None, username: str | None = None) -> None:
        """A new token or admin chat, from Settings → Telegram. The poller switches after its current poll."""
        self.api, self.admin_chat, self.username = api, admin_chat, username

    # -- lifecycle --------------------------------------------------------------
    def start(self) -> None:
        self._thread = threading.Thread(target=self.run, name="telegram-bot", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._pool.shutdown(wait=False, cancel_futures=True)

    def run(self) -> None:
        offset, wait, polling, catching_up = None, 5, None, True
        while not self._stop.is_set():
            try:                            # ApiError, or anything unforeseen: the bot keeps polling
                api = self.api
                if api is None:             # no token yet
                    self._stop.wait(5)
                    continue
                if api is not polling:      # a new token (or the same one saved again): its own updates
                    self.prepare(api)
                    offset, polling, catching_up = self.saved_offset(api), api, True
                self.housekeeping(api)
                params = {"timeout": 0 if catching_up else 50, "allowed_updates": ["message", "callback_query"]}
                if offset is not None:
                    params["offset"] = offset
                updates = api.call("getUpdates", http_timeout=60, **params)
                wait = 5
                if self.api is not api:     # replaced during the poll: these belong to the old bot
                    continue
                if updates:                 # saved before handling: a restart never hands out a link twice
                    offset = max(u["update_id"] for u in updates) + 1
                    self.db.set_setting("telegram_offset", json.dumps({"bot": api.bot_id, "offset": offset}))
                for update in updates:
                    if catching_up and self.stale(update):
                        log.info("Telegram: update %s is too old, dropped", update["update_id"])
                        self.expired_press(api, update)
                    else:
                        self.dispatch(api, update)
                catching_up = len(updates) >= 100       # a full batch: more of the backlog follows
            except Exception as exc:
                pause = max(wait, getattr(exc, "retry_after", None) or 0)
                log.warning("Telegram: %s; retrying in %d s", exc, pause)
                self._stop.wait(pause)
                wait, catching_up = min(wait * 2, 300), True

    def prepare(self, api) -> None:
        """A token the poller has not used yet: who the bot is, and its command menu."""
        me = api.call("getMe")
        api.bot_id, self.username = me.get("id"), me.get("username")
        log.info("Telegram bot @%s is polling", self.username)
        try:
            api.call("setMyCommands", commands=COMMANDS)
        except ApiError as exc:
            log.warning("Telegram: the command menu was not set: %s", exc)

    def saved_offset(self, api) -> int | None:
        saved = json.loads(self.db.get_setting("telegram_offset", "{}"))
        return saved.get("offset") if saved.get("bot") == api.bot_id else None

    @staticmethod
    def stale(update: dict) -> bool:
        """Sent more than STALE seconds ago. Only asked of the backlog after a start or an outage: a
        press on a button carries no time of its own, only that of its message (when the list came)."""
        message = update.get("message") or (update.get("callback_query") or {}).get("message") or {}
        return max(message.get("date") or 0, message.get("edit_date") or 0) < time.time() - STALE

    @staticmethod
    def expired_press(api, update: dict) -> None:
        """A press dropped after a start or an outage still gets its answer: no endless spinner."""
        if update.get("callback_query"):
            try:
                api.call("answerCallbackQuery", callback_query_id=update["callback_query"]["id"],
                         text="Бот был недоступен. Нажмите ещё раз.")
            except ApiError:
                pass

    @staticmethod
    def chat_of(update: dict) -> int | None:
        message = update.get("message") or (update.get("callback_query") or {}).get("message") or {}
        return (message.get("chat") or {}).get("id")

    def dispatch(self, api, update: dict) -> None:
        """Handle the update in a worker; the updates of one chat one after another, in order."""
        chat = self.chat_of(update)
        with self._lock:
            if chat in self._queues:
                self._queues[chat].append((api, update))
                return
            self._queues[chat] = collections.deque([(api, update)])
        self._pool.submit(self._drain, chat)

    def _drain(self, chat: int | None) -> None:
        while True:
            with self._lock:
                if not self._queues[chat]:
                    del self._queues[chat]
                    return
                api, update = self._queues[chat].popleft()
            self.process(api, update)

    def process(self, api, update: dict) -> None:
        self._local.api = api
        try:
            if update.get("callback_query"):
                self.handle_button(update["callback_query"])        # answers its own failures
            else:
                self.handle(update.get("message"))
        except Exception:       # one bad message must not stop the bot
            log.exception("Telegram: update %s failed", update.get("update_id"))
            chat = self.chat_of(update)
            try:
                if chat and update.get("message"):
                    self.send(chat, "Не получилось выполнить запрос. Попробуйте ещё раз через минуту.")
            except Exception:
                pass
        finally:
            self._local.api = None

    def housekeeping(self, api) -> None:
        """Between two polls, every 15 s at most: due deletions, notices of installed relay profiles, and
        the owner's alerts when a part of the server stops."""
        if time.monotonic() - self._housekept < 15:
            return
        self._housekept = time.monotonic()
        self._local.api = api
        try:
            for job in (self.delete_due, self.notice_enrolments, self.watch_server):
                try:
                    job()
                except Exception:
                    log.exception("Telegram: %s failed", job.__name__)
        finally:
            self._local.api = None

    # -- messages ---------------------------------------------------------------
    def call(self, method: str, **params):
        """A Bot API call through the bot that received the update being handled. After a 429 it waits
        as long as Telegram asks, once."""
        api = getattr(self._local, "api", None) or self.api
        if api is None:
            raise ApiError(f"{method}: no bot token")
        try:
            return api.call(method, **params)
        except ApiError as exc:
            if not exc.retry_after or exc.retry_after > MAX_RETRY_AFTER:
                raise
            self._stop.wait(exc.retry_after)
            return api.call(method, **params)

    def send(self, chat_id: int, text: str, buttons: list[list] | None = None, protect: bool = False) -> dict:
        """A plain message (notices, answers in the admin chat), with buttons under it if given."""
        params = {"chat_id": chat_id, "text": text, "link_preview_options": {"is_disabled": True}}
        if buttons:
            params["reply_markup"] = self.inline(buttons)
        if protect:             # no forwarding or saving of a link or password
            params["protect_content"] = True
        return self.call("sendMessage", **params)

    @staticmethod
    def inline(buttons: list[list]) -> dict:
        """Buttons under a message: (label, callback data) or (label, callback data, style) per button,
        or a ready Telegram button (a dict, e.g. one with copy_text)."""
        return {"inline_keyboard": [[b if isinstance(b, dict) else
                                     {"text": b[0], "callback_data": b[1], **({"style": b[2]} if len(b) > 2 else {})}
                                     for b in row] for row in buttons]}

    def edit(self, chat_id: int, message_id: int, text: str, buttons: list[list] | None = None) -> bool:
        """Change a message of the bot in place; without buttons, those under it go. False when
        Telegram refused (the message is gone, or too old); a second identical press is no failure."""
        params = {"chat_id": chat_id, "message_id": message_id, "text": text, "link_preview_options": {"is_disabled": True},
                  "reply_markup": self.inline(buttons or [])}
        try:
            self.call("editMessageText", **params)
            return True
        except ApiError as exc:
            if "not modified" in str(exc):
                return True
            log.info("Telegram: a message was not edited: %s", exc)
            return False

    # -- the screen: one menu message per chat -----------------------------------
    def bot_id(self):
        return getattr(getattr(self._local, "api", None) or self.api, "bot_id", None)

    def screen(self, chat: int) -> dict | None:
        row = self.db.one("SELECT message_id, view, bot_id FROM telegram_screens WHERE chat_id = ?", (chat,))
        return row if row and row["bot_id"] == self.bot_id() else None

    def remember(self, chat: int, message_id: int, view: str) -> None:
        self.db.execute("INSERT INTO telegram_screens (chat_id, bot_id, message_id, view, at) VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT (chat_id) DO UPDATE SET bot_id = excluded.bot_id, message_id = excluded.message_id, "
                        "view = excluded.view, at = excluded.at", (chat, self.bot_id(), message_id, view, int(time.time())))

    def drop(self, chat: int, message_id: int) -> None:
        """An old screen goes. Telegram deletes messages of the last 48 hours only: an older one keeps
        its text but loses its buttons, so a chat never has two menus."""
        try:
            self.call("deleteMessage", chat_id=chat, message_id=message_id)
        except ApiError:
            try:
                self.call("editMessageReplyMarkup", chat_id=chat, message_id=message_id, reply_markup={"inline_keyboard": []})
            except ApiError as exc:
                log.info("Telegram: an old menu was left as it is: %s", exc)

    def clear_keyboard(self, chat: int) -> None:
        """The keyboard of 2.7-2.13 stays on a phone until a message takes it away; that message goes at once."""
        try:
            sent = self.call("sendMessage", chat_id=chat, text="Меню обновлено.", reply_markup={"remove_keyboard": True})
            self.call("deleteMessage", chat_id=chat, message_id=sent["message_id"])
        except ApiError as exc:
            log.info("Telegram: the old keyboard was not removed: %s", exc)

    def show(self, chat: int, text: str, buttons: list[list], view: str, message_id: int | None = None, keep: bool = False) -> int:
        """Put a screen in front of the person. message_id: the message whose button was pressed. The
        chat's current screen is edited in place. Any other message (one without protection: a list of
        2.13, a notice to the admin), a typed command, or a screen that cannot be edited gets a new
        screen, sent first, and the old ones go after: deleting first would leave the chat empty for a
        moment. Screens are protected: no forwarding or saving of the links and passwords they show."""
        old = self.screen(chat)
        if message_id is not None and old and old["message_id"] == message_id and self.edit(chat, message_id, text, buttons):
            if old and old["message_id"] != message_id:
                self.drop(chat, old["message_id"])
            self.remember(chat, message_id, view)
            return message_id
        if old is None and message_id is None:
            self.clear_keyboard(chat)
        sent = self.send(chat, text, buttons, protect=True)
        self.remember(chat, sent["message_id"], view)
        # keep: the pressed message is a notice (a request, a new device): it stays as a record.
        for gone in {old["message_id"] if old else None, None if keep else message_id} - {None, sent["message_id"]}:
            self.drop(chat, gone)
        return sent["message_id"]

    # -- notices and cleanup -------------------------------------------------------
    def notify_admin(self, text: str, buttons: list[list] | None = None) -> None:
        if self.admin_chat is None:
            return
        try:
            self.send(self.admin_chat, text, buttons)
        except ApiError as exc:
            log.warning("Telegram: the admin chat cannot be reached: %s", exc)

    def notify_client(self, client_name: str, text: str) -> bool:
        """A plain message to the client's bound Telegram account, if it has one. For notices from the
        rest of the UI: one try with a short timeout, never raises. True when Telegram took it."""
        api = self.api
        try:
            row = self.db.one("SELECT telegram_id FROM clients WHERE name = ?", (client_name,))
            if api is None or not row or row["telegram_id"] is None:
                return False
            api.call("sendMessage", http_timeout=5, chat_id=row["telegram_id"], text=text,
                     link_preview_options={"is_disabled": True})
            return True
        except Exception as exc:
            log.warning("Telegram: a notice to %s was not sent: %s", client_name, exc)
            return False

    def delete_later(self, chat_id: int, message_id: int, scrub: bool = False) -> None:
        """In DELETE_AFTER seconds: delete this message, or (scrub) take the password off the screen if
        it still shows one. Kept in the database: a restart does not forget it."""
        with self._deleting:
            pending = json.loads(self.db.get_setting("telegram_delete", "[]"))
            pending.append([self.bot_id(), chat_id, message_id, int(time.time()) + DELETE_AFTER] + (["scrub"] if scrub else []))
            self.db.set_setting("telegram_delete", json.dumps(pending))

    def delete_due(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        bot = self.bot_id()
        with self._deleting:
            pending = json.loads(self.db.get_setting("telegram_delete", "[]"))
            due = [p for p in pending if p[3] <= now]
            if due:
                self.db.set_setting("telegram_delete", json.dumps([p for p in pending if p[3] > now]))
        for bot_id, chat_id, message_id, _, *what in due:
            if bot_id != bot:       # sent by an earlier token: this bot cannot touch it
                continue
            if what == ["scrub"]:
                shown = self.screen(chat_id)
                if shown and shown["message_id"] == message_id and shown["view"] == "password":
                    self.edit(chat_id, message_id, "Пароль убран с экрана: прошло 10 минут. Он по-прежнему действует.", [[HOME]])
                    self.remember(chat_id, message_id, "home-note")
                continue
            try:
                self.call("deleteMessage", chat_id=chat_id, message_id=message_id)
            except ApiError as exc:     # deleted by the person already, or older than Telegram allows
                log.info("Telegram: a message was not deleted: %s", exc)

    def notice_enrolments(self) -> None:
        """Tell a bound client that a relay profile of theirs got installed (since the last look, at most an hour back)."""
        until = int(time.time()) - 2        # an enrolment of this very moment may not be committed yet
        since = self.db.get_setting("telegram_enrolled")
        self.db.set_setting("telegram_enrolled", str(until))
        if since is None:                   # the first look: nothing earlier is news
            return
        window = (max(int(since), until - 3600), until)
        rows = self.db.query("SELECT c.name, c.telegram_id, c.added_by, d.label FROM relay_devices d JOIN clients c ON c.name = d.client_name "
                             "WHERE d.revoked_at IS NULL AND d.enrolled_at > ? AND d.enrolled_at <= ? ORDER BY d.enrolled_at", window)
        for row in rows:
            if row["telegram_id"] is None:
                continue
            try:
                self.send(row["telegram_id"], "Профиль Apple Relay установлен на устройство.")
            except ApiError as exc:
                log.info("Telegram: an install notice was not sent: %s", exc)
        # The bot admin who added the client hears of each new device (the owner does not: too many).
        rows += self.db.query("SELECT c.name, c.added_by, k.label, 'xray' AS kind FROM xray_keys k JOIN clients c ON c.name = k.client_name "
                              "WHERE k.created_at > ? AND k.created_at <= ? ORDER BY k.created_at", window)
        for row in rows:
            if row["added_by"] is None or self.configs is None:
                continue
            data = self.configs(row["name"])
            kind = KINDS[row.get("kind") or "relay"]
            self.notify_manager(row["name"], f"У {row['name']} новое устройство: " + (f"{row['label']} · " if row["label"] else "")
                                + f"{kind}. Устройств: {data['used']} из {data['limit']}.",
                                [[("Открыть карточку", "nu:" + self.key(row["name"]))]])

    # -- who is writing --------------------------------------------------------------
    def bound_client(self, telegram_id: int) -> str | None:
        row = self.db.one("SELECT name FROM clients WHERE telegram_id = ?", (telegram_id,))
        return row["name"] if row else None

    @staticmethod
    def display(sender: dict) -> str:
        return " ".join(filter(None, (sender.get("first_name"), sender.get("last_name"))))[:128]

    def client_for(self, sender: dict) -> str | None:
        """The client bound to this Telegram account; binds it on first contact by username."""
        name = self.bound_client(sender["id"])
        if name:
            return name
        username = (sender.get("username") or "").lower()
        if not username:
            return None
        display = self.display(sender)
        with self.db.tx() as conn:
            bound = conn.execute("UPDATE clients SET telegram_id = ?, telegram_name = ? "
                                 "WHERE telegram = ? AND telegram_id IS NULL RETURNING name",
                                 (sender["id"], display, username)).fetchone()
            if bound:
                self.db.add_event("telegram_linked", bound["name"], "telegram", f"@{username} ({sender['id']})", conn=conn)
        if bound:
            with self._lock:
                self._asked.pop(sender["id"], None)
            self.notify_manager(bound["name"], f"@{username} ({display or 'без имени'}) привязан к клиенту {bound['name']}.")
        return bound["name"] if bound else None

    def admin_scope(self, sender: dict, chat: dict | None = None):
        """ALL for the owner (the admin chat of Settings), the admin's Telegram ID for a bot admin
        (who manages the clients they added), None for anyone else. A listed username gets the
        account's ID on its first message; from then on only the ID counts."""
        if self.admin_chat is not None and (sender.get("id") == self.admin_chat or (chat or {}).get("id") == self.admin_chat):
            return ALL
        if "id" not in sender:
            return None
        if self.db.one("SELECT 1 AS x FROM telegram_admins WHERE telegram_id = ?", (sender["id"],)):
            return sender["id"]
        username = (sender.get("username") or "").lower()
        if not username:
            return None
        try:
            with self.db.tx() as conn:
                bound = conn.execute("UPDATE telegram_admins SET telegram_id = ?, name = ? WHERE username = ? "
                                     "AND telegram_id IS NULL RETURNING id", (sender["id"], self.display(sender), username)).fetchone()
                if bound:
                    self.db.add_event("telegram_admin_linked", None, "telegram", f"@{username} ({sender['id']})", conn=conn)
        except Exception:       # the ID is listed under another entry already
            log.exception("Telegram: bot admin @%s not bound", username)
            return None
        return sender["id"] if bound else None

    @staticmethod
    def actor(sender: dict) -> dict:
        """Who did it, for the event log."""
        return {"username": "telegram:" + ("@" + sender["username"] if sender.get("username") else str(sender["id"]))}

    # -- start links from /add: they bind whoever opens them, once -----------------
    def start_link(self, name: str) -> str | None:
        """https://t.me/<bot>?start=<token> for a client made by an admin. Only the token's hash is kept,
        with the client's created_at: a client made again under this name is someone else."""
        if not self.username:
            return None
        token, now = secrets.token_urlsafe(24), int(time.time())
        created = self.db.one("SELECT created_at FROM clients WHERE name = ?", (name,))["created_at"]
        with self.db.tx() as conn:
            for row in conn.execute("SELECT key, value FROM settings WHERE starts_with(key, 'telegram_start:')").fetchall():
                if json.loads(row["value"])["expires_at"] < now:
                    conn.execute("DELETE FROM settings WHERE key = ?", (row["key"],))
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)",
                         ("telegram_start:" + hashlib.sha256(token.encode()).hexdigest(),
                          json.dumps({"client": name, "created_at": created, "expires_at": now + START_DAYS * 86400})))
        return f"https://t.me/{self.username}?start={token}"

    def bind_by_token(self, sender: dict, token: str) -> str | None:
        """The client of a valid start token, now bound to this Telegram account; the token is spent."""
        key = "telegram_start:" + hashlib.sha256(token.encode()).hexdigest()
        display = self.display(sender)
        with self.db.tx() as conn:
            row = conn.execute("DELETE FROM settings WHERE key = ? RETURNING value", (key,)).fetchone()
            data = json.loads(row["value"]) if row else None
            if not data or data["expires_at"] < time.time():
                return None
            # Not a client bound already (by its username since the link was made): the link cannot take it over.
            bound = conn.execute("UPDATE clients SET telegram_id = ?, telegram_name = ? WHERE name = ? AND created_at = ? "
                                 "AND telegram_id IS NULL RETURNING name", (sender["id"], display, data["client"], data["created_at"])).fetchone()
            if bound:
                self.db.add_event("telegram_linked", bound["name"], "telegram", f"start link ({sender['id']})", conn=conn)
        if not bound:
            return None
        with self._lock:
            self._asked.pop(sender["id"], None)
        account = "@" + sender["username"] if sender.get("username") else f"ID {sender['id']}"
        self.notify_manager(bound["name"], f"{account} ({display or 'без имени'}) привязан к клиенту {bound['name']} по ссылке.")
        return bound["name"]

    def admin_add(self, chat: int, args: list[str], scope) -> None:
        """/add <client name> <@telegram username>: a full-access client with the usual validity."""
        if len(args) != 2:
            self.send(chat, "Как добавить клиента: /add имя @имя_в_telegram\nИли кнопкой «Пользователи» в меню /start.")
            return
        name, username = args
        try:
            username = normalize(username)
            name = self.add_client(name, username, added_by=None if scope is ALL else scope)
        except ValueError:
            self.send(chat, ADD_REFUSED["username"])
            return
        except AddRefused as exc:
            self.send(chat, ADD_REFUSED[exc.reason].format(name=name, username=username, other=exc.other))
            return
        link = self.start_link(name)
        self.send(chat, f"Клиент {name} создан. Пусть он напишет боту с аккаунта @{username} или откроет ссылку:\n"
                  + (f"{link}\n\nСсылка одноразовая и работает {START_DAYS} дней." if link else "(бот ещё не подключился, ссылки нет)"))

    # -- limits ----------------------------------------------------------------------
    def allowed(self, telegram_id: int) -> bool:
        now = time.monotonic()
        with self._lock:
            self._prune(self._recent, now - 3600, lambda recent: recent[-1] if recent else 0)
            recent = self._recent.setdefault(telegram_id, collections.deque())
            while recent and recent[0] < now - 3600:
                recent.popleft()
            if len(recent) >= ACTIONS_PER_HOUR:
                return False
            recent.append(now)
            return True

    def refund(self, telegram_id: int) -> None:
        """A request that gave nothing does not count against the limit."""
        with self._lock:
            recent = self._recent.get(telegram_id)
            if recent:
                recent.pop()

    @staticmethod
    def _prune(entries: dict, before: float, when=lambda value: value) -> None:
        """Forget entries last touched before `before`, once there are many (one per Telegram account)."""
        if len(entries) > 1000:
            for key in [k for k, v in entries.items() if when(v) < before]:
                del entries[key]

    # -- typed messages ----------------------------------------------------------------
    def handle(self, message: dict | None) -> None:
        if not message or "from" not in message:
            return
        chat, sender = message.get("chat") or {}, message["from"]
        text = (message.get("text") or "").strip()
        command, _, argument = text.partition(" ")
        command = command.split("@", 1)[0].lower()
        if command == "/add" and self.add_client is not None:
            # Only from the admin chat or a bot admin; anyone else gets the usual answer to an unknown command.
            scope = self.admin_scope(sender, chat)
            if scope is not None and (chat.get("type") == "private" or chat.get("id") == self.admin_chat):
                self.admin_add(chat["id"], argument.split(), scope)
                return
        if chat.get("type") != "private":
            return
        chat_id = chat["id"]
        spent = False
        known = self.bound_client(sender["id"])
        if command == "/start" and argument.strip() and known is None:
            spent = self.bind_by_token(sender, argument.strip()) is None
        name = self.client_for(sender)
        scope = self.admin_scope(sender, chat)
        if name is None and scope is None:
            self.unknown(chat_id, sender, "Ссылка уже использована или устарела. " if spent else "")
            return
        ctx = {"chat": chat_id, "sender": sender, "name": name, "scope": scope, "message": None,
               "new": known is None and name is not None and command == "/start"}
        ask = self.asking(chat_id)
        if ask and text and not text.startswith("/"):
            self.forget_message(chat_id, message)
            screen = self.screen(chat_id)
            ctx["message"] = screen["message_id"] if screen else None
            self.render(ctx, *self.typed(ctx, ask, text))
            return
        wizard = self.wizard(chat_id) if scope is not None else None
        if wizard and wizard.get("step") == "username" and not text.startswith("/"):
            self.forget_message(chat_id, message)
            screen = self.screen(chat_id)
            ctx["message"] = screen["message_id"] if screen else None
            self.render(ctx, *self.wizard_input(ctx, wizard, text))
            return
        action = ALIASES.get(text.split("@", 1)[0].lower(), "home")
        self.render(ctx, *self.view(ctx, action))
        self.forget_message(chat_id, message)

    def typed(self, ctx: dict, ask: dict, text: str) -> tuple:
        """A typed answer to what the bot asked. Who may answer is checked again: rights can change meanwhile."""
        what = ask["what"]
        if what == "msg" and ctx["name"] is not None:
            return self.message_input(ctx, text)
        if what == "rename" and ctx["name"] is not None:
            return self.rename_input(ctx, ask, text)
        if what == "find" and ctx["scope"] is not None:
            return self.find_input(ctx, ask, text)
        if what == "mail" and ctx["scope"] is not None:
            return self.mail_input(ctx, ask, text)
        if what in ("adm", "bc") and ctx["scope"] is ALL:
            return self.owner_input(ctx, ask, text)
        with self._lock:
            self._asks.pop(ctx["chat"], None)
        return self.view(ctx, "home")

    def forget_message(self, chat: int, message: dict) -> None:
        """The person's own message goes too, so the chat keeps only the menu."""
        if message.get("message_id") is None:
            return
        try:
            self.call("deleteMessage", chat_id=chat, message_id=message["message_id"])
        except ApiError:
            pass

    def render(self, ctx: dict, text: str, buttons: list[list], view: str, after: Callable | None = None) -> None:
        message = self.show(ctx["chat"], text, buttons, view, ctx["message"], ctx.get("keep", False))
        if after:
            after(message)

    # -- button presses --------------------------------------------------------------
    def handle_button(self, query: dict) -> None:
        """A press on a button under a message. Each step edits that one message; the press is answered
        with a short note, never a new message."""
        note = "Не получилось. Попробуйте ещё раз через минуту."
        try:
            note = self.press(query)
        finally:
            try:
                self.call("answerCallbackQuery", callback_query_id=query["id"], **({"text": note} if note else {}))
            except ApiError:
                pass

    def press(self, query: dict) -> str | None:
        message, sender = query.get("message") or {}, query.get("from") or {}
        chat = message.get("chat") or {}
        if not chat.get("id") or "id" not in sender:
            return "Кнопка не работает"
        if chat.get("type") != "private" and chat.get("id") != self.admin_chat:
            return "Кнопка не работает"
        name = self.client_for(sender) if chat.get("type") == "private" else None
        scope = self.admin_scope(sender, chat)
        if name is None and scope is None:
            return "У вас нет доступа"
        ctx = {"chat": chat["id"], "sender": sender, "name": name, "scope": scope, "message": message.get("message_id"),
               "text": message.get("text"), "keep": str(query.get("data") or "").startswith(("nu:", "rq:", "mute", "srv:a"))}
        data = str(query.get("data") or "")
        verb, _, rest = data.partition(":")
        with self._lock:            # a press ends any typing the bot asked for
            self._asks.pop(chat["id"], None)
        if verb in ("ask", "rm", "keep"):
            if name is None or self.configs is None:
                return "Кнопка устарела"
            return self.press_remove(ctx, verb, rest)
        if verb == "noop":
            return None
        if verb in ADMIN_VERBS:
            if scope is None:
                return "Это только для администраторов"
            if chat.get("type") != "private" and verb == "add" and not rest:
                return "Откройте бота в личном чате"
            return self.press_admin(ctx, verb, rest)
        if name is None and verb not in ("home", "help"):
            return "У вас нет доступа"
        if verb in ("get", "pf", "alt", "st"):
            return self.press_step(ctx, verb, rest)
        if verb == "qr":
            return self.press_qr(ctx)
        if verb == "more":
            return self.press_more(ctx)
        if verb == "msg":
            with self._lock:
                self._asks[ctx["chat"]] = {"what": "msg", "at": time.monotonic()}
            self.render(ctx, "Написать администратору\n\nОпишите одним сообщением, что случилось и на каком устройстве. "
                             "Его получит администратор, который вас добавил.", [[("Отмена", "help")]], "ask")
            return None
        if verb in ("dv", "rn", "re"):
            return self.press_device(ctx, verb, rest)
        if verb == "hp":
            if rest not in HELP and rest != "about":
                return "Кнопка устарела"
            self.render(ctx, *self.help_topic(self.info(name), rest))
            return None
        if verb not in ("home", "connect", "devices", "password", "help"):
            return "Кнопка устарела"
        self.render(ctx, *self.view(ctx, verb))
        return None

    # -- client screens ----------------------------------------------------------------
    def view(self, ctx: dict, action: str) -> tuple:
        """(text, buttons, view[, after]) of a screen. A typed /openvpn and the like open the link at once."""
        name = ctx["name"]
        if action == "users" and ctx["scope"] is not None:
            return self.users_view(ctx, 0)
        if name is None:            # a bot admin who is no client
            return self.admin_home(ctx)
        info = self.info(name)
        if action in KINDS:
            return self.step_view(ctx, info, "-", action, 2)
        if not usable(info) and action not in ("home", "help"):
            action = "home"
        if action == "connect" or (action == "home" and ctx.get("new") and usable(info)):
            return self.connect_view(ctx, info)
        if action == "devices":
            return self.devices_view(ctx, info)
        if action == "password":
            return self.password_view(ctx, info)
        if action == "help":
            return self.help_view(ctx, info)
        return self.home_view(ctx, info)

    def has_configs(self, info: dict) -> bool:
        return self.configs is not None and bool(info.get("configs"))

    @staticmethod
    def offered(info: dict, kind: str) -> bool:
        return kind == "openvpn" or (kind in ("relay", "xray") and bool(info[kind]))

    def methods(self, info: dict, platform: str) -> list[str]:
        """The ways to connect a device of this platform, the one to use first in front."""
        order = ("relay", "openvpn", "xray") if platform in ("ios", "mac", "-") else ("openvpn", "xray")
        return [kind for kind in order if self.offered(info, kind)]

    @staticmethod
    def online_text(online: dict) -> str:
        parts = [f"{KINDS[k]} {online[k]}" for k in ("openvpn", "relay", "xray") if online.get(k)]
        total = sum(online.get(k) or 0 for k in ("openvpn", "relay", "xray"))
        return f"{total} ({', '.join(parts)})" if parts else "0"

    @staticmethod
    def device_name(item: dict) -> str:
        return item.get("label") or f"{KINDS[item['kind']]} от {day(item['since'])}"

    def device_line(self, item: dict) -> str:
        """● in use now, ○ not: name, kind (when the name does not say it), state."""
        if item["state"] == "waiting":
            state = "скачан, ещё не установлен"
        elif item.get("online"):
            state = "в сети"
        elif item.get("last_seen"):
            state = "был " + ago(item["last_seen"])
        else:
            state = ""
        parts = [self.device_name(item)] + ([KINDS[item["kind"]]] if item.get("label") else []) + ([state] if state else [])
        return ("● " if item.get("online") else "○ ") + " · ".join(parts)

    @staticmethod
    def openvpn_line(info: dict) -> str:
        n = (info.get("online") or {}).get("openvpn") or 0
        return f"● OpenVPN · подключено устройств: {n}" if n else "○ OpenVPN · один профиль на все устройства"

    def home_view(self, ctx: dict, info: dict) -> tuple:
        name = ctx["name"]
        admin_row = self.admin_rows(ctx)
        top = self.admin_summary(ctx) + [""] if ctx["scope"] is not None else []      # an admin who is a client too
        if not usable(info):
            return "\n".join(top) + f"{name}\n\n{SUSPENDED if info['valid'] else ENDED}", \
                [[("Обновить", "home")], [("Помощь", "help")]] + admin_row, "home"
        lines = top + [name + (f" · устройств {info['used']} из {info['limit']}" if self.has_configs(info) else ""), ""]
        if self.has_configs(info):
            lines += [self.device_line(item) for item in self.configs(name)["items"]]
        lines += [self.openvpn_line(info), "",
                  "Доступ: " + ("гостевой, только интернет" if info["guest"] else "полный, интернет и домашняя сеть"),
                  "Действует до: " + (day(info["expires_at"]) if info["expires_at"] else "неизвестно")]
        buttons = admin_row + [[("Мои устройства", "devices"), ("+ Устройство", "connect")],
                               [("Пароль от сайта", "password"), ("Помощь", "help")]]
        return "\n".join(lines), buttons, "home"

    def connect_view(self, ctx: dict, info: dict, note: str = "") -> tuple:
        """The first question for a new device: what it is. A person just bound to the bot starts here."""
        lines = [note, ""] if note else []
        if ctx.get("new"):
            who = ctx["sender"].get("first_name")
            lines += [f"Привет{', ' + who if who else ''}! Здесь вы сами подключаете VPN на свои устройства и управляете ими."]
            if self.has_configs(info):
                lines.append(f"Apple Relay и Xray — до {info['limit']} устройств, OpenVPN — один профиль на все.")
            lines += ["", "Начнём: на чём будете пользоваться VPN?"]
        else:
            lines += ["Новое устройство", "", "На чём будете пользоваться VPN?"]
        buttons = [[(PLATFORMS["ios"], "pf:ios"), (PLATFORMS["android"], "pf:android")],
                   [(PLATFORMS["mac"], "pf:mac"), (PLATFORMS["win"], "pf:win")],
                   [(PLATFORMS["linux"], "pf:linux"), ("Помощь", "help")],
                   [HOME if ctx.get("new") else BACK]]
        return "\n".join(lines), buttons, "connect"

    def alt_view(self, info: dict, platform: str) -> tuple:
        lines = [f"{PLATFORMS.get(platform, 'Устройство')} · способы подключения", ""]
        kinds = self.methods(info, platform)
        lines += [f"{KINDS[kind]} — {ABOUT[kind]}" for kind in kinds]
        buttons = [[(KINDS[kind], f"st:{platform}:{kind}:{2 if kind == 'relay' else 1}") for kind in kinds],
                   [("Назад", f"pf:{platform}" if platform in PLATFORMS else "connect")]]
        return "\n".join(lines), buttons, "connect"

    def step_view(self, ctx: dict, info: dict, platform: str, kind: str, step: int, label: str | None = None) -> tuple:
        """Setting up a device: 1 the app, 2 the link, 3 the check. A relay profile needs no app."""
        if not usable(info):
            return SUSPENDED if info["valid"] else ENDED, [[HOME]], "home"
        if not self.offered(info, kind):
            return self.connect_view(ctx, info, "Этот способ сейчас не работает.")
        where = PLATFORMS.get(platform)
        if where:
            total, number = (2, step - 1) if kind == "relay" else (3, step)
            title = f"{where} · {KINDS[kind]} · шаг {number} из {total}"
            other = ("Другие способы", f"alt:{platform}")
        else:
            title, other = KINDS[kind], ("Другой способ", "connect")
        if step == 1 and kind != "relay":
            app = APPS.get((kind, platform))
            if app:
                text = f"{title}\n\nУстановите приложение {app[0]}, оно бесплатное.\nУже установлено? Нажмите «Дальше»."
                buttons = [[{"text": app[1], "url": app[2]}]]
            else:
                text = (f"{title}\n\nНужен клиент OpenVPN: на компьютере — пакет openvpn или NetworkManager, на роутере — "
                        "его клиент OpenVPN. На следующем шаге будет файл .ovpn.")
                buttons = []
            return text, buttons + [[("Дальше", f"st:{platform}:{kind}:2")], [other, ("Назад", "connect")]], "connect"
        if step == 3:
            return self.check_view(info, platform, kind, title if where else f"{title} · проверка")
        return self.link_view(ctx, info, kind, platform, title, other, label or PLATFORM_LABELS.get(platform))

    def link_view(self, ctx: dict, info: dict, kind: str, platform: str, title: str, other: tuple, label: str | None) -> tuple:
        telegram_id = ctx["sender"]["id"]
        back = [[other, HOME]]
        if not self.allowed(telegram_id):
            return TOO_MANY, back, "connect"
        try:
            link = self.link(ctx["name"], kind, label=label)
        except ConfigLimit:
            self.refund(telegram_id)
            return self.limit_view(ctx, info, platform)
        if not link["public"]:
            self.refund(telegram_id)
            return "Ссылки пока не работают: администратор не указал адрес сайта.", back, "connect"
        with self._lock:
            self._prune(self._links, time.monotonic() - 3600, lambda entry: entry[1])
            self._links[ctx["chat"]] = (link["url"], time.monotonic())
        how = KEY_STEPS[kind] if platform in PLATFORMS else LINK_STEPS[kind]
        text = f"{title}\n\nСсылка:\n{link['url']}\n\n{how}{ONCE}"
        buttons = [[{"text": "Открыть ссылку", "url": link["url"]}],
                   [{"text": "Скопировать ссылку", "copy_text": {"text": link["url"]}}, ("QR-код", "qr")],
                   [("Дальше" if platform in PLATFORMS else "Проверить подключение", f"st:{platform}:{kind}:3")]] + back
        return text, buttons, "link"

    def limit_view(self, ctx: dict, info: dict, platform: str) -> tuple:
        """All places for relay profiles and Xray keys are taken: the way out is to free one."""
        data = self.configs(ctx["name"])
        other = ("Выбрать другой способ", f"alt:{platform}" if platform in PLATFORMS else "connect")
        if not data["limit"]:
            return ("Apple Relay и Xray вам не выданы. Подключитесь через OpenVPN или попросите администратора.",
                    [[other], [HOME]], "connect")
        lines = [f"Все места заняты: {data['used']} из {data['limit']}", "",
                 "Apple Relay и Xray работают каждый на одном устройстве. Чтобы добавить новое, удалите то, "
                 "которым больше не пользуетесь."]
        buttons = []
        idle = sorted((i for i in data["items"] if not i.get("online")), key=lambda i: i.get("last_seen") or i["since"])
        if idle:
            lines += ["", self.device_line(idle[0])]
            buttons.append([(f"Удалить «{self.device_name(idle[0])}»", f"ask:{idle[0]['kind']}:{idle[0]['key']}", "danger")])
        buttons += [[("Попросить ещё место", "more")], [("Все устройства", "devices")], [other]]
        now = time.monotonic()
        with self._lock:
            self._prune(self._full, now - 86400)
            told = now - self._full.get(ctx["name"], -86400) < 86400
            self._full[ctx["name"]] = now if not told else self._full[ctx["name"]]
        if not told:
            self.notify_manager(ctx["name"], f"У {ctx['name']} заняты все места для устройств: {data['used']} из {data['limit']}.",
                                [[("Открыть карточку", "nu:" + self.key(ctx["name"]))]])
        return "\n".join(lines), buttons, "connect"

    def check_view(self, info: dict, platform: str, kind: str, title: str) -> tuple:
        online = (info.get("online") or {}).get(kind)
        if online is None:
            result = "Проверить сейчас нельзя: сервер Xray не отвечает. Попробуйте через несколько минут."
        elif online:
            result = f"Готово! {KINDS[kind]} в сети, подключено устройств: {online}."
        else:
            result = ("Пока не видим подключения. Включите VPN в приложении, откройте любой сайт "
                      "и через полминуты нажмите «Проверить ещё раз».")
        lines = [title, "", result]
        if kind != "openvpn" and self.has_configs(info):
            lines.append(f"\nУстройств Apple Relay и Xray: {info['used']} из {info['limit']}.")
        buttons = [[("Проверить ещё раз", f"st:{platform}:{kind}:3")], [("Добавить ещё устройство", "connect")],
                   [("Не получается", "hp:conn"), ("В меню", "home")]]
        return "\n".join(lines), buttons, "check"

    def press_step(self, ctx: dict, verb: str, rest: str) -> str | None:
        """pf:<platform>, alt:<platform>, st:<platform>:<kind>:<step>, get:<kind> (a button of 2.14)."""
        if verb == "get":
            rest = f"-:{rest}:2"
        if verb in ("pf", "alt"):
            platform, kind, step = rest, None, None
            if platform not in PLATFORMS:
                return "Кнопка устарела"
        else:
            platform, kind, step = (rest.split(":") + ["", ""])[:3]
            if (platform not in PLATFORMS and platform != "-") or kind not in KINDS or step not in ("1", "2", "3"):
                return "Кнопка устарела"
        info = self.info(ctx["name"])
        if not usable(info):
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ приостановлен" if info["valid"] else "Доступ закончился"
        if verb == "alt":
            self.render(ctx, *self.alt_view(info, platform))
            return None
        if verb == "pf":
            kind = self.methods(info, platform)[0]
            step = "2" if kind == "relay" else "1"
        if not self.offered(info, kind):
            self.render(ctx, *self.connect_view(ctx, info, "Этот способ сейчас не работает."))
            return "Этот способ сейчас не работает"
        self.render(ctx, *self.step_view(ctx, info, platform, kind, int(step)))
        if step == "3":
            return "Подключение есть" if (info.get("online") or {}).get(kind) else "Пока не видно"
        return None

    def press_qr(self, ctx: dict) -> str:
        """The QR code of the link on the screen, as a photo of its own: it goes after 10 minutes."""
        with self._lock:
            url, at = self._links.get(ctx["chat"], (None, 0))
        if not url or time.monotonic() - at > 3600:
            return "Ссылка устарела: получите новую"
        buffer = io.BytesIO()
        segno.make(url, error="m").save(buffer, kind="png", scale=8, border=2)
        sent = self.call("sendPhoto", chat_id=ctx["chat"], protect_content=True, files={"photo": ("qr.png", buffer.getvalue())},
                         caption="QR-код ссылки. Отсканируйте его камерой того устройства, где будет VPN. "
                                 "Сообщение исчезнет через 10 минут.")
        self.delete_later(ctx["chat"], sent["message_id"])
        return "QR-код отправлен"

    def devices_view(self, ctx: dict, info: dict, note: str = "") -> tuple:
        lines = ([note, ""] if note else []) + [
            "Мои устройства" + (f" · {info['used']} из {info['limit']}" if self.has_configs(info) else ""), ""]
        buttons, items = [], self.configs(ctx["name"])["items"] if self.has_configs(info) else []
        for item in items:
            lines.append(self.device_line(item))
            buttons.append([(self.device_name(item)[:40], f"dv:{item['kind']}:{item['key']}")])
        lines.append(self.openvpn_line(info))
        buttons.append([("OpenVPN", "dv:openvpn:-")])
        if items:
            lines += ["", "Нажмите на устройство, чтобы переименовать, перевыпустить или удалить его. "
                          "Apple Relay и Xray работают каждый на одном устройстве."]
        return "\n".join(lines), buttons + [[("+ Устройство", "connect")], [BACK]], "devices"

    def find_item(self, name: str, kind: str, key: str) -> dict | None:
        return next((i for i in self.configs(name)["items"] if i["kind"] == kind and i["key"] == key), None)

    def device_view(self, ctx: dict, info: dict, kind: str, key: str, note: str = "") -> tuple:
        head = [note, ""] if note else []
        if kind == "openvpn":
            n = (info.get("online") or {}).get("openvpn") or 0
            return "\n".join(head + ["OpenVPN", "", "Один профиль работает на всех ваших устройствах.",
                                     f"Подключено сейчас: {n}.", "",
                                     "Профиль потерялся или нужен на новом устройстве — получите его снова."]), \
                [[("Получить профиль", "get:openvpn")], [("Назад", "devices")]], "devices"
        item = self.find_item(ctx["name"], kind, key)
        if item is None:
            return self.devices_view(ctx, info, "Этого устройства уже нет.")
        since = day(item["since"])
        lines = head + [self.device_name(item), "", f"Тип: {KINDS[kind]}",
                        f"Скачан {since}, ещё не установлен" if item["state"] == "waiting" else
                        ("Установлен: " if kind == "relay" else "Выдан: ") + since]
        if item.get("online"):
            lines.append("Сейчас в сети")
        elif item.get("last_seen"):
            lines.append("Последнее подключение: " + ago(item["last_seen"]))
        buttons = ([[("Переименовать", f"rn:{kind}:{key}"), ("Перевыпустить", f"re:{kind}:{key}")]] if self.rename else
                   [[("Перевыпустить", f"re:{kind}:{key}")]])
        buttons += [[("Удалить", f"ask:{kind}:{key}", "danger"), ("Назад", "devices")]]
        return "\n".join(lines), buttons, "devices"

    def press_device(self, ctx: dict, verb: str, rest: str) -> str | None:
        """dv:<kind>:<key> (the card), rn:<kind>:<key> (asks for a name), re:<kind>:<key>[:y] (reissue)."""
        kind, _, key = rest.partition(":")
        key, _, sure = key.partition(":")
        if kind not in KINDS or (kind == "openvpn" and verb != "dv"):
            return "Кнопка устарела"
        info = self.info(ctx["name"])
        if not usable(info):
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ приостановлен" if info["valid"] else "Доступ закончился"
        item = None if kind == "openvpn" else self.find_item(ctx["name"], kind, key)
        if verb == "dv" or (item is None and kind != "openvpn"):
            self.render(ctx, *self.device_view(ctx, info, kind, key))
            return None if verb == "dv" else "Этого устройства уже нет"
        if verb == "rn":
            if self.rename is None:
                return "Кнопка устарела"
            with self._lock:
                self._asks[ctx["chat"]] = {"what": "rename", "kind": kind, "key": key, "at": time.monotonic()}
            self.render(ctx, f"Как назвать «{self.device_name(item)}»? Пришлите название, например «iPhone Анны».",
                        [[("Отмена", f"dv:{kind}:{key}")]], "ask")
            return None
        if not sure:
            self.render(ctx, f"Перевыпустить «{self.device_name(item)}»? Старый {WHAT[kind]} сразу перестанет работать, "
                             "а бот выдаст ссылку на новый для этого же устройства.",
                        [[("Да, перевыпустить", f"re:{kind}:{key}:y", "danger"), ("Нет", f"dv:{kind}:{key}")]], "devices")
            return "Подтвердите"
        if not self.allowed(ctx["sender"]["id"]):
            return TOO_MANY
        if not self.remove(ctx["name"], kind, key):
            self.refund(ctx["sender"]["id"])
            self.render(ctx, *self.devices_view(ctx, info, "Этого устройства уже нет."))
            return "Уже удалено"
        self.db.add_event("config_removed_by_client", ctx["name"], "telegram", f"{kind} {item['id']} (reissued)")
        info = self.info(ctx["name"])
        self.render(ctx, *self.link_view(ctx, info, kind, "-", f"{self.device_name(item)} · новый {WHAT[kind]}",
                                         ("Мои устройства", "devices"), item.get("label")))
        return "Старый удалён"

    def rename_input(self, ctx: dict, ask: dict, text: str) -> tuple:
        with self._lock:
            self._asks.pop(ctx["chat"], None)
        info = self.info(ctx["name"])
        label = " ".join(text.split())[:32]
        if not label:
            return self.device_view(ctx, info, ask["kind"], ask["key"])
        if not self.rename(ctx["name"], ask["kind"], ask["key"], label):
            return self.devices_view(ctx, info, "Этого устройства уже нет.")
        return self.device_view(ctx, info, ask["kind"], ask["key"], "Переименовано.")

    def asking(self, chat: int) -> dict | None:
        """What the bot asked this chat to type (a device's name), if it still waits for it."""
        with self._lock:
            ask = self._asks.get(chat)
            if ask and time.monotonic() - ask["at"] > WIZARD_TTL:
                del self._asks[chat]
                ask = None
            return ask

    def press_remove(self, ctx: dict, verb: str, rest: str) -> str:
        """data "ask:<kind>:<key>" (asks first), "rm:<kind>:<key>" (removes) or "keep"."""
        name, sender = ctx["name"], ctx["sender"]
        info = self.info(name)
        if verb == "keep":
            self.render(ctx, *self.devices_view(ctx, info))
            return "Ничего не удалено"
        kind, _, key = rest.partition(":")
        if not usable(info):
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ приостановлен" if info["valid"] else "Доступ закончился"
        item = self.find_item(name, kind, key)
        if item is None:        # removed already (a second press, an old message): show what is left
            self.render(ctx, *self.devices_view(ctx, info))
            return "Уже удалено"
        if verb == "ask":
            self.render(ctx, f"Удалить «{self.device_name(item)}» ({KINDS[kind]})? На этом устройстве VPN перестанет работать.",
                        [[("Да, удалить", f"rm:{kind}:{key}", "danger"), ("Нет", "keep")]], "devices")
            return "Подтвердите удаление"
        if not self.allowed(sender["id"]):
            return TOO_MANY
        if not self.remove(name, kind, key):
            self.refund(sender["id"])
            self.render(ctx, *self.devices_view(ctx, info))
            return "Уже удалено"
        self.db.add_event("config_removed_by_client", name, "telegram", f"{kind} {item['id']}")
        self.render(ctx, *self.devices_view(ctx, self.info(name), "Удалено. Теперь можно подключить другое устройство."))
        return "Удалено"

    def password_view(self, ctx: dict, info: dict) -> tuple:
        """A new portal password on the screen. It is saved only once Telegram showed it: a failed send
        leaves the old one working. A second press within a minute makes no other."""
        name, telegram_id = ctx["name"], ctx["sender"]["id"]
        now = time.monotonic()
        with self._lock:
            self._prune(self._passwords, now - PASSWORD_REPEAT)
            recent = now - self._passwords.get(name, -PASSWORD_REPEAT) < PASSWORD_REPEAT
        if recent:
            return "Новый пароль выдан меньше минуты назад. Если вы его не видели, попробуйте через минуту.", [[BACK]], "home-note"
        if not self.allowed(telegram_id):
            return TOO_MANY, [[BACK]], "home-note"
        username, password, save = self.password(name)
        text = (f"Пароль от сайта\n\nЛогин: {username}\nПароль: {password}\n\n"
                f"Сайт: {info['portal_url']} (открывается только с включённым VPN). "
                "Старый пароль больше не работает. Через 10 минут пароль исчезнет с экрана.")
        buttons = [[{"text": "Скопировать пароль", "copy_text": {"text": password}}], [BACK]]

        def after(message_id: int) -> None:
            try:
                save()
            except Exception:       # the password on the screen never became valid: it must not stay there
                self.edit(ctx["chat"], message_id, "Не получилось выдать пароль. Попробуйте ещё раз через минуту.", [[BACK]])
                raise
            with self._lock:
                self._passwords[name] = now
            self.db.add_event("portal_password_issued", name, "telegram")
            self.delete_later(ctx["chat"], message_id, scrub=True)
        return text, buttons, "password", after

    def help_view(self, ctx: dict, info: dict) -> tuple:
        return ("Помощь\n\nЧто случилось? Выберите, и бот подскажет, что сделать.",
                [[("Не подключается", "hp:conn")], [("Не открывается сайт или приложение", "hp:site")],
                 [("Медленно", "hp:slow"), ("Как всё устроено", "hp:about")], [("Написать админу", "msg"), BACK]], "help")

    def help_topic(self, info: dict, topic: str) -> tuple:
        if topic == "about":
            lines = ["Как всё устроено", "",
                     "«+ Устройство»: выберите, на чём будет VPN, и бот проведёт по шагам: приложение, ссылка, проверка.",
                     "OpenVPN: один профиль работает на всех ваших устройствах."]
            if self.has_configs(info) and info["limit"]:
                lines.append(f"Apple Relay и Xray: каждый профиль или ключ работает на одном устройстве, всего их у вас до "
                             f"{info['limit']}. Ненужные удаляйте сами в «Мои устройства».")
            elif self.has_configs(info):
                lines.append("Apple Relay и Xray вам не выданы.")
            lines += ["«Пароль от сайта»: новый пароль для личного кабинета. Сайт открывается только с включённым VPN.",
                      "", "Если доступ закончился или ничего не помогает, напишите администратору."]
            text = "\n".join(lines)
        else:
            text = HELP[topic]
        return text, [[("+ Устройство", "connect"), ("Мои устройства", "devices")], [("Назад", "help")]], "help"

    def unknown(self, chat: int, sender: dict, note: str = "") -> None:
        """An account the bot does not know: what to tell the administrator, and a note to the admin chat.
        At most once an hour per account, so a flood of messages gets no flood of answers."""
        now = time.monotonic()
        with self._lock:
            self._prune(self._asked, now - 3600)
            if now - self._asked.get(sender["id"], -3600) < 3600 or len(self._asked) >= UNKNOWN_LIMIT:
                return
            self._asked[sender["id"]] = now
        if sender.get("username"):
            how = f"Напишите администратору ваше имя в Telegram: @{sender['username']}. Когда он вас добавит, нажмите /start."
        else:
            how = ("Сначала задайте имя пользователя в настройках Telegram (Мой профиль → Имя пользователя), "
                   "отправьте его администратору и нажмите /start.")
        self.send(chat, f"{note}У вас пока нет доступа. {how}\n\nВаш Telegram ID: {sender['id']}")
        if sender["id"] != self.admin_chat:
            who = self.display(sender) or "без имени"
            account = "@" + sender["username"] if sender.get("username") else "аккаунт без имени пользователя"
            add = [[("Добавить", "add:" + sender["username"].lower())]] if sender.get("username") and self.admin else None
            self.notify_admin(f"Запрос доступа: {account} ({who}, ID {sender['id']}).\n"
                              + ("Нажмите «Добавить», чтобы выдать доступ." if add else
                                 "Чтобы дать доступ, впишите имя пользователя на странице клиента, раздел «Telegram & portal»."), add)

    # -- bot admins: their clients -------------------------------------------------------
    def admin_rows(self, ctx: dict) -> list[list]:
        """The admin's buttons, above the client's own ones."""
        if ctx["scope"] is None:
            return []
        pending = len(self.pending(ctx))
        owner = [[("Админы", "adm"), ("Сервер", "srv")], [("Рассылка", "bc")]] if ctx["scope"] is ALL else []
        return [[("Все пользователи" if ctx["scope"] is ALL else "Мои пользователи", "users"), ("+ Пользователь", "add")]] + \
            owner + ([[(f"Запросы ({pending})", "rqs")]] if pending else [])

    def admin_summary(self, ctx: dict) -> list[str]:
        """The admin's lines of the main menu: the owner's server and everyone, a bot admin's own users."""
        rows = [c for c in self.scoped(ctx) if c["state"] != "revoked"]
        online = sum(1 for c in rows if c["online"])
        if ctx["scope"] is ALL:
            server = self.admin.server()
            lines = ["Сервер: " + self.health_line(server), "Подключено сейчас: " + self.now_line(server),
                     f"Пользователи: {len(rows)} · в сети: {online} · админов: {len(self.admin.admins())}"]
        else:
            lines = [f"Ваши пользователи: {len(rows)} · в сети: {online}"]
        pending = len(self.pending(ctx))
        return lines + ([f"Ждут ответа: {pending}"] if pending else [])

    def admin_home(self, ctx: dict, note: str = "") -> tuple:
        lines = ([note, ""] if note else []) + ["Вы владелец сервера" if ctx["scope"] is ALL else "Вы администратор бота", ""] + \
            self.admin_summary(ctx)
        return "\n".join(lines), self.admin_rows(ctx), "home"

    @staticmethod
    def key(name: str) -> str:
        """A client's short key for button data (64 bytes at most; a name may have 64)."""
        return hashlib.sha256(name.encode()).hexdigest()[:12]

    def scoped(self, ctx: dict) -> list[dict]:
        return self.admin.clients(None if ctx["scope"] is ALL else ctx["scope"])

    def find(self, ctx: dict, key: str) -> str | None:
        return next((c["name"] for c in self.scoped(ctx) if self.key(c["name"]) == key), None)

    @staticmethod
    def mark(c: dict) -> str:
        if c.get("suspended"):
            return "⏸"
        if c["state"] != "valid":
            return "✕"
        return "●" if c.get("online") else "○"

    def users_view(self, ctx: dict, page: int, note: str = "", show: str = "all", by: int | None = None,
                   query: str | None = None) -> tuple:
        """The users list. by: only those this bot admin added (the owner's view of an admin); query: the
        search typed last, in the name or the Telegram username."""
        show = show if show in FILTERS else "all"
        by = by if ctx["scope"] is ALL else None
        rows = [c for c in (self.admin.clients(by) if by is not None else self.scoped(ctx)) if c["state"] != "revoked"]
        total = len(rows)
        if query:
            rows = [c for c in rows if query in c["name"].lower() or query in (c.get("telegram") or "")]
        rows = [c for c in rows if FILTERS[show][1](c)]
        pages = max(1, -(-len(rows) // PAGE))
        page = min(max(page, 0), pages - 1)
        whose = "Все пользователи" if ctx["scope"] is ALL else "Мои пользователи"
        if by is not None:
            whose = "Пользователи админа " + self.admin_name(next((a for a in self.admin.admins() if a["telegram_id"] == by),
                                                                   {"username": None, "telegram_id": by}))
        narrowed = ([f"поиск «{query}»"] if query else []) + ([FILTERS[show][0]] if show != "all" else [])
        lines = ([note, ""] if note else []) + [f"{whose} · {total}" + (f" · {', '.join(narrowed)}: {len(rows)}" if narrowed else ""),
                                                "● в сети  ○ не в сети  ⏸ приостановлен  ✕ истёк"]
        if pages > 1:
            lines.append(f"Страница {page + 1} из {pages}")
        if not rows:
            lines.append("\nПока никого." if show == "all" else "\nТаких нет.")
        cells = [(f"{self.mark(c)} {c['name']} · {c['used']}/{c['limit']}", "u:" + self.key(c["name"]))
                 for c in rows[page * PAGE:(page + 1) * PAGE]]
        buttons = [cells[i:i + 2] for i in range(0, len(cells), 2)]
        tail = f":{by or 0}" + (":s" if query else "")
        if pages > 1:
            buttons.append([("‹", f"users:{max(page - 1, 0)}:{show}{tail}"), (f"{page + 1} / {pages}", "noop"),
                            ("›", f"users:{min(page + 1, pages - 1)}:{show}{tail}")])
        following = list(FILTERS)[(list(FILTERS).index(show) + 1) % len(FILTERS)]
        buttons.append([(f"Фильтр: {FILTERS[show][0]}", f"users:0:{following}{tail}"),
                        ("Сбросить поиск", f"users:0:{show}:{by or 0}") if query else ("Поиск", f"find:{by or 0}")])
        buttons += [[("+ Пользователь", "add"), HOME]]
        return "\n".join(lines), buttons, "users"

    def user_view(self, ctx: dict, name: str, note: str = "") -> tuple:
        c = self.admin.card(name)
        k = self.key(name)
        state = {"valid": "действует до " + (day(c["expires_at"]) if c["expires_at"] else "?"),
                 "expired": "истёк " + (day(c["expires_at"]) if c["expires_at"] else ""), "revoked": "отозван"}.get(c["state"], c["state"])
        telegram = ("@" + c["telegram"] + (", привязан" if c["telegram_linked"] else ", ещё не писал боту")) if c["telegram"] else \
            ("привязан по ссылке" if c["telegram_linked"] else "не указан")
        lines = ([note, ""] if note else []) + [
            name + (" · приостановлен" if c.get("suspended") else ""), "",
            "Доступ: " + ("гостевой, только интернет" if c["guest"] else "полный, интернет и домашняя сеть") + f", {state}",
            "Telegram: " + telegram]
        if c.get("created_at"):
            lines.append("Добавлен " + day(c["created_at"]) + (f", добавил {c['added_by']}" if c.get("added_by") and ctx["scope"] is ALL else ""))
        lines += [f"Подключения Apple Relay и Xray: {c['used']} из {c['limit']}",
                  "Сейчас подключено устройств: " + self.online_text(c["online"])]
        if c["state"] == "revoked":
            return "\n".join(lines), [[("К списку", "users")]], "user"
        if self.configs is not None:
            items = self.configs(name)["items"]
            if items:
                lines += [""] + [self.device_line(item) for item in items]
        buttons = [[("Устройства", "ud:" + k), ("Выдать ключ", "uk:" + k)] if not c.get("suspended") else [("Устройства", "ud:" + k)],
                   *([[("Отправить ссылки на почту", "um:" + k)]] if not c.get("suspended") and c["state"] == "valid" else []),
                   [("− место", f"ul:{k}:-"), (f"Мест: {c['limit']}", "noop"), ("+ место", f"ul:{k}:+")],
                   [("Продлить", "ux:" + k), ("Сделать гостем" if not c["guest"] else "Дать полный доступ", "ug:" + k)],
                   [("Возобновить доступ" if c.get("suspended") else "Приостановить", "us:" + k)]]
        if not c["telegram_linked"]:
            buttons.append([("Ссылка-приглашение", "ui:" + k)])
        buttons += [[("Отозвать доступ", "ur:" + k, "danger")], [("К списку", "users")]]
        return "\n".join(lines), buttons, "user"

    @staticmethod
    def extends(card: dict, days: int) -> bool:
        """A renewal for `days` from today ends later than the access does now."""
        return not card.get("expires_at") or time.time() + days * 86400 > card["expires_at"]

    def press_admin(self, ctx: dict, verb: str, rest: str) -> str | None:
        actor = self.actor(ctx["sender"])
        if verb in OWNER_VERBS and ctx["scope"] is not ALL:
            return "Это только для владельца сервера"
        if (verb in ("find", "um") or (verb, rest) == ("am", "new") or (verb == "bc" and rest.startswith("t:"))) \
                and ctx["chat"] != ctx["sender"]["id"]:
            return "Откройте бота в личном чате"        # the answer is typed, and only a private chat is read
        if verb == "users":         # users:<page>:<filter>:<admin's Telegram ID or 0>[:s, with the last search]
            parts = rest.split(":")
            page = int(parts[0]) if parts[0].lstrip("-").isdigit() else 0
            by = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() and parts[2] != "0" else None
            with self._lock:
                query = self._search.get(ctx["chat"]) if len(parts) > 3 and parts[3] == "s" else None
            self.render(ctx, *self.users_view(ctx, page, show=parts[1] if len(parts) > 1 else "all", by=by, query=query))
            return None
        if verb == "find":
            with self._lock:
                self._asks[ctx["chat"]] = {"what": "find", "by": int(rest) if rest.isdigit() and rest != "0" else None,
                                           "at": time.monotonic()}
            self.render(ctx, "Поиск\n\nПришлите часть имени клиента или имени в Telegram.", [[("Отмена", f"users:0:all:{rest or 0}")]], "ask")
            return None
        if verb == "srv":
            self.render(ctx, *self.server_view(ctx))
            return None
        if verb == "rs":
            return self.press_restart(ctx, rest)
        if verb == "mute":
            until = int(time.time()) + MUTE
            self.db.set_setting("telegram_mute", str(until))
            return f"Уведомления о сбоях выключены до {clock(until)}"
        if verb == "adm":
            self.render(ctx, *self.admins_view(ctx))
            return None
        if verb == "am":
            return self.press_admin_card(ctx, rest, actor)
        if verb == "bc":
            return self.press_broadcast(ctx, rest, actor)
        if verb == "add":
            return self.start_wizard(ctx, rest)
        if verb == "wa":
            return self.wizard_press(ctx, rest)
        if verb == "rqs":
            self.render(ctx, *self.requests_view(ctx))
            return None
        if verb == "rq":
            return self.press_request(ctx, rest)
        key, _, arg = rest.partition(":")
        name = self.find(ctx, key)
        if name is None:
            self.render(ctx, *self.users_view(ctx, 0, "Этого пользователя нет в вашем списке."))
            return "Нет такого пользователя"
        try:
            if verb in ("u", "nu"):
                self.render(ctx, *self.user_view(ctx, name))
                return None
            if verb == "ux" and not arg:
                card = self.admin.card(name)
                if card.get("previous"):
                    self.render(ctx, *self.user_view(ctx, name, "Доступ уже продлён, а старый сертификат ещё действует. "
                                                                 "Следующее продление — в веб-интерфейсе."))
                    return None
                # The new certificate runs from today: only periods that end later than now are offered.
                longer = [(days, label) for days, label in DAYS if self.extends(card, days)]
                if not longer:
                    self.render(ctx, *self.user_view(ctx, name, f"Доступ и так действует дольше года, до {day(card['expires_at'])}."))
                    return None
                self.render(ctx, f"Продлить доступ {name}?\n\nСейчас до {day(card['expires_at']) if card['expires_at'] else '?'}. "
                            "Новый срок считается от сегодняшнего дня. Будет выпущен новый сертификат: Apple Relay и Xray продолжат "
                            "работать, а профиль OpenVPN пользователю нужно будет получить заново (бот ему напомнит).",
                            [[(label, f"ux:{key}:{days}") for days, label in longer], [("Назад", "u:" + key)]], "user")
                return None
            if verb == "ux":
                days = int(arg) if arg.isdigit() else 0
                if days not in {d for d, _ in DAYS} or not self.extends(self.admin.card(name), days):
                    return "Кнопка устарела"
                expires = self.admin.renew(name, days, actor)
                self.notify_client(name, f"Доступ продлён до {day(expires)}. Получите новый профиль OpenVPN: "
                                         "/start → «Мои устройства» → OpenVPN. Apple Relay и Xray работают как раньше.")
                self.render(ctx, *self.user_view(ctx, name, "Продлено."))
                return "Продлено"
            if verb == "ug":
                guest = not self.admin.card(name)["guest"]
                self.admin.access(name, guest, actor)
                self.render(ctx, *self.user_view(ctx, name, "Теперь гость: только интернет." if guest else "Теперь полный доступ."))
                return None
            if verb == "ul":
                card = self.admin.card(name)
                value = card["limit"] + (1 if arg == "+" else -1)
                if value < 0 or value > 100:
                    return "Так нельзя"
                self.admin.limit(name, value, actor)
                self.render(ctx, *self.user_view(ctx, name))
                return f"Мест: {value}"
            if verb == "ui":
                link = self.start_link(name)
                if not link:
                    return "Бот ещё не подключился"
                # A separate message, not protected: the admin forwards it to the person.
                self.send(ctx["chat"], f"Приглашение для {name}. Перешлите это сообщение или ссылку:\n{link}\n\n"
                                       f"Ссылка одноразовая и работает {START_DAYS} дней.",
                          [[{"text": "Скопировать ссылку", "copy_text": {"text": link}}]])
                self.render(ctx, *self.user_view(ctx, name, "Приглашение отправлено отдельным сообщением ниже."))
                return None
            if verb == "us":
                return self.press_suspend(ctx, name, key, arg, actor)
            if verb == "ud":
                return self.press_user_device(ctx, name, key, arg, actor)
            if verb == "uk":
                return self.press_issue(ctx, name, key, arg)
            if verb == "um":
                with self._lock:
                    self._asks[ctx["chat"]] = {"what": "mail", "key": key, "at": time.monotonic()}
                self.render(ctx, f"Отправить ссылки {name} на почту\n\nПришлите адрес почты. Туда придут одноразовые ссылки "
                                 "на каждый способ подключения (действуют 3 дня) и приглашение в бота, если человек ещё не писал боту.",
                            [[("Отмена", "u:" + key)]], "ask")
                return None
            if verb == "ur" and arg != "yes":
                online = sum((self.admin.card(name)["online"] or {}).get(k) or 0 for k in KINDS)
                self.render(ctx, f"Отозвать доступ {name}? Все устройства отключатся" + (f" (сейчас в сети: {online})" if online else "")
                            + ", OpenVPN, Apple Relay и Xray перестанут работать, ключи будут удалены. Это нельзя отменить: "
                              "вернуть доступ можно, только добавив пользователя заново. Чтобы временно закрыть доступ, "
                              "выберите «Приостановить».",
                            [[("Да, отозвать", f"ur:{key}:yes", "danger"), ("Нет", "u:" + key)]], "user")
                return "Подтвердите"
            if verb == "ur":
                self.admin.revoke(name, actor)
                self.render(ctx, *self.users_view(ctx, 0, f"Доступ {name} отозван."))
                return "Отозвано"
        except Refused as exc:
            self.render(ctx, *self.user_view(ctx, name, f"Не получилось: {exc}"))
            return "Не получилось"
        return "Кнопка устарела"

    def press_suspend(self, ctx: dict, name: str, key: str, arg: str, actor: dict) -> str | None:
        """us:<key> asks first (resuming does not), us:<key>:y suspends."""
        card = self.admin.card(name)
        if card.get("suspended"):
            self.admin.suspend(name, False, actor)
            self.notify_client(name, "Доступ снова работает: устройства подключатся сами, ничего настраивать не нужно.")
            self.render(ctx, *self.user_view(ctx, name, "Доступ возобновлён."))
            return "Возобновлено"
        if arg != "y":
            online = sum((card["online"] or {}).get(k) or 0 for k in KINDS)
            self.render(ctx, f"Приостановить доступ {name}?\n\nВсе устройства сразу отключатся" + (f" (сейчас в сети: {online})" if online else "")
                        + ": OpenVPN, Apple Relay и Xray. Профили и ключи сохранятся: вернуть доступ можно одной кнопкой.",
                        [[("Да, приостановить", f"us:{key}:y", "danger"), ("Отмена", "u:" + key)]], "user")
            return "Подтвердите"
        self.admin.suspend(name, True, actor)
        self.notify_client(name, SUSPENDED)
        self.render(ctx, *self.user_view(ctx, name, "Доступ приостановлен."))
        return "Приостановлено"

    def press_user_device(self, ctx: dict, name: str, key: str, arg: str, actor: dict) -> str | None:
        """ud:<key> lists the user's devices, ud:<key>:<kind>:<device> asks, ...:y removes."""
        items = self.configs(name)["items"] if self.configs else []
        if not arg:
            lines = [f"Устройства {name}", ""] + [self.device_line(i) for i in items] + \
                    ([] if items else ["Устройств Apple Relay и Xray нет."]) + ["", "OpenVPN — один профиль на все устройства, удалить его нельзя."]
            buttons = [[(f"Удалить «{self.device_name(i)[:32]}»", f"ud:{key}:{i['kind']}:{i['key']}")] for i in items]
            self.render(ctx, "\n".join(lines), buttons + [[("Назад", "u:" + key)]], "user")
            return None
        kind, _, device = arg.partition(":")
        device, _, sure = device.partition(":")
        item = next((i for i in items if i["kind"] == kind and i["key"] == device), None)
        if item is None:
            self.render(ctx, *self.user_view(ctx, name, "Этого устройства уже нет."))
            return "Уже удалено"
        if sure != "y":
            self.render(ctx, f"Удалить «{self.device_name(item)}» ({KINDS[kind]}) у {name}? На этом устройстве VPN перестанет работать.",
                        [[("Да, удалить", f"ud:{key}:{kind}:{device}:y", "danger"), ("Нет", "ud:" + key)]], "user")
            return "Подтвердите удаление"
        if not self.remove(name, kind, device):
            self.render(ctx, *self.user_view(ctx, name, "Этого устройства уже нет."))
            return "Уже удалено"
        self.db.add_event("config_removed", name, actor["username"], f"{kind} {item['id']}")
        self.notify_client(name, f"Администратор удалил устройство «{self.device_name(item)}» ({KINDS[kind]}).")
        self.render(ctx, *self.user_view(ctx, name, "Устройство удалено."))
        return "Удалено"

    def press_issue(self, ctx: dict, name: str, key: str, arg: str) -> str | None:
        """uk:<key> asks which kind, uk:<key>:<kind> sends the admin a one-time link to forward."""
        info = self.info(name)
        if not usable(info):
            self.render(ctx, *self.user_view(ctx, name, "Сейчас доступ не действует: ключ выдать нельзя."))
            return "Нельзя"
        if arg not in KINDS:
            kinds = [k for k in ("openvpn", "relay", "xray") if self.offered(info, k)]
            self.render(ctx, f"Выдать ключ за {name}\n\nБот пришлёт вам одноразовую ссылку отдельным сообщением: перешлите её "
                             "человеку. Это для тех, кто не пользуется ботом сам.",
                        [[(KINDS[k], f"uk:{key}:{k}") for k in kinds], [("Назад", "u:" + key)]], "user")
            return None
        if not self.offered(info, arg) or not self.allowed(ctx["sender"]["id"]):
            return "Сейчас нельзя"
        try:
            link = self.link(name, arg, label=None)
        except ConfigLimit:
            self.refund(ctx["sender"]["id"])
            self.render(ctx, *self.user_view(ctx, name, f"У {name} заняты все места. Удалите старое устройство или добавьте место."))
            return "Места заняты"
        if not link["public"]:
            self.refund(ctx["sender"]["id"])
            return "Нет адреса сайта"
        self.send(ctx["chat"], f"Ссылка для {name} ({KINDS[arg]}). Перешлите её человеку:\n{link['url']}\n\n"
                               f"{LINK_STEPS[arg]}{ONCE}", [[{"text": "Скопировать ссылку", "copy_text": {"text": link["url"]}}]])
        self.render(ctx, *self.user_view(ctx, name, "Ссылка отправлена отдельным сообщением ниже."))
        return None

    # -- requests from clients to the admin who added them ------------------------------
    def manager_chat(self, name: str) -> int | None:
        """The bot admin who added the client, while still listed and linked; else the owner's chat."""
        row = self.db.one("SELECT a.telegram_id FROM clients c JOIN telegram_admins a ON a.telegram_id = c.added_by "
                          "WHERE c.name = ?", (name,))
        return row["telegram_id"] if row else self.admin_chat

    def notify_manager(self, name: str, text: str, buttons: list[list] | None = None) -> bool:
        chat = self.manager_chat(name)
        if chat is None:
            return False
        try:
            self.send(chat, text, buttons)
            return True
        except ApiError as exc:
            log.warning("Telegram: a notice about %s was not sent: %s", name, exc)
            return False

    def who(self, ctx: dict) -> str:
        sender = ctx["sender"]
        return f"{ctx['name']} (" + ("@" + sender["username"] if sender.get("username") else f"ID {sender['id']}") + ")"

    def pending(self, ctx: dict) -> list[dict]:
        rows = self.db.query("SELECT r.id, r.client_name, r.kind, r.text, r.created_at, c.added_by FROM telegram_requests r "
                             "JOIN clients c ON c.name = r.client_name WHERE r.answered_at IS NULL ORDER BY r.id")
        if ctx["scope"] is ALL:
            return rows
        return [r for r in rows if r["added_by"] == ctx["scope"]]

    def press_more(self, ctx: dict) -> str:
        """A client asks for one more place for a device."""
        name = ctx["name"]
        if self.db.one("SELECT 1 AS x FROM telegram_requests WHERE client_name = ? AND kind = 'place' AND answered_at IS NULL", (name,)):
            return "Запрос уже отправлен"
        if not self.allowed(ctx["sender"]["id"]):
            return TOO_MANY
        info = self.info(name)
        rid = self.db.execute("INSERT INTO telegram_requests (client_name, kind, created_at) VALUES (?, 'place', ?) RETURNING id",
                              (name, int(time.time()))).fetchone()["id"]
        sent = self.notify_manager(name, f"Запрос от {self.who(ctx)}: просит ещё одно место для устройства "
                                         f"(сейчас {info['used']} из {info['limit']}).",
                                   [[(f"Разрешить {info['limit'] + 1}", f"rq:{rid}:y", "success"), ("Отказать", f"rq:{rid}:n")],
                                    [("Открыть карточку", "nu:" + self.key(name))]])
        self.render(ctx, "Запрос отправлен администратору. Когда он ответит, бот напишет вам." if sent else
                    "Не получилось отправить запрос: администратор не подключил бота.", [[("Мои устройства", "devices")], [HOME]], "home-note")
        return "Отправлено" if sent else "Не отправлено"

    def message_input(self, ctx: dict, text: str) -> tuple:
        with self._lock:
            self._asks.pop(ctx["chat"], None)
        text = text.strip()[:500]
        if not self.allowed(ctx["sender"]["id"]):
            return TOO_MANY, [[HOME]], "home-note"
        rid = self.db.execute("INSERT INTO telegram_requests (client_name, kind, text, created_at) VALUES (?, 'msg', ?, ?) RETURNING id",
                              (ctx["name"], text, int(time.time()))).fetchone()["id"]
        sent = self.notify_manager(ctx["name"], f"Сообщение от {self.who(ctx)}:\n\n{text}\n\nОтветьте ему в Telegram.",
                                   [[("Готово", f"rq:{rid}:d")], [("Открыть карточку", "nu:" + self.key(ctx["name"]))]])
        return ("Сообщение отправлено администратору. Он ответит вам в Telegram." if sent else
                "Не получилось отправить: администратор не подключил бота."), [[HOME]], "home-note"

    def requests_view(self, ctx: dict, note: str = "") -> tuple:
        rows = self.pending(ctx)
        lines = ([note, ""] if note else []) + [f"Запросы · {len(rows)}", ""]
        buttons = []
        for r in rows[:10]:
            if r["kind"] == "place":
                lines.append(f"{r['client_name']}: ещё одно место для устройства")
                buttons.append([(f"Разрешить · {r['client_name']}"[:40], f"rq:{r['id']}:y", "success"), ("Отказать", f"rq:{r['id']}:n")])
            else:
                lines.append(f"{r['client_name']}: «{r['text']}»")
                buttons.append([(f"Готово · {r['client_name']}"[:40], f"rq:{r['id']}:d")])
        if not rows:
            lines.append("Новых нет.")
        return "\n".join(lines), buttons + [[HOME]], "requests"

    def press_request(self, ctx: dict, rest: str) -> str:
        """rq:<id>:y (one more place), :n (no), :d (a message read). From a notice or the list of requests."""
        rid, _, answer = rest.partition(":")
        row = self.db.one("SELECT client_name, kind FROM telegram_requests WHERE id = ?", (int(rid),)) if rid.isdigit() else None
        if row is None or self.find(ctx, self.key(row["client_name"])) is None or answer not in ("y", "n", "d"):
            return "Нет такого запроса"
        name = row["client_name"]
        if not self.db.execute("UPDATE telegram_requests SET answered_at = ? WHERE id = ? AND answered_at IS NULL",
                               (int(time.time()), int(rid))).rowcount:
            result = "На запрос уже ответили."
        elif row["kind"] == "place" and answer == "y":
            limit = self.admin.card(name)["limit"] + 1
            try:
                self.admin.limit(name, limit, self.actor(ctx["sender"]))
            except Refused as exc:
                self.db.execute("UPDATE telegram_requests SET answered_at = NULL WHERE id = ?", (int(rid),))
                return f"Не получилось: {exc}"
            self.notify_client(name, f"Администратор добавил место для устройства: теперь их {limit}. "
                                     "Подключите новое: /start → «+ Устройство».")
            result = f"Разрешено: у {name} одним местом больше, всего {limit}."
        elif row["kind"] == "place":
            self.notify_client(name, "Администратор не добавил место. Чтобы подключить новое устройство, удалите старое "
                                     "в «Мои устройства».")
            result = "Отказано."
        else:
            result = "Отмечено как прочитанное."
        screen = self.screen(ctx["chat"])
        if screen and screen["message_id"] == ctx["message"]:
            self.render(ctx, *self.requests_view(ctx, result))
        else:       # a notice: it keeps its text and says what was done
            self.edit(ctx["chat"], ctx["message"], (ctx.get("text") or "") + "\n\n" + result, [])
        return result.split(":")[0].rstrip(".")

    # -- the owner: server, alerts, bot admins, broadcast ------------------------------
    @staticmethod
    def parts(server: dict) -> list[str]:
        """The parts of the server in use: OpenVPN always, the relay and Xray when set up."""
        return [k for k in KINDS if k == "openvpn" or server["used"][k]]

    def health_line(self, server: dict) -> str:
        return " · ".join(f"{KINDS[k]} {STATE[server[k]]}" for k in self.parts(server))

    def now_line(self, server: dict) -> str:
        return " · ".join(f"{KINDS[k]} {'?' if server['now'][k] is None else server['now'][k]}" for k in self.parts(server))

    def muted_until(self) -> int:
        until = int(self.db.get_setting("telegram_mute", "0") or 0)
        return until if until > time.time() else 0

    def server_view(self, ctx: dict, note: str = "") -> tuple:
        server = self.admin.server()
        lines = ([note, ""] if note else []) + ["Сервер", ""] + [f"{KINDS[k]}: {STATE[server[k]]}" for k in self.parts(server)] + [
            "", "Подключено сейчас: " + self.now_line(server), f"Трафик сегодня: {size(server['traffic'])}", f"Версия: {server['version']}"]
        if self.muted_until():
            lines.append(f"Уведомления о сбоях выключены до {clock(self.muted_until())}.")
        buttons = [[("Перезапустить OpenVPN", "rs:openvpn")] + ([("Перезапустить Xray", "rs:xray")] if server["used"]["xray"] else []),
                   [("Обновить", "srv")], [HOME]]
        return "\n".join(lines), buttons, "server"

    def press_restart(self, ctx: dict, rest: str) -> str | None:
        """rs:<part> asks; rs:<part>:<nonce> restarts, once, within CONFIRM_TTL of the asking."""
        what, _, nonce = rest.partition(":")
        if what not in ("openvpn", "xray"):
            return "Кнопка устарела"
        if not nonce:
            token = secrets.token_hex(4)
            with self._lock:
                self._confirms[ctx["chat"]] = (what, token, time.monotonic())
            self.render(ctx, "Перезапустить OpenVPN?\n\nВсе подключения OpenVPN оборвутся, устройства переподключатся сами "
                             "через несколько секунд. Apple Relay и Xray это не затронет." if what == "openvpn" else
                             "Перезапустить Xray?\n\nКлючи Xray отключатся на несколько секунд и подключатся снова сами. "
                             "OpenVPN и Apple Relay это не затронет.",
                        [[("Да, перезапустить", f"rs:{what}:{token}", "danger"), ("Отмена", "srv")]], "server")
            return "Подтвердите"
        with self._lock:
            asked = self._confirms.pop(ctx["chat"], None)
        if not asked or asked[:2] != (what, nonce) or time.monotonic() - asked[2] > CONFIRM_TTL:
            self.render(ctx, *self.server_view(ctx, "Это подтверждение уже не действует."))
            return "Кнопка устарела"
        try:
            self.admin.restart(what, self.actor(ctx["sender"]))
        except Refused as exc:
            self.render(ctx, *self.server_view(ctx, f"Не получилось: {exc}"))
            return "Не получилось"
        self.render(ctx, *self.server_view(ctx, "OpenVPN перезапускается, устройства переподключатся сами." if what == "openvpn"
                                           else "Xray перезапущен."))
        return "Перезапуск"

    def watch_server(self) -> None:
        """The owner hears when a part of the server has not worked for HOLD seconds, and when it works
        again. Unknown (no answer yet, not in use) changes nothing. Kept in the database: a restart of
        the UI does not repeat an alert."""
        if self.admin_chat is None or self.admin is None:
            return
        now = int(time.time())
        saved = json.loads(self.db.get_setting("telegram_health", "{}"))
        if now - saved.pop("at", now) > 5 * HOLD:      # not looked for a while (the UI was down): start the minute again
            saved = {part: state for part, state in saved.items() if state.get("told")}
        for part, up in self.admin.health().items():
            if up is None:
                continue
            state = saved.get(part) or {}
            if up:
                if state.get("told"):
                    self.alert(f"{KINDS[part]} снова работает (не работал с {clock(state['since'])}).")
                saved[part] = {}
                continue
            since, told = state.get("since") or now, state.get("told", False)
            if not told and now - since >= HOLD and not self.muted_until():
                told = self.alert(f"{KINDS[part]} не работает с {clock(since)}.", [[("Сервер", "srv:a"), ("Тихо 1 ч", "mute")]])
            saved[part] = {"since": since, "told": told}
        self.db.set_setting("telegram_health", json.dumps({**saved, "at": now}))

    def alert(self, text: str, buttons: list[list] | None = None) -> bool:
        try:
            self.send(self.admin_chat, text, buttons)
            return True
        except ApiError as exc:
            log.warning("Telegram: an alert was not sent: %s", exc)
            return False

    @staticmethod
    def admin_name(a: dict) -> str:
        return "@" + a["username"] if a.get("username") else f"ID {a['telegram_id']}"

    def admins_view(self, ctx: dict, note: str = "") -> tuple:
        admins = self.admin.admins()
        lines = ([note, ""] if note else []) + [f"Админы · {len(admins)}", "",
                                                "Добавляют пользователей в боте и управляют теми, кого добавили. "
                                                "Число — их пользователи и лимит. ○ — ещё не писал боту."]
        cells = [[(f"{'●' if a['telegram_id'] else '○'} {self.admin_name(a)} · {a['active']}"
                   + (f"/{a['max_clients']}" if a["max_clients"] is not None else ""), f"am:{a['id']}")] for a in admins]
        return "\n".join(lines), cells + [[("+ Админ", "am:new")], [HOME]], "admins"

    def admin_card(self, ctx: dict, admin_id: int, note: str = "") -> tuple:
        a = next((a for a in self.admin.admins() if a["id"] == admin_id), None)
        if a is None:
            return self.admins_view(ctx, "Этого админа уже нет.")
        lines = ([note, ""] if note else []) + [self.admin_name(a), "",
                 "Telegram: " + (f"ID {a['telegram_id']}" + (f", {a['name']}" if a.get("name") else "") if a["telegram_id"]
                                 else "ещё не писал боту"),
                 "Добавлен " + day(a["added_at"]),
                 f"Пользователей: {a['active']}" + (f" из {a['max_clients']}" if a["max_clients"] is not None else ", без лимита")]
        pick = lambda on, label: f"[{label}]" if on else label
        buttons = [[(pick(a["max_clients"] == q, "Без лимита" if q is None else str(q)), f"am:{a['id']}:q:{'n' if q is None else q}")
                    for q in QUOTAS]]
        if a["telegram_id"]:
            buttons.append([("Пользователи админа", f"users:0:all:{a['telegram_id']}")])
        buttons += [[("Убрать из админов", f"am:{a['id']}:rm", "danger")], [("Назад", "adm")]]
        return "\n".join(lines), buttons, "admins"

    def press_admin_card(self, ctx: dict, rest: str, actor: dict) -> str | None:
        """am:new asks for the account; am:<id> the card; am:<id>:q:<n|n> sets the limit; am:<id>:rm asks, :rm:y removes."""
        if rest == "new":
            with self._lock:
                self._asks[ctx["chat"]] = {"what": "adm", "at": time.monotonic()}
            self.render(ctx, "Новый админ\n\nПришлите его имя в Telegram (например @ivan_petrov) или числовой Telegram ID. "
                             "Админ сможет добавлять пользователей в боте и управлять теми, кого добавил.", [[("Отмена", "adm")]], "ask")
            return None
        key, _, arg = rest.partition(":")
        if not key.isdigit():
            return "Кнопка устарела"
        admin_id = int(key)
        try:
            if arg.startswith("q:"):
                value = None if arg == "q:n" else int(arg[2:]) if arg[2:].isdigit() else -1
                if value not in QUOTAS:
                    return "Кнопка устарела"
                self.admin.admin_quota(admin_id, value, actor)
                self.render(ctx, *self.admin_card(ctx, admin_id, "Лимит: " + ("без лимита." if value is None else f"{value}.")))
                return None
            a = next((a for a in self.admin.admins() if a["id"] == admin_id), None)
            if arg == "rm" and a is not None:
                self.render(ctx, f"Убрать {self.admin_name(a)} из админов?\n\nЕго пользователи останутся, ими будете управлять вы.",
                            [[("Да, убрать", f"am:{admin_id}:rm:y", "danger"), ("Нет", f"am:{admin_id}")]], "admins")
                return "Подтвердите"
            if arg == "rm:y" and a is not None:
                self.admin.remove_admin(admin_id, actor)
                self.render(ctx, *self.admins_view(ctx, f"{self.admin_name(a)} больше не админ. Его пользователи остались у вас."))
                return "Убрано"
        except Refused as exc:
            self.render(ctx, *self.admins_view(ctx, f"Не получилось: {exc}"))
            return "Не получилось"
        self.render(ctx, *self.admin_card(ctx, admin_id))
        return None

    def mail_input(self, ctx: dict, ask: dict, text: str) -> tuple:
        with self._lock:
            self._asks.pop(ctx["chat"], None)
        name = self.find(ctx, ask["key"])        # still one of this admin's clients
        if name is None:
            return self.users_view(ctx, 0, "Этого пользователя нет в вашем списке.")
        try:
            sent = self.admin.email(name, text.strip(), self.actor(ctx["sender"]))
        except Refused as exc:
            return self.user_view(ctx, name, f"Письмо не отправлено: {exc}")
        kinds = ", ".join(KINDS[k] for k in sent["sent"])
        skipped = "".join(f"\nНе отправлено ({KINDS[s['kind']]}): {s['reason']}" for s in sent["skipped"])
        return self.user_view(ctx, name, f"Письмо отправлено на {sent['to']}: {kinds}." + skipped)

    def find_input(self, ctx: dict, ask: dict, text: str) -> tuple:
        with self._lock:
            self._asks.pop(ctx["chat"], None)
            query = self._search[ctx["chat"]] = text.strip().lstrip("@").lower()[:64]
        return self.users_view(ctx, 0, by=ask.get("by"), query=query)

    def owner_input(self, ctx: dict, ask: dict, text: str) -> tuple:
        with self._lock:
            self._asks.pop(ctx["chat"], None)
        if ask["what"] == "adm":
            account = text.strip()
            try:
                self.admin.add_admin(account, self.actor(ctx["sender"]))
            except Refused as exc:
                return self.admins_view(ctx, f"Не получилось: {exc}.")
            return self.admins_view(ctx, f"{account} теперь админ. Пусть напишет боту /start.")
        return self.broadcast_preview(ctx, ask["target"], text)

    def target_label(self, target: str) -> str | None:
        if target in TARGETS:
            return TARGETS[target]
        if target.startswith("a") and target[1:].isdigit():
            a = next((a for a in self.admin.admins() if a["telegram_id"] == int(target[1:])), None)
            return "пользователям " + self.admin_name(a) if a else None
        return None

    def broadcast_view(self, ctx: dict, note: str = "") -> tuple:
        admins = [a for a in self.admin.admins() if a["telegram_id"]]
        lines = ([note, ""] if note else []) + ["Рассылка", "", "Кому? Сообщение получат пользователи, которые привязали Telegram "
                                                "и чей доступ сейчас действует."]
        if self._broadcasting:
            lines.append("\nСейчас идёт другая рассылка: дождитесь её итога.")
        buttons = [[("Всем", "bc:t:all")], [("С ключами Xray", "bc:t:xray"), ("С Apple Relay", "bc:t:relay")]] + \
                  [[(f"Пользователям {self.admin_name(a)}"[:48], f"bc:t:a{a['telegram_id']}")] for a in admins[:8]]
        return "\n".join(lines), buttons + [[HOME]], "broadcast"

    def broadcast_preview(self, ctx: dict, target: str, text: str) -> tuple:
        label, text = self.target_label(target), text.strip()[:3500]
        if label is None:
            return self.broadcast_view(ctx, "Такого получателя уже нет.")
        chats = self.admin.recipients(target)
        if not chats:
            return f"Рассылка {label}\n\nНекому отправить: ни у кого из них нет привязанного Telegram и действующего доступа.", \
                [[("Назад", "bc")]], "broadcast"
        nonce = secrets.token_hex(4)
        with self._lock:
            self._drafts[ctx["chat"]] = {"target": target, "label": label, "text": text, "chats": chats, "nonce": nonce,
                                         "at": time.monotonic()}
        return (f"Рассылка {label} · получателей: {len(chats)}\n\nСообщение:\n\n{text}",
                [[(f"Отправить ({len(chats)})", f"bc:go:{nonce}", "success"), ("Отмена", "bc:no")]], "broadcast")

    def press_broadcast(self, ctx: dict, rest: str, actor: dict) -> str | None:
        """bc: who to; bc:t:<target> asks for the text; bc:go:<nonce> sends the draft once; bc:no drops it."""
        what, _, arg = rest.partition(":")
        if what == "t":
            label = self.target_label(arg)
            if label is None:
                return "Кнопка устарела"
            with self._lock:
                self._asks[ctx["chat"]] = {"what": "bc", "target": arg, "at": time.monotonic()}
            self.render(ctx, f"Рассылка {label}\n\nПришлите текст одним сообщением. Перед отправкой бот покажет его и число "
                             "получателей.", [[("Отмена", "bc")]], "ask")
            return None
        if what == "go":
            with self._lock:
                busy, draft = self._broadcasting, self._drafts.get(ctx["chat"])
                fresh = draft is not None and draft["nonce"] == arg and time.monotonic() - draft["at"] <= WIZARD_TTL
                if fresh and not busy:          # sent once; while another runs, the draft waits
                    del self._drafts[ctx["chat"]]
                    self._broadcasting = True
            if busy:
                self.render(ctx, *self.broadcast_view(ctx))
                return "Идёт другая рассылка"
            if not fresh:
                self.render(ctx, *self.broadcast_view(ctx, "Этот черновик уже не действует. Начните заново."))
                return "Кнопка устарела"
            try:
                self.db.add_event("telegram_broadcast", None, actor["username"], f"{draft['target']}, {len(draft['chats'])} recipients")
                self.spawn(lambda: self.run_broadcast(ctx["chat"], draft))
            except Exception:
                with self._lock:
                    self._broadcasting = False
                raise
            self.render(ctx, f"Рассылка началась: получателей {len(draft['chats'])}. Когда она закончится, бот напишет итог.",
                        [[HOME]], "home-note")
            return "Отправляется"
        if what == "no":
            with self._lock:
                self._drafts.pop(ctx["chat"], None)
            self.render(ctx, *self.broadcast_view(ctx, "Рассылка отменена."))
            return None
        self.render(ctx, *self.broadcast_view(ctx))
        return None

    def run_broadcast(self, owner_chat: int, draft: dict) -> None:
        """Sends a broadcast, one message at a time, in its own thread. A refusal (the bot blocked, the
        account gone) is counted, not retried; a 429 waits as Telegram asks (self.call)."""
        sent = failed = 0
        try:
            for chat in draft["chats"]:
                if self._stop.is_set():
                    break
                try:
                    self.call("sendMessage", chat_id=chat, text=draft["text"], link_preview_options={"is_disabled": True})
                    sent += 1
                except Exception as exc:
                    failed += 1
                    log.info("Telegram: a broadcast message was not delivered: %s", exc)
                self._stop.wait(BROADCAST_PAUSE)
            try:
                total = len(draft["chats"])
                self.send(owner_chat, f"Рассылка {draft['label']} " + ("закончена" if sent + failed == total else "прервана")
                                      + f": доставлено {sent} из {total}"
                                      + (f", не доставлено {failed} (бот заблокирован, аккаунт удалён или Telegram отказал)" if failed else "")
                                      + ".")
            except ApiError as exc:
                log.warning("Telegram: the broadcast report was not sent: %s", exc)
        finally:
            with self._lock:
                self._broadcasting = False

    # -- bot admins: add a user, step by step ----------------------------------------------
    def wizard(self, chat: int) -> dict | None:
        with self._lock:
            w = self._wizards.get(chat)
            if w and time.monotonic() - w["at"] > WIZARD_TTL:
                del self._wizards[chat]
                w = None
            return w

    def start_wizard(self, ctx: dict, username: str) -> str | None:
        if self.add_client is None:
            return "Кнопка устарела"
        w = {"step": "username", "username": None, "name": None, "guest": False, "days": 365,
             "limit": self.admin.default_limit(), "at": time.monotonic()}
        with self._lock:
            self._wizards[ctx["chat"]] = w
        if username:
            self.render(ctx, *self.wizard_input(ctx, w, "@" + username))
        else:
            self.render(ctx, *self.wizard_ask(""))
        return None

    @staticmethod
    def wizard_ask(note: str) -> tuple:
        return ((note + "\n\n" if note else "") + "Новый пользователь\n\n"
                "По имени в Telegram: пришлите его, например @ivan_petrov (можно сразу с именем клиента латиницей: "
                "@ivan_petrov ivan-phone).\n\n"
                "По ссылке-приглашению: пришлите только имя клиента латиницей без @, например ivan-phone. Бот даст "
                "одноразовую ссылку, её можно переслать, и опечатка в имени Telegram не помешает.",
                [[("Отмена", "users")]], "wizard")

    def wizard_input(self, ctx: dict, w: dict, text: str) -> tuple:
        parts = text.split()
        if not parts or len(parts) > 2:
            return self.wizard_ask("Не понял. Нужно имя в Telegram и, по желанию, имя клиента — или только имя клиента.")
        if len(parts) == 1 and not parts[0].startswith("@"):        # an invite link only
            w.update(step="rights", username=None, name=parts[0], at=time.monotonic())
            return self.wizard_rights(w)
        try:
            username = normalize(parts[0])
        except ValueError:
            return self.wizard_ask(ADD_REFUSED["username"])
        w.update(step="rights", username=username, name=parts[1] if len(parts) > 1 else username, at=time.monotonic())
        return self.wizard_rights(w)

    @staticmethod
    def wizard_rights(w: dict, note: str = "") -> tuple:
        text = ((note + "\n\n") if note else "") + "\n".join([
            "Новый пользователь", "",
            f"Telegram: @{w['username']}" if w["username"] else "Telegram: по ссылке-приглашению",
            f"Имя клиента: {w['name']}",
            "Доступ: " + ("гостевой, только интернет" if w["guest"] else "полный, интернет и домашняя сеть"),
            f"Срок: {dict(DAYS)[w['days']]}",
            f"Подключений Apple Relay и Xray: {w['limit']}",
            "", "Выберите права и нажмите «Создать»."])
        pick = lambda on, label: f"[{label}]" if on else label
        buttons = [[(pick(not w["guest"], "Полный доступ"), "wa:g:0"), (pick(w["guest"], "Гость"), "wa:g:1")],
                   [(pick(w["days"] == d, label), f"wa:d:{d}") for d, label in DAYS],
                   [("− подключение", "wa:l:-"), (f"Подключений: {w['limit']}", "noop"), ("+ подключение", "wa:l:+")],
                   [("Создать", "wa:ok", "success"), ("Отмена", "users")]]
        return text, buttons, "wizard"

    def wizard_press(self, ctx: dict, rest: str) -> str | None:
        w = self.wizard(ctx["chat"])
        if w is None or w["step"] != "rights":
            self.render(ctx, *self.users_view(ctx, 0, "Добавление прервано: прошло больше 15 минут. Начните заново."))
            return "Начните заново"
        w["at"] = time.monotonic()
        what, _, arg = rest.partition(":")
        if what == "g":
            w["guest"] = arg == "1"
        elif what == "d" and arg.isdigit() and int(arg) in dict(DAYS):
            w["days"] = int(arg)
        elif what == "l":
            w["limit"] = min(max(w["limit"] + (1 if arg == "+" else -1), 0), 100)
        elif what == "ok":
            return self.wizard_create(ctx, w)
        self.render(ctx, *self.wizard_rights(w))
        return None

    def wizard_create(self, ctx: dict, w: dict) -> str | None:
        added_by = None if ctx["scope"] is ALL else ctx["scope"]
        own = None if w["limit"] == self.admin.default_limit() else w["limit"]       # None: follows Settings
        try:
            name = self.add_client(w["name"], w["username"], guest=w["guest"], days=w["days"], limit=own, added_by=added_by)
        except AddRefused as exc:
            text = ADD_REFUSED[exc.reason].format(name=w["name"], username=w["username"], other=exc.other)
            if exc.reason in ("name", "name_taken"):
                w["step"] = "username"
                self.render(ctx, *self.wizard_ask(text + (" Пришлите имя в Telegram и другое имя клиента: "
                                                  f"@{w['username']} другое-имя" if w["username"] else " Пришлите другое имя клиента.")))
            else:
                self.render(ctx, *self.wizard_rights(w, text))
            return "Не получилось"
        with self._lock:
            self._wizards.pop(ctx["chat"], None)
        self.db.add_event("telegram_client_added", name, self.actor(ctx["sender"])["username"],
                          (f"@{w['username']}" if w["username"] else "invite link")
                          + f" {'guest' if w['guest'] else 'full'} {w['days']} days, {w['limit']} configs")
        link = self.start_link(name)
        if link:        # a separate message, not protected: the admin forwards it to the person
            self.send(ctx["chat"], f"Приглашение для {name}. Перешлите это сообщение или ссылку:\n{link}\n\n"
                                   f"Ссылка одноразовая и работает {START_DAYS} дней."
                                   + (f" Можно и без неё: пусть напишет боту @{self.username} с аккаунта @{w['username']}."
                                      if w["username"] else ""),
                      [[{"text": "Скопировать ссылку", "copy_text": {"text": link}}]])
        self.render(ctx, *self.user_view(ctx, name, "Пользователь добавлен. Приглашение — отдельным сообщением ниже."
                                         if link else f"Пользователь добавлен. Пусть напишет боту с аккаунта @{w['username']}."
                                         if w["username"] else "Пользователь добавлен, но бот ещё не подключился: ссылки нет."))
        return "Создано"


ALL = "all"
ADMIN_VERBS = {"users", "add", "wa", "u", "nu", "ux", "ug", "ul", "ui", "ur", "us", "ud", "uk", "rq", "rqs", "find",
               "srv", "rs", "mute", "adm", "am", "bc"}
OWNER_VERBS = {"srv", "rs", "mute", "adm", "am", "bc"}      # the owner's chat only, not bot admins
STATE = {True: "работает", False: "не работает", None: "нет данных"}
HOLD = 60                   # seconds a part has to be down before the owner hears of it
MUTE = 3600                 # "Тихо 1 ч"
CONFIRM_TTL = 120           # seconds a "Да, перезапустить" or "Отправить" stays good
QUOTAS = (5, 10, 20, 50, None)      # what the owner picks as a bot admin's limit of users; None: no limit
BROADCAST_PAUSE = 0.05      # between two messages of a broadcast (Telegram allows about 30 a second)
TARGETS = {"all": "всем", "xray": "пользователям с ключами Xray", "relay": "пользователям Apple Relay"}
# The filters of the users list: label, test.
FILTERS = {"all": ("все", lambda c: True), "on": ("в сети", lambda c: c.get("online")),
           "none": ("без устройств", lambda c: not c.get("used") and not c.get("online")),
           "sus": ("приостановлены", lambda c: c.get("suspended"))}
