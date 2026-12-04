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
PAGE = 8                    # clients per page in the admin's list
WIZARD_TTL = 900            # seconds an unfinished "add a user" waits for the admin
DAYS = ((30, "30 дн."), (90, "90 дн."), (365, "1 год"))

LINK_STEPS = {
    "openvpn": ("OpenVPN\n\nСсылка:\n{url}\n\n"
                "1. Поставьте приложение OpenVPN Connect.\n"
                "2. Откройте ссылку на этом же устройстве и нажмите «Открыть в OpenVPN Connect».\n"
                "3. Включите профиль в приложении.\n\n"
                "Если приложение не открылось, скачайте на той же странице файл .ovpn и откройте его в OpenVPN Connect. "
                "Один профиль работает на всех ваших устройствах."),
    "relay": ("Apple Relay\n\nСсылка:\n{url}\n\n"
              "1. Откройте ссылку в Safari (если она открылась в Telegram, нажмите значок компаса).\n"
              "2. Нажмите «Установить профиль».\n"
              "3. В Настройках нажмите вверху «Профиль загружен» и установите его.\n\n"
              "Профиль работает на одном устройстве."),
    "xray": ("Xray\n\nСсылка:\n{url}\n\n"
             "1. Поставьте v2RayTun (на компьютер — Hiddify).\n"
             "2. Откройте ссылку, нажмите «Показать мой ключ» и скопируйте ключ.\n"
             "3. В v2RayTun нажмите «+», выберите «Импорт из буфера обмена» и подключитесь.\n\n"
             "Ключ показывается по ссылке 10 минут после первого открытия, так что добавьте его сразу. "
             "Ключ работает на одном устройстве."),
}
ONCE = "\n\nСсылка одноразовая и работает час."
ENDED = "Ваш доступ закончился или отозван. Чтобы его вернуть, напишите администратору."
TOO_MANY = "Слишком много запросов. Попробуйте через час."
ADD_REFUSED = {"name": "Имя клиента не подходит: до 64 латинских букв, цифр и знаков _ . @ -, первый знак — буква или цифра.",
               "name_taken": "Клиент {name} уже есть.",
               "username": "Имя в Telegram не подходит: 5–32 латинские буквы, цифры или _.",
               "username_taken": "@{username} уже указан у клиента {other}."}


def normalize(username: str) -> str:
    """Telegram username as stored: no "@", lower case. Raises ValueError when invalid."""
    value = username.strip().removeprefix("@").lower()
    if not USERNAME.match(value):
        raise ValueError("A Telegram username has 5–32 letters, digits or underscores")
    return value


def day(ts: float) -> str:
    return time.strftime("%d.%m.%Y", time.localtime(ts))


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

    def call(self, method: str, http_timeout: float = 15, **params):
        # http_timeout, not timeout: "timeout" is a parameter of getUpdates itself (the long poll).
        request = urllib.request.Request(self._url + method, data=json.dumps(params).encode(),
                                         headers={"Content-Type": "application/json"})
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
    """link(name, kind) -> {"url", "expires_at", "public"};
    password(name) -> (username, password, save): save() makes that password the valid one;
    info(name) -> {"valid", "guest", "expires_at", "relay", "xray", "configs", "portal_url"};
    configs(name) -> {"used", "limit", "items": [{"kind", "id", "key", "state", "since", "last_seen"}]};
    remove(name, kind, key) -> bool: the client's relay device or Xray key ends (False: it was not there);
    add_client(name, username, guest=False, days=None, limit=None, added_by=None) -> name: a new client,
    or AddRefused;
    admin: the operations of bot admins (see main.BotAdmin): clients(scope), card(name), renew(name, days, actor),
    access(name, guest, actor), limit(name, value, actor), revoke(name, actor); they raise Refused."""

    def __init__(self, api: Api | None, db, link: Callable, password: Callable, info: Callable, admin_chat: int | None = None,
                 configs: Callable | None = None, remove: Callable | None = None, add_client: Callable | None = None,
                 admin=None):
        self.api, self.db, self.admin_chat = api, db, admin_chat
        self.link, self.password, self.info = link, password, info
        self.configs, self.remove, self.add_client, self.admin = configs, remove, add_client, admin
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
        """Between two polls, every 15 s at most: due deletions, and notices of installed relay profiles."""
        if time.monotonic() - self._housekept < 15:
            return
        self._housekept = time.monotonic()
        self._local.api = api
        try:
            for job in (self.delete_due, self.notice_enrolments):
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

    def show(self, chat: int, text: str, buttons: list[list], view: str, message_id: int | None = None) -> int:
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
        for gone in {old["message_id"] if old else None, message_id} - {None, sent["message_id"]}:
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
        rows = self.db.query("SELECT c.telegram_id FROM relay_devices d JOIN clients c ON c.name = d.client_name "
                             "WHERE c.telegram_id IS NOT NULL AND d.revoked_at IS NULL AND d.enrolled_at > ? "
                             "AND d.enrolled_at <= ? ORDER BY d.enrolled_at", (max(int(since), until - 3600), until))
        for row in rows:
            try:
                self.send(row["telegram_id"], "Профиль Apple Relay установлен на устройство.")
            except ApiError as exc:
                log.info("Telegram: an install notice was not sent: %s", exc)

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
            self.notify_admin(f"@{username} ({display or 'без имени'}) привязан к клиенту {bound['name']}.")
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
        self.notify_admin(f"{account} ({display or 'без имени'}) привязан к клиенту {bound['name']} по ссылке.")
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
        if command == "/start" and argument.strip() and self.bound_client(sender["id"]) is None:
            spent = self.bind_by_token(sender, argument.strip()) is None
        name = self.client_for(sender)
        scope = self.admin_scope(sender, chat)
        if name is None and scope is None:
            self.unknown(chat_id, sender, "Ссылка уже использована или устарела. " if spent else "")
            return
        ctx = {"chat": chat_id, "sender": sender, "name": name, "scope": scope, "message": None}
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

    def forget_message(self, chat: int, message: dict) -> None:
        """The person's own message goes too, so the chat keeps only the menu."""
        if message.get("message_id") is None:
            return
        try:
            self.call("deleteMessage", chat_id=chat, message_id=message["message_id"])
        except ApiError:
            pass

    def render(self, ctx: dict, text: str, buttons: list[list], view: str, after: Callable | None = None) -> None:
        message = self.show(ctx["chat"], text, buttons, view, ctx["message"])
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
        ctx = {"chat": chat["id"], "sender": sender, "name": name, "scope": scope, "message": message.get("message_id")}
        data = str(query.get("data") or "")
        verb, _, rest = data.partition(":")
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
        if verb == "get":
            return self.press_link(ctx, rest)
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
        if action in ("openvpn", "relay", "xray"):
            if (action == "relay" and not info["relay"]) or (action == "xray" and not info["xray"]):
                action = "connect"
            else:
                return self.link_view(ctx, info, action)
        if not info["valid"] and action not in ("home", "help"):
            action = "home"
        if action == "connect":
            return self.connect_view(info)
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
    def online_text(online: dict) -> str:
        parts = [f"{KINDS[k]} {online[k]}" for k in ("openvpn", "relay", "xray") if online.get(k)]
        total = sum(online.get(k) or 0 for k in ("openvpn", "relay", "xray"))
        return f"{total} ({', '.join(parts)})" if parts else "0"

    def home_view(self, ctx: dict, info: dict) -> tuple:
        name = ctx["name"]
        admin_row = [[("Пользователи", "users")]] if ctx["scope"] is not None else []
        if not info["valid"]:
            return f"{name}\n\n{ENDED}", [[("Обновить", "home")], [("Помощь", "help")]] + admin_row, "home"
        lines = [name, "",
                 "Доступ: " + ("гостевой, только интернет" if info["guest"] else "полный, интернет и домашняя сеть"),
                 "Действует до: " + (day(info["expires_at"]) if info["expires_at"] else "неизвестно"),
                 "Сейчас подключено устройств: " + self.online_text(info.get("online") or {})]
        if self.has_configs(info):
            lines.append(f"Подключения Apple Relay и Xray: {info['used']} из {info['limit']}")
        buttons = [[("Подключить устройство", "connect")], [("Мои устройства", "devices")],
                   [("Пароль от сайта", "password"), ("Помощь", "help")]] + admin_row
        return "\n".join(lines), buttons, "home"

    def connect_view(self, info: dict) -> tuple:
        lines = ["Как подключить устройство?", "",
                 "OpenVPN — любой телефон и компьютер, через приложение OpenVPN Connect."]
        buttons = [[("OpenVPN", "get:openvpn")]]
        if info["relay"]:
            lines.append("Apple Relay — iPhone, iPad и Mac, без приложений.")
            buttons[0].append(("Apple Relay", "get:relay"))
        if info["xray"]:
            lines.append("Xray — если OpenVPN не подключается.")
            buttons[0].append(("Xray", "get:xray"))
        lines.append("\nБот пришлёт одноразовую ссылку и короткую инструкцию.")
        return "\n".join(lines), buttons + [[BACK]], "connect"

    def press_link(self, ctx: dict, kind: str) -> str | None:
        if kind not in KINDS:
            return "Кнопка устарела"
        info = self.info(ctx["name"])
        if not info["valid"]:
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ закончился"
        if (kind == "relay" and not info["relay"]) or (kind == "xray" and not info["xray"]):
            self.render(ctx, *self.connect_view(info))
            return "Этот способ сейчас не работает"
        self.render(ctx, *self.link_view(ctx, info, kind))
        return None

    def link_view(self, ctx: dict, info: dict, kind: str) -> tuple:
        telegram_id, back = ctx["sender"]["id"], [[("Другой способ", "connect"), HOME]]
        if not info["valid"]:
            return ENDED, [[HOME]], "home"
        if not self.allowed(telegram_id):
            return TOO_MANY, back, "connect"
        try:
            link = self.link(ctx["name"], kind)
        except ConfigLimit:
            self.refund(telegram_id)
            return (f"Все ваши подключения Apple Relay и Xray заняты ({info['used']} из {info['limit']}): каждое работает "
                    "на одном устройстве. Удалите ненужное в «Мои устройства», и сможете получить новое."), \
                [[("Мои устройства", "devices")], back[0]], "connect"
        if not link["public"]:
            self.refund(telegram_id)
            return "Ссылки пока не работают: администратор не указал адрес сайта.", back, "connect"
        return LINK_STEPS[kind].format(url=link["url"]) + ONCE, back, "link"

    def devices_view(self, ctx: dict, info: dict, note: str = "") -> tuple:
        online = info.get("online") or {}
        lines = ([note, ""] if note else []) + ["Мои устройства", "",
                 f"OpenVPN — один профиль на все устройства. Сейчас подключено: {online.get('openvpn') or 0}."]
        buttons = []
        if self.has_configs(info):
            data = self.configs(ctx["name"])
            lines.append(f"\nApple Relay и Xray — каждое подключение на одном устройстве. Занято {data['used']} из {data['limit']}.")
            for i, item in enumerate(data["items"], 1):
                since = day(item["since"])
                if item["state"] == "waiting":
                    state = f"скачан {since}, ещё не установлен"
                elif item["kind"] == "relay":
                    state = f"установлен {since}"
                else:
                    state = f"выдан {since}"
                if item.get("last_seen"):
                    state += ", был в сети " + day(item["last_seen"])
                lines.append(f"{i}. {KINDS[item['kind']]} — {state}")
            if data["items"]:
                lines.append("\nУдалите то, чем больше не пользуетесь: на том устройстве оно перестанет работать.")
                remove = [(f"Удалить {i}", f"ask:{item['kind']}:{item['key']}") for i, item in enumerate(data["items"], 1)]
                buttons = [remove[i:i + 3] for i in range(0, len(remove), 3)]
        return "\n".join(lines), buttons + [[("Подключить устройство", "connect")], [BACK]], "devices"

    def press_remove(self, ctx: dict, verb: str, rest: str) -> str:
        """data "ask:<kind>:<key>" (asks first), "rm:<kind>:<key>" (removes) or "keep"."""
        name, sender = ctx["name"], ctx["sender"]
        info = self.info(name)
        if verb == "keep":
            self.render(ctx, *self.devices_view(ctx, info))
            return "Ничего не удалено"
        kind, _, key = rest.partition(":")
        if not info["valid"]:
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ закончился"
        item = next((i for i in self.configs(name)["items"] if i["kind"] == kind and i["key"] == key), None)
        if item is None:        # removed already (a second press, an old message): show what is left
            self.render(ctx, *self.devices_view(ctx, info))
            return "Уже удалено"
        if verb == "ask":
            self.render(ctx, f"Удалить {KINDS[kind]} от {day(item['since'])}? На устройстве с ним доступ пропадёт.",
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
        lines = ["Помощь", "",
                 "«Подключить устройство»: выберите способ, бот пришлёт одноразовую ссылку с инструкцией.",
                 "OpenVPN: один профиль работает на всех ваших устройствах."]
        if self.has_configs(info):
            lines.append(f"Apple Relay и Xray: каждое подключение работает на одном устройстве, всего их у вас до {info['limit']}. "
                         "Ненужные удаляйте сами в «Мои устройства».")
        lines += ["«Пароль от сайта»: новый пароль для личного кабинета. Сайт открывается только с включённым VPN.",
                  "", "Если доступ закончился или ничего не помогает, напишите администратору."]
        return "\n".join(lines), [[BACK]], "help"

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
    def admin_home(self, ctx: dict) -> tuple:
        whose = "всеми клиентами" if ctx["scope"] is ALL else "клиентами, которых вы добавили"
        return (f"Вы администратор бота: можете добавлять пользователей и управлять {whose}.",
                [[("Пользователи", "users")], [("Добавить пользователя", "add")]], "home")

    @staticmethod
    def key(name: str) -> str:
        """A client's short key for button data (64 bytes at most; a name may have 64)."""
        return hashlib.sha256(name.encode()).hexdigest()[:12]

    def scoped(self, ctx: dict) -> list[dict]:
        return self.admin.clients(None if ctx["scope"] is ALL else ctx["scope"])

    def find(self, ctx: dict, key: str) -> str | None:
        return next((c["name"] for c in self.scoped(ctx) if self.key(c["name"]) == key), None)

    def users_view(self, ctx: dict, page: int, note: str = "") -> tuple:
        rows = [c for c in self.scoped(ctx) if c["state"] != "revoked"]
        pages = max(1, -(-len(rows) // PAGE))
        page = min(max(page, 0), pages - 1)
        whose = "Все клиенты" if ctx["scope"] is ALL else "Клиенты, которых вы добавили"
        lines = ([note, ""] if note else []) + [f"{whose}: {len(rows)}." + (f" Страница {page + 1} из {pages}." if pages > 1 else "")]
        if not rows:
            lines.append("\nПока никого. Добавьте пользователя кнопкой ниже.")
        buttons = []
        for c in rows[page * PAGE:(page + 1) * PAGE]:
            mark = "истёк" if c["state"] == "expired" else ("до " + day(c["expires_at"]) if c["expires_at"] else "")
            buttons.append([(f"{c['name']} · {mark}" + (" · гость" if c["guest"] else ""), "u:" + self.key(c["name"]))])
        nav = ([("‹ Назад", f"users:{page - 1}")] if page > 0 else []) + ([("Дальше ›", f"users:{page + 1}")] if page < pages - 1 else [])
        return "\n".join(lines), buttons + ([nav] if nav else []) + [[("Добавить пользователя", "add")], [HOME]], "users"

    def user_view(self, ctx: dict, name: str, note: str = "") -> tuple:
        c = self.admin.card(name)
        k = self.key(name)
        state = {"valid": "действует до " + (day(c["expires_at"]) if c["expires_at"] else "?"),
                 "expired": "истёк " + (day(c["expires_at"]) if c["expires_at"] else ""), "revoked": "отозван"}.get(c["state"], c["state"])
        telegram = ("@" + c["telegram"] + (", привязан" if c["telegram_linked"] else ", ещё не писал боту")) if c["telegram"] else \
            ("привязан по ссылке" if c["telegram_linked"] else "не указан")
        lines = ([note, ""] if note else []) + [
            name, "",
            "Доступ: " + ("гостевой, только интернет" if c["guest"] else "полный, интернет и домашняя сеть") + f", {state}",
            "Telegram: " + telegram,
            "Сейчас подключено устройств: " + self.online_text(c["online"]),
            f"Подключения Apple Relay и Xray: {c['used']} из {c['limit']}"]
        if c.get("added_by"):
            lines.append("Добавил: " + c["added_by"])
        if c["state"] == "revoked":
            return "\n".join(lines), [[("К списку", "users")]], "user"
        buttons = [[("Продлить", "ux:" + k), ("Сделать гостем" if not c["guest"] else "Дать полный доступ", "ug:" + k)],
                   [("− подключение", "ul:" + k + ":-"), ("+ подключение", "ul:" + k + ":+")]]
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
        if verb == "users":
            self.render(ctx, *self.users_view(ctx, int(rest) if rest.lstrip("-").isdigit() else 0))
            return None
        if verb == "add":
            return self.start_wizard(ctx, rest)
        if verb == "wa":
            return self.wizard_press(ctx, rest)
        key, _, arg = rest.partition(":")
        name = self.find(ctx, key)
        if name is None:
            self.render(ctx, *self.users_view(ctx, 0, "Этого пользователя нет в вашем списке."))
            return "Нет такого пользователя"
        try:
            if verb == "u":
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
                                         "/start → «Подключить устройство» → OpenVPN. Apple Relay и Xray работают как раньше.")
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
                return f"Подключений: {value}"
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
            if verb == "ur" and arg != "yes":
                self.render(ctx, f"Отозвать доступ {name}? Все устройства отключатся, OpenVPN, Apple Relay и Xray перестанут "
                            "работать. Это нельзя отменить: вернуть доступ можно, только добавив пользователя заново.",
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
        return ((note + "\n\n" if note else "") + "Новый пользователь\n\nПришлите его имя в Telegram, например @ivan_petrov. "
                "Можно сразу с именем клиента латиницей: @ivan_petrov ivan-phone", [[("Отмена", "users")]], "wizard")

    def wizard_input(self, ctx: dict, w: dict, text: str) -> tuple:
        parts = text.split()
        if not parts or len(parts) > 2:
            return self.wizard_ask("Не понял. Нужно имя в Telegram и, по желанию, имя клиента.")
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
            f"Telegram: @{w['username']}",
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
                self.render(ctx, *self.wizard_ask(text + " Пришлите имя в Telegram и другое имя клиента: "
                                                  f"@{w['username']} другое-имя"))
            else:
                self.render(ctx, *self.wizard_rights(w, text))
            return "Не получилось"
        with self._lock:
            self._wizards.pop(ctx["chat"], None)
        self.db.add_event("telegram_client_added", name, self.actor(ctx["sender"])["username"],
                          f"@{w['username']} {'guest' if w['guest'] else 'full'} {w['days']} days, {w['limit']} configs")
        link = self.start_link(name)
        if link:        # a separate message, not protected: the admin forwards it to the person
            self.send(ctx["chat"], f"Приглашение для {name}. Перешлите это сообщение или ссылку:\n{link}\n\n"
                                   f"Ссылка одноразовая и работает {START_DAYS} дней. Можно и без неё: "
                                   f"пусть напишет боту @{self.username} с аккаунта @{w['username']}.",
                      [[{"text": "Скопировать ссылку", "copy_text": {"text": link}}]])
        self.render(ctx, *self.user_view(ctx, name, "Пользователь добавлен. Приглашение — отдельным сообщением ниже."
                                         if link else f"Пользователь добавлен. Пусть напишет боту с аккаунта @{w['username']}."))
        return "Создано"


ALL = "all"
ADMIN_VERBS = {"users", "add", "wa", "u", "ux", "ug", "ul", "ui", "ur"}
