"""Telegram bot: a client gets its own profile links and portal password.

The admin writes the client's Telegram username on the client page. The first message from that
username binds its numeric Telegram id, which alone is trusted from then on (usernames can be
changed and taken by someone else). A one-time start link from /add binds whoever opens it.
Long polling: no port to open, one poller per bot token; updates are handled by a few workers,
one at a time per chat.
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

# Menu buttons. Earlier keyboards (English labels, labels with emoji) and slash commands still work.
BUTTONS = {"openvpn": "OpenVPN", "relay": "Apple Relay", "xray": "Xray",
           "password": "Пароль от сайта", "status": "Мой доступ", "configs": "Мои подключения", "help": "Помощь"}
ALIASES = {**{label.lower(): action for action, label in BUTTONS.items()},
           "🔐 openvpn": "openvpn", "/openvpn": "openvpn", "🍏 apple relay": "relay", "/relay": "relay",
           "🚀 xray": "xray", "/xray": "xray", "portal password": "password", "🔑 пароль от портала": "password",
           "/password": "password", "status": "status", "ℹ️ мой доступ": "status", "/status": "status",
           "❓ помощь": "help", "/start": "help", "/help": "help", "/configs": "configs"}
COMMANDS = [{"command": "start", "description": "Меню"},
            {"command": "openvpn", "description": "Подключить OpenVPN"},
            {"command": "relay", "description": "Подключить Apple Relay (iPhone, iPad, Mac)"},
            {"command": "xray", "description": "Подключить Xray"},
            {"command": "password", "description": "Новый пароль от сайта"},
            {"command": "status", "description": "Мой доступ"},
            {"command": "configs", "description": "Мои подключения: посмотреть и удалить"}]
KINDS = {"relay": "Apple Relay", "xray": "Xray"}

LINK_STEPS = {
    "openvpn": ("Вот ссылка на OpenVPN:\n{url}\n\n"
                "Поставьте приложение OpenVPN Connect, откройте ссылку на этом же устройстве и нажмите "
                "«Открыть в OpenVPN Connect». Потом включите профиль в приложении.\n\n"
                "Если приложение не открылось, скачайте на той же странице файл .ovpn и откройте его в OpenVPN Connect."),
    "relay": ("Вот ссылка на Apple Relay:\n{url}\n\n"
              "Откройте её в Safari (если она открылась в Telegram, нажмите значок компаса) "
              "и нажмите «Установить профиль». Потом зайдите в Настройки, нажмите вверху «Профиль загружен» "
              "и установите его. Больше ничего делать не нужно."),
    "xray": ("Вот ссылка на ключ Xray:\n{url}\n\n"
             "Поставьте приложение v2RayTun (на компьютер — Hiddify). Откройте ссылку, нажмите «Показать мой ключ» "
             "и скопируйте ключ. В v2RayTun нажмите «+», выберите «Импорт из буфера обмена» и подключитесь.\n\n"
             "Ключ можно открыть по ссылке только в течение 10 минут после первого открытия, так что добавьте его сразу."),
}
ONCE = "\n\nСсылка одноразовая и работает час."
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
    add_client(name, username) -> name: a new client for /add, or AddRefused."""

    def __init__(self, api: Api | None, db, link: Callable, password: Callable, info: Callable, admin_chat: int | None = None,
                 configs: Callable | None = None, remove: Callable | None = None, add_client: Callable | None = None):
        self.api, self.db, self.admin_chat = api, db, admin_chat
        self.link, self.password, self.info = link, password, info
        self.configs, self.remove, self.add_client = configs, remove, add_client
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

    def send(self, chat_id: int, text: str, keyboard: list[list[str]] | None = None, protect: bool = False) -> dict:
        params = {"chat_id": chat_id, "text": text, "link_preview_options": {"is_disabled": True}}
        if keyboard:
            params["reply_markup"] = {"keyboard": [[{"text": t} for t in row] for row in keyboard],
                                      "resize_keyboard": True, "is_persistent": True}
        if protect:             # no forwarding or saving of a link or password
            params["protect_content"] = True
        return self.call("sendMessage", **params)

    @staticmethod
    def inline(buttons: list[list[tuple]]) -> dict:
        """Buttons under a message: (label, callback data) or (label, callback data, style) per button."""
        return {"inline_keyboard": [[{"text": b[0], "callback_data": b[1], **({"style": b[2]} if len(b) > 2 else {})}
                                     for b in row] for row in buttons]}

    def send_buttons(self, chat_id: int, text: str, buttons: list[list[tuple]]) -> None:
        """A message with buttons under it (inline keyboard)."""
        params = {"chat_id": chat_id, "text": text, "link_preview_options": {"is_disabled": True}}
        if buttons:
            params["reply_markup"] = self.inline(buttons)
        self.call("sendMessage", **params)

    def edit(self, chat_id: int, message_id: int | None, text: str, buttons: list[list[tuple]] | None = None) -> None:
        """Change a message of the bot in place; without buttons, those under it go."""
        if message_id is None:
            return
        params = {"chat_id": chat_id, "message_id": message_id, "text": text, "link_preview_options": {"is_disabled": True}}
        if buttons:
            params["reply_markup"] = self.inline(buttons)
        try:
            self.call("editMessageText", **params)
        except ApiError as exc:     # "message is not modified" after a second press, or a message too old
            log.info("Telegram: a message was not edited: %s", exc)

    def notify_admin(self, text: str) -> None:
        if self.admin_chat is None:
            return
        try:
            self.send(self.admin_chat, text)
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

    def delete_later(self, chat_id: int, message_id: int) -> None:
        """Delete this message in DELETE_AFTER seconds. Kept in the database: a restart does not forget it."""
        api = getattr(self._local, "api", None) or self.api
        with self._deleting:
            pending = json.loads(self.db.get_setting("telegram_delete", "[]"))
            pending.append([getattr(api, "bot_id", None), chat_id, message_id, int(time.time()) + DELETE_AFTER])
            self.db.set_setting("telegram_delete", json.dumps(pending))

    def delete_due(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        bot = getattr(getattr(self._local, "api", None) or self.api, "bot_id", None)
        with self._deleting:
            pending = json.loads(self.db.get_setting("telegram_delete", "[]"))
            due = [p for p in pending if p[3] <= now]
            if due:
                self.db.set_setting("telegram_delete", json.dumps([p for p in pending if p[3] > now]))
        for bot_id, chat_id, message_id, _ in due:
            if bot_id != bot:       # sent by an earlier token: this bot cannot delete it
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

    def bound_client(self, telegram_id: int) -> str | None:
        row = self.db.one("SELECT name FROM clients WHERE telegram_id = ?", (telegram_id,))
        return row["name"] if row else None

    def client_for(self, sender: dict) -> str | None:
        """The client bound to this Telegram account; binds it on first contact by username."""
        name = self.bound_client(sender["id"])
        if name:
            return name
        username = (sender.get("username") or "").lower()
        if not username:
            return None
        display = " ".join(filter(None, (sender.get("first_name"), sender.get("last_name"))))[:128]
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

    # -- start links from /add: they bind whoever opens them, once -----------------
    def start_link(self, name: str) -> str | None:
        """https://t.me/<bot>?start=<token> for a client made by /add. Only the token's hash is kept,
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
        display = " ".join(filter(None, (sender.get("first_name"), sender.get("last_name"))))[:128]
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

    def admin_add(self, chat: int, args: list[str]) -> None:
        """/add <client name> <@telegram username>, from the admin chat."""
        if len(args) != 2:
            self.send(chat, "Как добавить клиента: /add имя @имя_в_telegram")
            return
        name, username = args
        try:
            username = normalize(username)
            name = self.add_client(name, username)
        except ValueError:
            self.send(chat, ADD_REFUSED["username"])
            return
        except AddRefused as exc:
            self.send(chat, ADD_REFUSED[exc.reason].format(name=name, username=username, other=exc.other))
            return
        link = self.start_link(name)
        self.send(chat, f"Клиент {name} создан. Пусть он напишет боту с аккаунта @{username} или откроет ссылку:\n"
                  + (f"{link}\n\nСсылка одноразовая и работает {START_DAYS} дней." if link else "(бот ещё не подключился, ссылки нет)"))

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

    def handle(self, message: dict | None) -> None:
        if not message or "from" not in message:
            return
        chat, sender = message.get("chat") or {}, message["from"]
        text = (message.get("text") or "").strip()
        command, _, argument = text.partition(" ")
        command = command.split("@", 1)[0].lower()
        # Only from the admin chat, by its id; anyone else gets the usual answer to an unknown command.
        if command == "/add" and self.add_client is not None and self.admin_chat is not None and chat.get("id") == self.admin_chat:
            self.admin_add(chat["id"], argument.split())
            return
        if chat.get("type") != "private":
            return
        chat = chat["id"]
        spent = False
        if command == "/start" and argument.strip() and self.bound_client(sender["id"]) is None:
            spent = self.bind_by_token(sender, argument.strip()) is None
        name = self.client_for(sender)
        if name is None:
            self.unknown(chat, sender, "Ссылка уже использована или устарела. " if spent else "")
            return
        info = self.info(name)
        menu = self.menu(info)
        action = ALIASES.get(text.split("@", 1)[0].lower(), "help")
        if (action == "relay" and not info["relay"]) or (action == "xray" and not info["xray"]) or \
                (action == "configs" and not self.has_configs(info)):
            action = "help"
        if not info["valid"] and action not in ("help", "status"):
            self.send(chat, "Ваш доступ закончился или отозван. Напишите администратору.", menu)
            return
        if action in ("openvpn", "relay", "xray"):
            self.send_link(chat, sender["id"], name, action, menu)
        elif action == "password":
            self.send_password(chat, sender["id"], name, info, menu)
        elif action == "configs":
            self.list_configs(chat, name)
        elif action == "status":
            expires = day(info["expires_at"]) if info["expires_at"] else "неизвестно"
            if info["valid"]:
                access = "гостевой, только интернет" if info["guest"] else "полный, интернет и домашняя сеть"
                self.send(chat, f"Учётная запись: {name}\nДоступ: {access}\nДействует до: {expires}", menu)
            else:
                self.send(chat, f"Учётная запись: {name}\nДоступ закончился или отозван. Напишите администратору.", menu)
        else:
            self.send(chat, "Привет! Здесь можно получить доступ к VPN.\n\n"
                      "Выберите способ кнопкой внизу:\n"
                      "OpenVPN — для любого телефона и компьютера.\n"
                      + ("Apple Relay — для iPhone, iPad и Mac, без приложений.\n" if info["relay"] else "")
                      + ("Xray — если OpenVPN не подключается.\n" if info["xray"] else "")
                      + "\n«Пароль от сайта» пришлёт новый пароль для личного кабинета, "
                      "«Мой доступ» покажет, до какого числа он действует."
                      + ("\n«Мои подключения» покажет ваши подключения Apple Relay и Xray: там можно удалить "
                         "ненужное, чтобы получить новое." if self.has_configs(info) else ""), menu)

    def send_password(self, chat: int, telegram_id: int, name: str, info: dict, menu) -> None:
        """A new portal password. It is saved only once Telegram took the message: a failed send leaves
        the old one working. A second press within a minute (or the same press again) makes no other."""
        now = time.monotonic()
        with self._lock:
            self._prune(self._passwords, now - PASSWORD_REPEAT)
            recent = now - self._passwords.get(name, -PASSWORD_REPEAT) < PASSWORD_REPEAT
        if recent:
            self.send(chat, "Новый пароль уже отправлен, он в сообщении выше.", menu)
            return
        if not self.allowed(telegram_id):
            self.send(chat, "Слишком много запросов. Попробуйте через час.", menu)
            return
        username, password, save = self.password(name)
        sent = self.call("sendMessage", chat_id=chat, protect_content=True, link_preview_options={"is_disabled": True},
                         text=f"Логин: {username}\nПароль: {password}\n\n"
                              f"Сайт: {info['portal_url']} (открывается только с включённым VPN). "
                              "Старый пароль больше не работает. Это сообщение удалится через 10 минут.",
                         reply_markup={"inline_keyboard": [[{"text": "Скопировать пароль", "copy_text": {"text": password}}]]})
        try:
            save()
        except Exception:       # the password in the message never became valid: it must not stay there
            try:
                self.call("deleteMessage", chat_id=chat, message_id=sent["message_id"])
            except ApiError:
                pass
            raise
        with self._lock:
            self._passwords[name] = now
        self.db.add_event("portal_password_issued", name, "telegram")
        self.delete_later(chat, sent["message_id"])

    def has_configs(self, info: dict) -> bool:
        return self.configs is not None and bool(info.get("configs"))

    def menu(self, info: dict) -> list[list[str]]:
        return [[BUTTONS["openvpn"]] + ([BUTTONS["relay"]] if info["relay"] else []) + ([BUTTONS["xray"]] if info["xray"] else []),
                [BUTTONS["password"], BUTTONS["status"]],
                ([BUTTONS["configs"]] if self.has_configs(info) else []) + [BUTTONS["help"]]]

    # -- my configs: see them, remove one to make room --------------------------------
    def configs_view(self, name: str) -> tuple[str, list[list[tuple]]]:
        """The text of "Мои подключения" and its "Удалить N" buttons."""
        data = self.configs(name)
        items = data["items"]
        lines = [f"Ваши подключения: {data['used']} из {data['limit']}."]
        if not items:
            lines.append("\nПока ни одного. Получите Apple Relay или Xray кнопкой внизу.")
            return "\n".join(lines), []
        for i, item in enumerate(items, 1):
            since = day(item["since"])
            if item["state"] == "waiting":
                state = f"скачан {since}, ещё не установлен"
            elif item["kind"] == "relay":
                state = f"установлен {since}"
            else:
                state = f"выдан {since}"
            if item.get("last_seen"):
                state += ", был в сети " + day(item["last_seen"])
            lines.append(f"\n{i}. {KINDS[item['kind']]} — {state}")
        lines.append("\n\nКаждое подключение работает на одном устройстве. Чтобы получить новое, когда места нет, "
                     "удалите ненужное: на том устройстве оно перестанет работать.")
        buttons = [(f"Удалить {i}", f"ask:{item['kind']}:{item['key']}") for i, item in enumerate(items, 1)]
        return "".join(lines), [buttons[i:i + 3] for i in range(0, len(buttons), 3)]

    def list_configs(self, chat: int, name: str) -> None:
        self.send_buttons(chat, *self.configs_view(name))

    def handle_button(self, query: dict) -> None:
        """A press on a button under a message: data "ask:<kind>:<key>", "rm:<kind>:<key>" or "keep".
        Each step edits that one message; the press is answered with a short note, never a new message."""
        note = "Не получилось. Попробуйте ещё раз через минуту."
        try:
            note = self.press(query)
        finally:
            try:
                self.call("answerCallbackQuery", callback_query_id=query["id"], text=note)
            except ApiError:
                pass

    def press(self, query: dict) -> str:
        message, sender = query.get("message") or {}, query.get("from") or {}
        chat = (message.get("chat") or {}).get("id")
        if not chat or (message.get("chat") or {}).get("type") != "private" or "id" not in sender:
            return "Кнопка не работает"
        name = self.client_for(sender)
        if name is None:
            return "У вас нет доступа"
        if self.configs is None:
            return "Кнопка устарела"
        message_id = message.get("message_id")
        verb, _, rest = str(query.get("data") or "").partition(":")
        kind, _, key = rest.partition(":")
        if verb == "keep":
            self.edit(chat, message_id, "Хорошо, ничего не удалено.")
            return "Ничего не удалено"
        if verb not in ("ask", "rm"):
            return "Кнопка устарела"
        if not self.info(name)["valid"]:
            self.edit(chat, message_id, "Ваш доступ закончился или отозван. Напишите администратору.")
            return "Доступ закончился"
        item = next((i for i in self.configs(name)["items"] if i["kind"] == kind and i["key"] == key), None)
        if item is None:        # removed already (a second press, an old message): show what is left
            self.edit(chat, message_id, *self.configs_view(name))
            return "Уже удалено"
        if verb == "ask":
            self.edit(chat, message_id, f"Удалить {KINDS[kind]} от {day(item['since'])}? На устройстве с ним доступ пропадёт.",
                      [[("Да, удалить", f"rm:{kind}:{key}", "danger"), ("Нет", "keep")]])
            return "Подтвердите удаление"
        if not self.allowed(sender["id"]):
            return "Слишком много запросов. Попробуйте через час."
        if not self.remove(name, kind, key):
            self.refund(sender["id"])
            self.edit(chat, message_id, *self.configs_view(name))
            return "Уже удалено"
        self.db.add_event("config_removed_by_client", name, "telegram", f"{kind} {item['id']}")
        data = self.configs(name)
        self.edit(chat, message_id, "Удалено. Теперь можно получить новое подключение кнопкой внизу.\n\n"
                  f"Ваши подключения: {data['used']} из {data['limit']}.")
        return "Удалено"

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
            who = " ".join(filter(None, (sender.get("first_name"), sender.get("last_name")))) or "без имени"
            account = "@" + sender["username"] if sender.get("username") else "аккаунт без имени пользователя"
            self.notify_admin(f"Запрос доступа: {account} ({who}, ID {sender['id']}).\n"
                              "Чтобы дать доступ, впишите имя пользователя на странице клиента, раздел «Telegram & portal».")

    def send_link(self, chat: int, telegram_id: int, name: str, kind: str, menu) -> None:
        if not self.allowed(telegram_id):
            self.send(chat, "Слишком много запросов. Попробуйте через час.", menu)
            return
        try:
            link = self.link(name, kind)
        except ConfigLimit:
            self.refund(telegram_id)
            self.send(chat, "У вас уже столько подключений (Apple Relay и Xray), сколько разрешено: каждый профиль "
                      "и ключ работает на одном устройстве. Напишите администратору, чтобы он удалил старое.", menu)
            return
        if not link["public"]:
            self.refund(telegram_id)
            self.send(chat, "Ссылки пока не работают: администратор не указал адрес сайта.", menu)
            return
        self.send(chat, LINK_STEPS[kind].format(url=link["url"]) + ONCE, menu, protect=True)
