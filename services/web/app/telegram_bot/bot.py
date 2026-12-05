"""The bot: polling, the chats, the menu screen of each chat, limits, and what a message or a press does."""
from __future__ import annotations

import collections
import hashlib
import json
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from .add_user import AddUser
from .admin_clients import AdminClients
from .api import AddRefused, Api, ApiError
from .client_requests import ClientRequests
from .client_screens import ClientScreens
from .owner import OwnerScreens
from .texts import (
    ACTIONS_PER_HOUR,
    ADD_REFUSED,
    ADMIN_VERBS,
    ALIASES,
    ALL,
    COMMANDS,
    DELETE_AFTER,
    HELP,
    HOME,
    KINDS,
    MAX_RETRY_AFTER,
    STALE,
    START_DAYS,
    WORKERS,
    log,
    normalize,
)


class Bot(ClientScreens, AdminClients, ClientRequests, OwnerScreens, AddUser):
    """link(name, kind, label=None) -> {"url", "expires_at", "public"}: label names the device;
    info(name) -> {"valid", "guest", "expires_at", "relay", "xray", "configs", "suspended", "online", "used", "limit"};
    configs(name) -> {"used", "limit", "items": [{"kind", "id", "key", "state", "label", "since", "last_seen", "online"}]};
    remove(name, kind, key) -> bool: the client's relay device or Xray key ends (False: it was not there);
    rename(name, kind, key, label) -> bool: a new name for one of them;
    add_client(name, username, guest=False, days=None, limit=None, added_by=None) -> name: a new client,
    or AddRefused;
    admin: the operations of bot admins (see bot_service.BotAdmin): clients(scope), card(name), renew(name, days, actor),
    access(name, guest, actor), limit(name, value, actor), revoke(name, actor); they raise Refused."""

    def __init__(self, api: Api | None, db, link: Callable, info: Callable, admin_chat: int | None = None,
                 configs: Callable | None = None, remove: Callable | None = None, add_client: Callable | None = None,
                 admin=None, rename: Callable | None = None):
        self.api, self.db, self.admin_chat = api, db, admin_chat
        self.link, self.info = link, info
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
        self.last_ok_poll: float | None = None      # time.time() of the last answered getUpdates (Overview → Services)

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
                self.last_ok_poll = time.time()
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
        """In DELETE_AFTER seconds: delete this message, or (scrub) take a password of earlier releases
        off the screen if it still shows one. Kept in the database: a restart does not forget it."""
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
                    self.edit(chat_id, message_id, "Пароль убран с экрана: прошло 10 минут.", [[HOME]])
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
        if verb == "password":      # a button of earlier releases (the website password): the menu
            verb = "home"
        if verb not in ("home", "connect", "devices", "help"):
            return "Кнопка устарела"
        self.render(ctx, *self.view(ctx, verb))
        return None
