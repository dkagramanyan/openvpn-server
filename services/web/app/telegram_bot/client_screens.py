"""What a client sees: its devices, links and setup steps."""
from __future__ import annotations

import io
import time

import segno

from ..auth import token_hash
from ..configs import ConfigLimit
from .texts import (
    ABOUT,
    APPS,
    BACK,
    ENDED,
    HELP,
    HOME,
    KEY_STEPS,
    KINDS,
    LAN_STEPS,
    LINK_STEPS,
    LINUX_STEPS,
    ONCE,
    PLATFORM_LABELS,
    PLATFORMS,
    REMOVE_PROFILE,
    SUSPENDED,
    TOO_MANY,
    UNKNOWN_LIMIT,
    WHAT,
    WIZARD_TTL,
    ago,
    day,
    usable,
)


class ClientScreens:
    """What a client sees: its devices, links and setup steps. A part of Bot."""

    def view(self, ctx: dict, action: str) -> tuple:
        """(text, buttons, view[, after]) of a screen."""
        name = ctx["name"]
        if action == "users" and ctx["scope"] is not None:
            return self.users_view(ctx, 0)
        if name is None:            # a bot admin who is no client
            return self.admin_home(ctx)
        info = self.info(name)
        if not usable(info) and action not in ("home", "help"):
            action = "home"
        if action == "connect" or (action == "home" and ctx.get("new") and usable(info)):
            return self.connect_view(ctx, info)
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
        order = ("relay", "xray", "openvpn") if platform in ("ios", "mac", "-") else ("xray", "openvpn")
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
            state = "не установлен"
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
        return f"● OpenVPN · в сети: {n}" if n else "○ OpenVPN"

    def home_view(self, ctx: dict, info: dict, note: str = "") -> tuple:
        """The main menu: the access, the devices (a button each) and the ways to connect one more."""
        name = ctx["name"]
        admin_row = self.admin_rows(ctx)
        top = [note, ""] if note else []
        if ctx["scope"] is not None:        # an admin who is a client too
            top += self.admin_summary(ctx) + [""]
        if not usable(info):
            return "\n".join(top + [name, "", SUSPENDED if info["valid"] else ENDED]), \
                [[("Обновить", "home")], [("Помощь", "help")]] + admin_row, "home"
        items = self.configs(name)["items"] if self.has_configs(info) else []
        lines = top + [name, ("Гостевой" if info["guest"] else "Полный") + " доступ"
                       + (f" до {day(info['expires_at'])}" if info["expires_at"] else ""), "",
                       "Мои устройства" + (f": {info['used']} из {info['limit']}" if self.has_configs(info) else "")]
        lines += [self.device_line(item) for item in items] + [self.openvpn_line(info)]
        if items:
            lines += ["", "Нажмите на устройство, чтобы переименовать, перевыпустить или удалить его."]
        keys = ([("Ключ Xray", "st:-:xray")] if self.offered(info, "xray") else []) + [("OpenVPN", "st:-:openvpn")]
        buttons = admin_row + [[("+ Подключить устройство", "connect", "primary")], keys]
        buttons += [[(self.device_name(item)[:40], f"dv:{item['kind']}:{item['key']}")] for item in items]
        return "\n".join(lines), buttons + [[("Помощь", "help")]], "home"

    def connect_view(self, ctx: dict, info: dict, note: str = "") -> tuple:
        """The first question for a new device: what it is. A person just bound to the bot starts here."""
        lines = [note, ""] if note else []
        if ctx.get("new"):
            who = ctx["sender"].get("first_name")
            lines += [f"Привет{', ' + who if who else ''}! Здесь вы подключаете VPN на своих устройствах и управляете ими."]
            if self.has_configs(info):
                lines.append(f"Apple Relay и Xray: до {info['limit']} устройств. OpenVPN: один профиль на все устройства.")
            lines += ["", "На чём будете пользоваться VPN?"]
        else:
            lines += ["Новое устройство", "", "На чём будете пользоваться VPN?"]
        buttons = [[(PLATFORMS["ios"], "pf:ios"), (PLATFORMS["android"], "pf:android")],
                   [(PLATFORMS["mac"], "pf:mac"), (PLATFORMS["win"], "pf:win")],
                   [(PLATFORMS["linux"], "pf:linux"), ("Помощь", "help")],
                   [HOME if ctx.get("new") else BACK]]
        return "\n".join(lines), buttons, "connect"

    def setup_view(self, ctx: dict, info: dict, platform: str, kind: str, title: str = "", label: str | None = None) -> tuple:
        """Setting up a device, all on one screen: the app, the link, the check and the other ways."""
        if not usable(info):
            return self.home_view(ctx, info)
        if not self.offered(info, kind):
            return self.connect_view(ctx, info, "Этот способ сейчас не работает.")
        where = PLATFORMS.get(platform)
        title = title or (f"{where} · {KINDS[kind]}" if where else "Ключ Xray" if kind == "xray" else KINDS[kind])
        back = [[("Назад", "connect"), HOME]] if where else [[HOME]]
        if kind == "xray":
            data = self.configs(ctx["name"])
            full = data["used"] >= data["limit"]
            # Without a place the link opens nothing, except on the devices that have it already.
            if not data["limit"] or (full and not any(item.get("device") for item in data["items"])):
                return self.limit_view(ctx, info, platform)
            link = self.xray_link(ctx["name"])
            steps = KEY_STEPS + ("\n\nДля роутера нажмите «Через OpenVPN»." if platform == "linux" else "") + ("" if info["guest"] else LAN_STEPS)
            if full:
                steps += (f"\n\nВсе места заняты: {data['used']} из {data['limit']}. Новое устройство не подключится. Сначала "
                          "удалите старое в главном меню и снова откройте «Ключ Xray»: ссылка может смениться.")
                back = [[("Попросить ещё место", "more")]] + back
        else:
            try:
                link = self.one_time_link(ctx, info, kind, (label or PLATFORM_LABELS.get(platform)) if kind == "relay" else None)
            except ConfigLimit:
                return self.limit_view(ctx, info, platform)
            if link is None:
                return TOO_MANY, back, "connect"
            steps = (LINUX_STEPS if platform == "linux" else LINK_STEPS[kind]) + ONCE
        if not link["public"]:
            return "Ссылки пока не работают: администратор не указал адрес сайта.", back, "connect"
        with self._lock:
            self._prune(self._links, time.monotonic() - 3600, lambda entry: entry[1])
            self._links[ctx["chat"]] = (link["url"], link.get("at", time.monotonic()))
            new_key = kind == "xray" and self._keys.get(ctx["chat"]) != link["url"]
            if new_key:
                self._keys[ctx["chat"]] = link["url"]
        if new_key:
            self.db.add_event("xray_link_shown", ctx["name"], "telegram")
        app = APPS.get((kind, platform), APPS.get((kind, "-")))
        buttons = [[{"text": app[0], "url": app[1]}]] if app else []
        buttons += [[{"text": "Открыть ссылку", "url": link["url"], "style": "primary"}],
                    [{"text": "Скопировать ссылку", "copy_text": {"text": link["url"]}}, ("QR-код", "qr:xray" if kind == "xray" else "qr")],
                    [("Проверить подключение", f"st:{platform}:{kind}:3"), ("Не получается", "hp:conn")]]
        others = [("Через " + KINDS[other], f"st:{platform}:{other}") for other in self.methods(info, platform) if other != kind]
        return f"{title}\n\n{link['url']}\n\n{steps}", buttons + ([others] if where and others else []) + back, "link"

    def one_time_link(self, ctx: dict, info: dict, kind: str, label: str | None) -> dict | None:
        """A one-time link to a profile; None: too many this hour. The one made for this chat before is
        shown again while nobody has used it: going back and forth makes no new links. Not when the places
        are taken since (a relay profile needs one) or the website has another address now."""
        key = (ctx["chat"], ctx["name"], kind, label)
        with self._lock:
            url, at = self._made.get(key, ("", 0))
        good = url.startswith(info["site"] + "/") and (kind != "relay" or info["used"] < info["limit"])
        if good and self.db.one("SELECT 1 AS x FROM share_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
                                (token_hash(url.rsplit("/", 1)[1]), int(time.time()) + 1800)):
            return {"url": url, "public": True, "at": at}
        if not self.allowed(ctx["sender"]["id"]):
            return None
        try:
            link = self.link(ctx["name"], kind, label=label)
        except ConfigLimit:
            self.refund(ctx["sender"]["id"])
            raise
        if not link["public"]:
            self.refund(ctx["sender"]["id"])
            return link
        with self._lock:
            self._prune(self._made, time.monotonic() - 3600, lambda entry: entry[1])
            self._made[key] = (link["url"], time.monotonic())
        return link

    def limit_view(self, ctx: dict, info: dict, platform: str) -> tuple:
        """All places for relay profiles and Xray keys are taken: the way out is to free one."""
        data = self.configs(ctx["name"])
        other = ("Подключить через OpenVPN", f"st:{platform}:openvpn")
        if not data["limit"]:
            return ("Apple Relay и Xray вам не выданы. Подключитесь через OpenVPN или попросите администратора.",
                    [[other], [HOME]], "connect")
        lines = [f"Все места заняты: {data['used']} из {data['limit']}", "",
                 "Каждое устройство с Apple Relay или Xray занимает одно место. Чтобы добавить новое "
                 "устройство, удалите то, которым больше не пользуетесь."]
        buttons = []
        idle = sorted((i for i in data["items"] if not i.get("online")), key=lambda i: i.get("last_seen") or i["since"])
        if idle:
            lines += ["", self.device_line(idle[0])]
            buttons.append([(f"Удалить «{self.device_name(idle[0])}»", f"ask:{idle[0]['kind']}:{idle[0]['key']}", "danger")])
        buttons += [[("Попросить ещё место", "more")], [other], [HOME]]
        now = time.monotonic()
        with self._lock:
            self._prune(self._full, now - 86400)
            told = now - self._full.get(ctx["name"], -86400) < 86400
            self._full[ctx["name"]] = now if not told else self._full[ctx["name"]]
        if not told:
            self.notify_manager(ctx["name"], f"У {ctx['name']} заняты все места для устройств: {data['used']} из {data['limit']}.",
                                [[("Открыть карточку", "nu:" + self.key(ctx["name"]))]])
        return "\n".join(lines), buttons, "connect"

    def press_step(self, ctx: dict, verb: str, rest: str) -> str | None:
        """pf:<platform> (the way to use first), st:<platform>:<kind> (this way), st:<platform>:<kind>:3 (the
        check). Menus sent before 5.11 also have alt:<platform> and the steps 1 and 2: the same screen."""
        platform, kind, step = (rest.split(":") + ["", ""])[:3]
        if platform not in PLATFORMS and (verb != "st" or platform != "-"):
            return "Кнопка устарела"
        info = self.info(ctx["name"])
        if not usable(info):
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ приостановлен" if info["valid"] else "Доступ закончился"
        if verb != "st":
            kind = self.methods(info, platform)[0]
            if kind == "xray" and info["used"] >= info["limit"]:
                kind = "openvpn"            # needs no place
        if kind not in KINDS:
            return "Кнопка устарела"
        if step != "3" or not self.offered(info, kind):
            self.render(ctx, *self.setup_view(ctx, info, platform, kind))
            return None if self.offered(info, kind) else "Этот способ сейчас не работает"
        online = (info.get("online") or {}).get(kind)
        if online:
            self.render(ctx, *self.home_view(ctx, info, f"Подключено. {KINDS[kind]} в сети: {online}."))
            return "Подключение есть"
        # The screen with the link stays: the answer is a note over it.
        if online is None:
            return "Проверить сейчас нельзя: сервер Xray не отвечает. Попробуйте через несколько минут."
        return "Подключения пока не видно. Включите VPN, откройте любой сайт и через полминуты нажмите ещё раз."

    def press_qr(self, ctx: dict, kind: str) -> str:
        """The QR code of the link on the screen, as a photo of its own: it goes after 10 minutes."""
        with self._lock:
            url, at = self._links.get(ctx["chat"], (None, 0))
        if kind == "xray":              # this link does not expire
            info = self.info(ctx["name"])
            url, at = (self.xray_link(ctx["name"])["url"], time.monotonic()) if usable(info) and info["xray"] else (None, 0)
        if not url or time.monotonic() - at > 3600:
            return "Ссылка устарела: получите новую"
        buffer = io.BytesIO()
        segno.make(url, error="m").save(buffer, kind="png", scale=8, border=2)
        sent = self.call("sendPhoto", chat_id=ctx["chat"], protect_content=True, files={"photo": ("qr.png", buffer.getvalue())},
                         caption="Отсканируйте QR-код камерой устройства, на котором будет VPN. "
                                 "Бот удалит это сообщение через 10 минут.")
        self.delete_later(ctx["chat"], sent["message_id"])
        return "QR-код отправлен"

    def find_item(self, name: str, kind: str, key: str) -> dict | None:
        return next((i for i in self.configs(name)["items"] if i["kind"] == kind and i["key"] == key), None)

    def device_view(self, ctx: dict, info: dict, kind: str, key: str, note: str = "") -> tuple:
        head = [note, ""] if note else []
        item = self.find_item(ctx["name"], kind, key)
        if item is None:
            return self.home_view(ctx, info, "Этого устройства уже нет.")
        since = day(item["since"])
        lines = head + [self.device_name(item), "", f"Тип: {KINDS[kind]}",
                        f"Скачан: {since}, не установлен" if item["state"] == "waiting" else
                        ("Установлен: " if kind == "relay" else "Добавлен: ") + since]
        if item.get("online"):
            lines.append("В сети")
        elif item.get("last_seen"):
            lines.append("Последнее подключение: " + ago(item["last_seen"]))
        buttons = ([[("Переименовать", f"rn:{kind}:{key}"), ("Перевыпустить", f"re:{kind}:{key}")]] if self.rename else
                   [[("Перевыпустить", f"re:{kind}:{key}")]])
        buttons += [[("Удалить", f"ask:{kind}:{key}", "danger"), BACK]]
        return "\n".join(lines), buttons, "device"

    def press_device(self, ctx: dict, verb: str, rest: str) -> str | None:
        """dv:<kind>:<key> (the card), rn:<kind>:<key> (asks for a name), re:<kind>:<key>[:y] (reissue)."""
        kind, _, key = rest.partition(":")
        key, _, sure = key.partition(":")
        info = self.info(ctx["name"])
        if kind == "openvpn":      # its card, in menus sent before 5.11
            self.render(ctx, *self.home_view(ctx, info))
            return None
        if kind not in ("relay", "xray"):
            return "Кнопка устарела"
        if not usable(info):
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ приостановлен" if info["valid"] else "Доступ закончился"
        item = self.find_item(ctx["name"], kind, key)
        if verb == "dv" or item is None:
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
            self.render(ctx, f"Перевыпустить «{self.device_name(item)}»? Старый {WHAT[kind]} сразу перестанет работать. "
                             "Бот даст ссылку на новый для этого же устройства."
                        + (f"\n\nСразу после этого удалите старый профиль на устройстве: {REMOVE_PROFILE}. "
                           "Пока он установлен, ссылка может не открыться." if kind == "relay" else
                           "\n\nНовая ссылка работает в приложениях Happ, INCY и v2RayTun. Если у вас другое приложение, сначала "
                           "установите одно из них или попросите ключ у администратора. Название устройства даст приложение."),
                        [[("Да, перевыпустить", f"re:{kind}:{key}:y", "danger"), ("Нет", f"dv:{kind}:{key}")]], "device")
            return "Подтвердите"
        if not self.allowed(ctx["sender"]["id"]):
            return TOO_MANY
        if not self.remove(ctx["name"], kind, key):
            self.refund(ctx["sender"]["id"])
            self.render(ctx, *self.home_view(ctx, info, "Этого устройства уже нет."))
            return "Уже удалено"
        self.db.add_event("config_removed_by_client", ctx["name"], "telegram", f"{kind} {item['id']} (reissued)")
        info = self.info(ctx["name"])
        self.render(ctx, *self.setup_view(ctx, info, "-", kind, f"{self.device_name(item)} · новый {WHAT[kind]}", item.get("label")))
        return "Старый удалён"

    def rename_input(self, ctx: dict, ask: dict, text: str) -> tuple:
        with self._lock:
            self._asks.pop(ctx["chat"], None)
        info = self.info(ctx["name"])
        label = " ".join(text.split())[:32]
        if not label:
            return self.device_view(ctx, info, ask["kind"], ask["key"])
        if not self.rename(ctx["name"], ask["kind"], ask["key"], label):
            return self.home_view(ctx, info, "Этого устройства уже нет.")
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
            self.render(ctx, *self.home_view(ctx, info))
            return "Ничего не удалено"
        kind, _, key = rest.partition(":")
        if not usable(info):
            self.render(ctx, *self.home_view(ctx, info))
            return "Доступ приостановлен" if info["valid"] else "Доступ закончился"
        item = self.find_item(name, kind, key)
        if item is None:        # removed already (a second press, an old message): show what is left
            self.render(ctx, *self.home_view(ctx, info))
            return "Уже удалено"
        if verb == "ask":
            self.render(ctx, f"Удалить «{self.device_name(item)}» ({KINDS[kind]})? На этом устройстве VPN перестанет работать."
                        + (f"\n\nПотом удалите профиль и на самом устройстве: {REMOVE_PROFILE}. "
                           "С ним сайты могут не открываться." if kind == "relay" else ""),
                        [[("Да, удалить", f"rm:{kind}:{key}", "danger"), ("Нет", "keep")]], "device")
            return "Подтвердите удаление"
        if not self.allowed(sender["id"]):
            return TOO_MANY
        if not self.remove(name, kind, key):
            self.refund(sender["id"])
            self.render(ctx, *self.home_view(ctx, info))
            return "Уже удалено"
        self.db.add_event("config_removed_by_client", name, "telegram", f"{kind} {item['id']}")
        self.render(ctx, *self.home_view(ctx, self.info(name), "Удалено. Можно подключить другое устройство."))
        return "Удалено"

    def help_view(self, ctx: dict, info: dict) -> tuple:
        return ("Помощь\n\nЧто случилось?",
                [[("Не подключается", "hp:conn")], [("Не открывается сайт или приложение", "hp:site")],
                 [("Медленно", "hp:slow"), ("Как всё устроено", "hp:about")], [("Написать админу", "msg"), BACK]], "help")

    def help_topic(self, info: dict, topic: str) -> tuple:
        if topic == "about":
            lines = ["Как всё устроено", "",
                     "«+ Подключить устройство»: выберите, на чём будет VPN. Бот даст приложение и ссылку на одном экране.", ""]
            lines += [f"{KINDS[kind]}: {ABOUT[kind]}" for kind in self.methods(info, "-")] + [""]
            if self.has_configs(info) and info["limit"]:
                lines.append(f"Apple Relay и Xray: каждое устройство занимает одно место, всего их у вас до "
                             f"{info['limit']}. Ненужное удаляйте сами: нажмите на него в главном меню.")
            elif self.has_configs(info):
                lines.append("Apple Relay и Xray вам не выданы.")
            lines += ["", "Если доступ закончился или ничего не помогает, напишите администратору."]
            text = "\n".join(lines)
        else:
            text = HELP[topic]
        return text, [[("+ Подключить устройство", "connect")], [("Назад", "help"), HOME]], "help"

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
            how = ("Задайте имя пользователя в настройках Telegram: Мой профиль → Имя пользователя. "
                   "Отправьте это имя администратору. Когда он вас добавит, нажмите /start.")
        self.send(chat, f"{note}У вас пока нет доступа. {how}\n\nВаш Telegram ID: {sender['id']}")
        if sender["id"] != self.admin_chat:
            who = self.display(sender) or "без имени"
            account = "@" + sender["username"] if sender.get("username") else "аккаунт без имени пользователя"
            add = [[("Добавить", "add:" + sender["username"].lower())]] if sender.get("username") and self.admin else None
            self.notify_admin(f"Запрос доступа: {account} ({who}, ID {sender['id']})."
                              + ("" if add else
                                 "\nЧтобы дать доступ, впишите имя пользователя на странице клиента, раздел «Telegram»."), add)
