"""What a client sees: its devices, links and setup steps."""
from __future__ import annotations

import io
import time

import segno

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
    LINK_STEPS,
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
        if action == "devices":
            return self.devices_view(ctx, info)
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
                  "Доступ: " + ("гостевой" if info["guest"] else "полный"),
                  "Действует до: " + (day(info["expires_at"]) if info["expires_at"] else "неизвестно")]
        buttons = admin_row + [[("Мои устройства", "devices"), ("+ Устройство", "connect")],
                               [("Помощь", "help")]]
        return "\n".join(lines), buttons, "home"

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

    def alt_view(self, info: dict, platform: str) -> tuple:
        lines = [f"{PLATFORMS.get(platform, 'Устройство')} · способы подключения", ""]
        kinds = self.methods(info, platform)
        lines += [f"{KINDS[kind]}: {ABOUT[kind]}" for kind in kinds]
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
                text = f"{title}\n\nУстановите бесплатное приложение {app[0]}.\nЕсли оно уже есть, нажмите «Дальше»."
                buttons = [[{"text": app[1], "url": app[2]}]]
            else:
                text = (f"{title}\n\nНужен клиент OpenVPN. На компьютере: пакет openvpn или NetworkManager. На роутере: "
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
        other = ("Другой способ", f"alt:{platform}" if platform in PLATFORMS else "connect")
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
            result = f"Подключено. {KINDS[kind]} в сети: {online}."
        else:
            result = ("Подключения пока нет. Включите VPN в приложении и откройте любой сайт. "
                      "Через полминуты нажмите «Проверить ещё раз».")
        lines = [title, "", result]
        if kind != "openvpn" and self.has_configs(info):
            lines.append(f"\nУстройств Apple Relay и Xray: {info['used']} из {info['limit']}.")
        buttons = [[("Проверить ещё раз", f"st:{platform}:{kind}:3")], [("Добавить ещё устройство", "connect")],
                   [("Не получается", "hp:conn"), ("Главное меню", "home")]]
        return "\n".join(lines), buttons, "check"

    def press_step(self, ctx: dict, verb: str, rest: str) -> str | None:
        """pf:<platform>, alt:<platform>, st:<platform>:<kind>:<step>."""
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
                         caption="Отсканируйте QR-код камерой устройства, на котором будет VPN. "
                                 "Бот удалит это сообщение через 10 минут.")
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
                          "Каждое устройство с Apple Relay или Xray занимает одно место."]
        return "\n".join(lines), buttons + [[("+ Устройство", "connect")], [BACK]], "devices"

    def find_item(self, name: str, kind: str, key: str) -> dict | None:
        return next((i for i in self.configs(name)["items"] if i["kind"] == kind and i["key"] == key), None)

    def device_view(self, ctx: dict, info: dict, kind: str, key: str, note: str = "") -> tuple:
        head = [note, ""] if note else []
        if kind == "openvpn":
            n = (info.get("online") or {}).get("openvpn") or 0
            return "\n".join(head + ["OpenVPN", "", "Один профиль работает на всех ваших устройствах.",
                                     f"В сети сейчас: {n}.", "",
                                     "Если профиль потерялся или нужен на новом устройстве, получите его снова."]), \
                [[("Получить профиль", "st:-:openvpn:2")], [("Назад", "devices")]], "devices"
        item = self.find_item(ctx["name"], kind, key)
        if item is None:
            return self.devices_view(ctx, info, "Этого устройства уже нет.")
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
            self.render(ctx, f"Перевыпустить «{self.device_name(item)}»? Старый {WHAT[kind]} сразу перестанет работать. "
                             "Бот даст ссылку на новый для этого же устройства."
                        + (f"\n\nСразу после этого удалите старый профиль на устройстве: {REMOVE_PROFILE}. "
                           "Пока он установлен, ссылка может не открыться." if kind == "relay" else
                           "\n\nНовая ссылка работает в приложениях Happ, INCY и v2RayTun. Если у вас другое приложение, сначала "
                           "установите одно из них или попросите ключ у администратора. Название устройства даст приложение."),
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
            self.render(ctx, f"Удалить «{self.device_name(item)}» ({KINDS[kind]})? На этом устройстве VPN перестанет работать."
                        + (f"\n\nПотом удалите профиль и на самом устройстве: {REMOVE_PROFILE}. "
                           "С ним сайты могут не открываться." if kind == "relay" else ""),
                        [[("Да, удалить", f"rm:{kind}:{key}", "danger"), ("Нет", "keep")]], "devices")
            return "Подтвердите удаление"
        if not self.allowed(sender["id"]):
            return TOO_MANY
        if not self.remove(name, kind, key):
            self.refund(sender["id"])
            self.render(ctx, *self.devices_view(ctx, info))
            return "Уже удалено"
        self.db.add_event("config_removed_by_client", name, "telegram", f"{kind} {item['id']}")
        self.render(ctx, *self.devices_view(ctx, self.info(name), "Удалено. Можно подключить другое устройство."))
        return "Удалено"

    def help_view(self, ctx: dict, info: dict) -> tuple:
        return ("Помощь\n\nЧто случилось?",
                [[("Не подключается", "hp:conn")], [("Не открывается сайт или приложение", "hp:site")],
                 [("Медленно", "hp:slow"), ("Как всё устроено", "hp:about")], [("Написать админу", "msg"), BACK]], "help")

    def help_topic(self, info: dict, topic: str) -> tuple:
        if topic == "about":
            lines = ["Как всё устроено", "",
                     "«+ Устройство»: выберите, на чём будет VPN. Бот проведёт по шагам: приложение, ссылка, проверка.",
                     "OpenVPN: один профиль работает на всех ваших устройствах."]
            if self.has_configs(info) and info["limit"]:
                lines.append(f"Apple Relay и Xray: каждое устройство занимает одно место, всего их у вас до "
                             f"{info['limit']}. Ненужные удаляйте сами в «Мои устройства».")
            elif self.has_configs(info):
                lines.append("Apple Relay и Xray вам не выданы.")
            lines += ["", "Если доступ закончился или ничего не помогает, напишите администратору."]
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
