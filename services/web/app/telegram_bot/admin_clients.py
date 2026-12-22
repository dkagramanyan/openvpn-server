"""Bot admins: the clients they added."""
from __future__ import annotations

import hashlib
import time

from ..configs import ConfigLimit
from .api import Refused
from .texts import (
    ALL,
    DAYS,
    FILTERS,
    HOME,
    KINDS,
    LINK_STEPS,
    MUTE,
    ONCE,
    OWNER_VERBS,
    PAGE,
    START_DAYS,
    SUSPENDED,
    clock,
    day,
    usable,
)


class AdminClients:
    """Bot admins: the clients they added. A part of Bot."""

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
        state = {"valid": "Действует до: " + (day(c["expires_at"]) if c["expires_at"] else "?"),
                 "expired": "Истёк " + (day(c["expires_at"]) if c["expires_at"] else ""), "revoked": "Отозван"}.get(c["state"], c["state"])
        telegram = ("@" + c["telegram"] + (", привязан" if c["telegram_linked"] else ", ещё не писал боту")) if c["telegram"] else \
            ("привязан по ссылке" if c["telegram_linked"] else "не указан")
        lines = ([note, ""] if note else []) + [
            name + (" · приостановлен" if c.get("suspended") else ""), "",
            "Доступ: " + ("гостевой" if c["guest"] else "полный"), state,
            "Telegram: " + telegram]
        if c.get("created_at"):
            lines.append("Добавлен " + day(c["created_at"]) + (f", добавил {c['added_by']}" if c.get("added_by") and ctx["scope"] is ALL else ""))
        lines += [f"Подключения Apple Relay и Xray: {c['used']} из {c['limit']}",
                  "В сети: " + self.online_text(c["online"])]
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
                    self.render(ctx, *self.user_view(ctx, name, "Доступ уже продлён, но старый сертификат ещё действует. "
                                                                 "Следующее продление делайте в веб-интерфейсе."))
                    return None
                # The new certificate runs from today: only periods that end later than now are offered.
                longer = [(days, label) for days, label in DAYS if self.extends(card, days)]
                if not longer:
                    self.render(ctx, *self.user_view(ctx, name, f"Доступ уже действует дольше года: до {day(card['expires_at'])}."))
                    return None
                self.render(ctx, f"Продлить доступ {name}?\n\nСейчас доступ действует до {day(card['expires_at']) if card['expires_at'] else '?'}. "
                            "Новый срок считается от сегодняшнего дня. Сервер выпустит новый сертификат. Apple Relay и Xray продолжат "
                            "работать. Профиль OpenVPN пользователю нужно получить заново, бот ему напомнит.",
                            [[(label, f"ux:{key}:{days}") for days, label in longer], [("Назад", "u:" + key)]], "user")
                return None
            if verb == "ux":
                days = int(arg) if arg.isdigit() else 0
                if days not in {d for d, _ in DAYS} or not self.extends(self.admin.card(name), days):
                    return "Кнопка устарела"
                expires = self.admin.renew(name, days, actor)
                self.notify_client(name, f"Доступ продлён до {day(expires)}. Получите новый профиль OpenVPN: "
                                         "/start → «OpenVPN». Apple Relay и Xray работают как раньше.")
                self.render(ctx, *self.user_view(ctx, name, "Продлено."))
                return "Продлено"
            if verb == "ug":
                guest = not self.admin.card(name)["guest"]
                done = self.admin.access(name, guest, actor)
                self.render(ctx, *self.user_view(ctx, name, ("Теперь гость." if guest else "Теперь полный доступ.") + (
                    "" if done else " Сервер Xray не ответил: в Xray доступ сменится в течение часа.")))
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
                self.render(ctx, *self.user_view(ctx, name, "Приглашение ниже, отдельным сообщением."))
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
                self.render(ctx, f"Отправить ссылки {name} на почту\n\nПришлите адрес почты. На него придут одноразовые ссылки "
                                 "на каждый способ подключения. Ссылки работают 3 дня. Если человек ещё не писал боту, "
                                 "в письме будет и приглашение в бота.",
                            [[("Отмена", "u:" + key)]], "ask")
                return None
            if verb == "ur" and arg != "yes":
                online = sum((self.admin.card(name)["online"] or {}).get(k) or 0 for k in KINDS)
                self.render(ctx, f"Отозвать доступ {name}? Все устройства отключатся" + (f" (сейчас в сети: {online})" if online else "")
                            + ". OpenVPN, Apple Relay и Xray перестанут работать, ключи будут удалены. Отменить это нельзя: "
                              "вернуть доступ можно, только если добавить пользователя заново. Чтобы закрыть доступ на время, "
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
            self.notify_client(name, "Доступ снова работает. Устройства подключатся сами, настраивать ничего не нужно.")
            self.render(ctx, *self.user_view(ctx, name, "Доступ возобновлён."))
            return "Возобновлено"
        if arg != "y":
            online = sum((card["online"] or {}).get(k) or 0 for k in KINDS)
            self.render(ctx, f"Приостановить доступ {name}?\n\nВсе устройства OpenVPN, Apple Relay и Xray сразу отключатся"
                        + (f" (сейчас в сети: {online})" if online else "")
                        + ". Профили и ключи сохранятся. Вернуть доступ можно одной кнопкой.",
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
                    ([] if items else ["Устройств Apple Relay и Xray нет."]) + ["", "OpenVPN: один профиль на все устройства. Удалить его нельзя."]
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
            self.render(ctx, f"Выдать ключ за {name}\n\nБот пришлёт вам одноразовую ссылку отдельным сообщением. Перешлите её "
                             "человеку. Это для тех, кто сам не пользуется ботом.",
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
        self.render(ctx, *self.user_view(ctx, name, "Ссылка ниже, отдельным сообщением."))
        return None
