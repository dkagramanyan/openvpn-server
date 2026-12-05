"""Bot admins: add a user, step by step."""
from __future__ import annotations

import time

from .api import AddRefused
from .texts import ADD_REFUSED, ALL, DAYS, START_DAYS, WIZARD_TTL, normalize


class AddUser:
    """Bot admins: add a user, step by step. A part of Bot."""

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
