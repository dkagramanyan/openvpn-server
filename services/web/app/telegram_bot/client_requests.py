"""Requests from clients to the admin who added them."""
from __future__ import annotations

import time

from .api import ApiError, Refused
from .texts import ALL, HOME, TOO_MANY, log


class ClientRequests:
    """Requests from clients to the admin who added them. A part of Bot."""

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
