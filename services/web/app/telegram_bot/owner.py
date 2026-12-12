"""The owner: server, alerts, bot admins, broadcast."""
from __future__ import annotations

import json
import secrets
import time

from .api import ApiError, Refused
from .texts import (
    BROADCAST_PAUSE,
    CONFIRM_TTL,
    HOLD,
    HOME,
    KINDS,
    QUOTAS,
    STATE,
    TARGETS,
    WIZARD_TTL,
    clock,
    day,
    log,
    size,
)


class OwnerScreens:
    """The owner: server, alerts, bot admins, broadcast. A part of Bot."""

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
            self.render(ctx, "Перезапустить OpenVPN?\n\nВсе подключения OpenVPN оборвутся. Устройства подключатся снова сами "
                             "через несколько секунд. Apple Relay и Xray продолжат работать." if what == "openvpn" else
                             "Перезапустить Xray?\n\nКлючи Xray отключатся на несколько секунд и подключатся снова сами. "
                             "OpenVPN и Apple Relay продолжат работать.",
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
        self.render(ctx, *self.server_view(ctx, "OpenVPN перезапускается. Устройства подключатся снова сами." if what == "openvpn"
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
                    # 5.2: the alert itself becomes the all-clear (one message per outage); a new one if it is gone
                    text = f"{KINDS[part]} не работал с {clock(state['since'])} до {clock(now)}, снова работает."
                    if not (isinstance(state["told"], int) and not isinstance(state["told"], bool)
                            and self.edit(self.admin_chat, state["told"], text)):
                        self.alert(text)
                saved[part] = {}
                continue
            since, told = state.get("since") or now, state.get("told", False)
            if not told and now - since >= HOLD and not self.muted_until():
                told = self.alert(f"{KINDS[part]} не работает с {clock(since)}.", [[("Сервер", "srv:a"), ("Тихо 1 ч", "mute")]])
            saved[part] = {"since": since, "told": told}
        self.db.set_setting("telegram_health", json.dumps({**saved, "at": now}))

    def alert(self, text: str, buttons: list[list] | None = None) -> int | bool:
        """The message's id when sent (True when Telegram did not say it), False when not."""
        try:
            sent = self.send(self.admin_chat, text, buttons)
            return (sent or {}).get("message_id") or True
        except ApiError as exc:
            log.warning("Telegram: an alert was not sent: %s", exc)
            return False

    @staticmethod
    def admin_name(a: dict) -> str:
        return "@" + a["username"] if a.get("username") else f"ID {a['telegram_id']}"

    def admins_view(self, ctx: dict, note: str = "") -> tuple:
        admins = self.admin.admins()
        lines = ([note, ""] if note else []) + [f"Админы · {len(admins)}", "",
                                                "Админы добавляют пользователей в боте и управляют теми, кого добавили. "
                                                "Число: их пользователи и лимит. ○ ещё не писал боту."]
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
            self.render(ctx, "Новый админ\n\nПришлите имя админа в Telegram, например @ivan_petrov, или его числовой Telegram ID. "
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
                self.render(ctx, *self.admin_card(ctx, admin_id, "Лимит: " + ("нет." if value is None else f"{value}.")))
                return None
            a = next((a for a in self.admin.admins() if a["id"] == admin_id), None)
            if arg == "rm" and a is not None:
                self.render(ctx, f"Убрать {self.admin_name(a)} из админов?\n\nЕго пользователи перейдут к вам.",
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
        lines = ([note, ""] if note else []) + ["Рассылка", "", "Кому отправить? Сообщение получат пользователи с привязанным "
                                                "Telegram и действующим доступом."]
        if self._broadcasting:
            lines.append("\nСейчас идёт другая рассылка. Дождитесь её итога.")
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
            self.render(ctx, f"Рассылка началась, получателей: {len(draft['chats'])}. Когда она закончится, бот пришлёт итог.",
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
