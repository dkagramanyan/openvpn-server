"""One screen per chat, bot admins, requests, the owner (2.14-2.17)."""
import json
import time

from app import pki
from app.core import db

from .env import TMP, FakeTelegram, H, data_of, issue, labels, press, tg


# -- 2.14: one screen per chat, bot admins, devices ---------------------------------------------
def test_bot_keeps_one_menu_message_per_chat(client, telegram, monkeypatch):
    from app import telegram_bot
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    bot.handle(tg("/start"))
    first = len(api.sent)
    # A press edits the menu; Back brings the main menu into the same message.
    bot.handle_button(press("help"))
    assert api.edits[-1]["message_id"] == first and "Помощь" in api.edits[-1]["text"] and len(api.sent) == first
    bot.handle_button(press("home"))
    assert api.edits[-1]["text"].startswith("alice\n") and api.notes[-1] is None
    # A button of any other message (a list of 2.13, sent without protection) gets a new, protected
    # menu, and that message goes: a link never shows in a message that can be forwarded.
    bot.handle_button(press("devices", message_id=5))
    assert api.screen is api.sent[-1] and api.sent[-1]["protect_content"] is True and api.sent[-1]["text"].startswith("Мои устройства")
    assert (1001, 5) in api.deleted and (1001, first) in api.deleted
    # A typed command sends the menu anew (it stays at the bottom) and the old one goes.
    menu = len(api.sent)
    bot.handle({**tg("/devices"), "message_id": 90})
    assert api.screen["text"].startswith("Мои устройства") and (1001, menu) in api.deleted and (1001, 90) in api.deleted
    # Telegram lets a bot delete only messages of the last 48 hours: an older menu loses its buttons.
    def old_menu(method, http_timeout=15, **params):
        if method == "deleteMessage":
            raise telegram_bot.ApiError("deleteMessage: Bad Request: message can't be deleted")
        return FakeTelegram.call(api, method, http_timeout, **params)
    monkeypatch.setattr(api, "call", old_menu)
    shown = len(api.sent)
    bot.handle(tg("/start"))
    assert ("editMessageReplyMarkup", {"chat_id": 1001, "message_id": shown, "reply_markup": {"inline_keyboard": []}}) in api.log
    assert db.one("SELECT message_id FROM telegram_screens WHERE chat_id = 1001")["message_id"] == len(api.sent)


def test_bot_admins_add_users_with_rights_and_manage_only_their_own(client, telegram, monkeypatch):
    from app import core, pki, relay, telegram_bot
    bot, api = telegram
    bot.admin_chat = 4242
    made, index = {}, (TMP / "pki" / "index.txt").read_text()
    def create(name, days, passphrase, static_ip):      # easy-rsa is not here: a test certificate instead
        made.update(name=name, days=days)
        issue(TMP / "pki", name, "client", "20260101000000Z", "20360101000000Z")
    monkeypatch.setattr(pki, "create_client", create)
    monkeypatch.setattr(pki, "set_static_ip", lambda *args, **kwargs: None)
    real_guest = pki.set_guest
    monkeypatch.setattr(pki, "set_guest", lambda name, guest: (made.update(guest=guest) if name == "newbie_tg" else None, real_guest(name, guest)))
    monkeypatch.setattr(core.mgmt, "kill", lambda name: "SUCCESS")
    boss = lambda: {"id": 3003, "username": "Boss_TG", "first_name": "Boss"}
    def tap(data, sender=None):
        who = sender or boss()
        bot.handle_button(press(data, who["id"], who.get("username")) | {"from": who})
        return next(iter([p for m, p in api.log if m in ("sendMessage", "editMessageText")][-1:]), None) and api.screen
    # Settings: admins by username (bound on the first message) or by ID; no doubles, no junk.
    assert client.post("/api/telegram/admins", json={"account": "@boss_tg"}, headers=H).status_code == 200
    assert client.post("/api/telegram/admins", json={"account": "@Boss_TG"}, headers=H).status_code == 409
    assert client.post("/api/telegram/admins", json={"account": "not valid!"}, headers=H).status_code == 400
    r = client.post("/api/telegram/admins", json={"account": "7007"}, headers=H).json()["admins"]
    other = next(a["id"] for a in r if a["telegram_id"] == 7007)
    try:
        tap("users", {"id": 8008, "username": "nobody_tg"})
        assert api.notes[-1] == "У вас нет доступа"
        bot.handle(tg("/start", sender=3003, username="Boss_TG"))
        assert "Ваши пользователи: 0 · в сети: 0" in api.screen["text"] and labels(api.screen) == ["Мои пользователи", "+ Пользователь"]
        assert client.get("/api/telegram/admins").json()["admins"][0]["telegram_id"] == 3003
        # Add: the username (and a client name), then the rights, then "Создать".
        tap("add")
        assert "По имени в Telegram: пришлите его" in api.screen["text"]
        bot.handle({**tg("@Newbie_TG", sender=3003, username="Boss_TG"), "message_id": 91})
        assert (3003, 91) in api.deleted and "Telegram: @newbie_tg" in api.screen["text"] and "Имя клиента: newbie_tg" in api.screen["text"]
        tap("wa:g:1")
        tap("wa:d:30")
        screen = tap("wa:l:+")
        assert "гостевой" in screen["text"] and "Срок: 30 дн." in screen["text"] and "[Гость]" in labels(screen) and "[30 дн.]" in labels(screen)
        assert "Подключений Apple Relay и Xray: 3" in screen["text"]
        tap("wa:ok")
        row = db.one("SELECT telegram, added_by, config_limit FROM clients WHERE name = 'newbie_tg'")
        assert made == {"name": "newbie_tg", "days": 30, "guest": True} and row == {"telegram": "newbie_tg", "added_by": 3003, "config_limit": 3}
        invite = next(m for m in reversed(api.sent) if "Приглашение для newbie_tg" in m["text"])
        assert "protect_content" not in invite and "https://t.me/access_bot?start=" in invite["text"]
        assert "Пользователь добавлен" in api.screen["text"] and "Добавлен " in api.screen["text"] and "добавил" not in api.screen["text"]
        owner = {"id": 4242, "username": "the_admin"}           # the owner sees which admin added them
        assert ", добавил @boss_tg" in tap("u:" + telegram_bot.Bot.key("newbie_tg"), owner)["text"]
        # Their list holds what they added; the owner's list holds everyone.
        screen = tap("users")
        assert labels(screen)[:-4] == ["○ newbie_tg · 0/3"]          # a mark, the name, places used of the limit
        bot.handle(tg("/users", sender=4242, username="the_admin"))
        assert {"alice", "newbie_tg"} <= {label.split(" · ")[0][2:] for label in labels(api.screen)}
        # Managing: number of configs, access, extend, revoke - through the web UI's own code.
        db.execute("INSERT INTO clients (name, created_at, added_by) VALUES ('alice', 1, 3003) "
                   "ON CONFLICT (name) DO UPDATE SET added_by = excluded.added_by")
        key = telegram_bot.Bot.key("alice")
        assert "alice" in tap("u:" + key)["text"]
        assert "Подключения Apple Relay и Xray: 0 из 3" in tap(f"ul:{key}:+")["text"]
        assert "Теперь гость" in tap("ug:" + key)["text"] and (TMP / "guests" / "alice").exists()
        assert "Теперь полный доступ" in tap("ug:" + key)["text"]
        renewed = []
        monkeypatch.setattr(pki, "renew_client", lambda name, days=None: renewed.append((name, days)))
        monkeypatch.setattr(relay, "renewed", lambda db, name, serial: None)
        # A renewal runs from today: it never shortens the access (alice's runs to 2036).
        assert "дольше года" in tap("ux:" + key)["text"] and tap(f"ux:{key}:90") and api.notes[-1] == "Кнопка устарела" and renewed == []
        card = bot.admin.card
        monkeypatch.setattr(bot.admin, "card", lambda name: {**card(name), "expires_at": int(time.time()) + 10 * 86400})
        assert labels(tap("ux:" + key))[:3] == ["30 дн.", "90 дн.", "1 год"]
        assert "Продлено" in tap(f"ux:{key}:90")["text"] and renewed == [("alice", 90)]
        revoked = []
        monkeypatch.setattr(pki, "revoke_client", lambda name, reason=None: revoked.append((name, reason)))
        assert "Отозвать доступ alice?" in tap(f"ur:{key}")["text"] and revoked == []
        tap(f"ur:{key}:yes")
        assert revoked == [("alice", "Telegram")]
        events = client.get("/api/events").json()["events"]
        assert any(e["kind"] == "client_renewed" and e["actor"] == "telegram:@Boss_TG" for e in events)
        # Another bot admin sees none of it.
        assert tap("u:" + key, {"id": 7007, "username": "x_admin"})["text"].startswith("Этого пользователя нет") and revoked == [("alice", "Telegram")]
        # The admin's other buttons are refused to a client.
        tap("users", {"id": 1001, "username": "alice_tg"})
        assert api.notes[-1] in ("У вас нет доступа", "Это только для администраторов")
    finally:
        db.execute("UPDATE clients SET added_by = NULL, config_limit = NULL WHERE name = 'alice'")
        (TMP / "guests" / "alice").unlink(missing_ok=True)
        db.execute("DELETE FROM clients WHERE name = 'newbie_tg'")
        db.execute("DELETE FROM telegram_admins")
        (TMP / "pki" / "index.txt").write_text(index)
        for path in ("issued/newbie_tg.crt", "private/newbie_tg.key", "reqs/newbie_tg.req"):
            (TMP / "pki" / path).unlink(missing_ok=True)
        real_guest("newbie_tg", False)
    assert client.delete(f"/api/telegram/admins/{other}", headers=H).status_code == 404


def test_bot_admin_answers_requests_suspends_and_manages_devices(client, panel, telegram, monkeypatch):
    """2.16: a client asks the admin who added them; that admin answers, suspends, removes and issues."""
    from app import core, pki, telegram_bot, xray
    bot, api = telegram
    bot.admin_chat = 4242
    monkeypatch.setattr(core.mgmt, "kill", lambda name: "SUCCESS")
    monkeypatch.setattr(xray, "ensure_rule", lambda tag: False)
    boss, other = {"id": 3003, "username": "Boss_TG", "first_name": "Boss"}, {"id": 7007, "username": "x_admin"}
    def tap(data, who=boss, message_id=None):
        bot.handle_button(press(data, who["id"], who.get("username"), message_id=message_id) | {"from": who})
        return api.screen
    to = lambda chat, text: [m for m in api.sent if m["chat_id"] == chat and text in m["text"]]
    index = (TMP / "pki" / "index.txt").read_text()
    def create(name, days, passphrase, static_ip):
        issue(TMP / "pki", name, "client", "20260101000000Z", "20360101000000Z")
    monkeypatch.setattr(pki, "create_client", create)
    monkeypatch.setattr(pki, "set_static_ip", lambda *args, **kwargs: None)
    client.post("/api/telegram/admins", json={"account": "@boss_tg"}, headers=H)
    client.post("/api/telegram/admins", json={"account": "7007"}, headers=H)
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    db.execute("INSERT INTO clients (name, created_at, added_by) VALUES ('alice', 1, 3003) "
               "ON CONFLICT (name) DO UPDATE SET added_by = excluded.added_by")
    key = telegram_bot.Bot.key("alice")
    try:
        bot.handle(tg("/start", sender=3003, username="Boss_TG"))
        bot.handle(tg("/start"))                                    # alice binds: nobody else is told (5.8)
        assert bot.bound_client(1001) == "alice" and not to(3003, "привязан") and not to(4242, "привязан")
        # Both places are taken: alice asks for one more, once.
        client.post("/api/clients/alice/xray-keys", json={}, headers=H)
        client.post("/api/clients/alice/xray-keys", json={}, headers=H)
        bot.handle_button(press("more"))
        assert "Запрос отправлен администратору" in api.screen["text"]
        notice = to(3003, "Запрос от alice (@Alice_TG): просит ещё одно место")[-1]
        rid, notice_id = data_of(notice, "Разрешить 3").split(":")[1], api.sent.index(notice) + 1
        bot.handle_button(press("more"))
        assert api.notes[-1] == "Запрос уже отправлен"
        bot.handle(tg("/start", sender=3003, username="Boss_TG"))
        assert "Ждут ответа: 1" in api.screen["text"] and "Запросы (1)" in labels(api.screen)
        tap(f"rq:{rid}:y", other)                                   # not this admin's user
        assert api.notes[-1] == "Нет такого запроса"
        tap(f"rq:{rid}:y", message_id=notice_id)                    # from the notice: it stays and says what was done
        assert db.one("SELECT config_limit FROM clients WHERE name = 'alice'")["config_limit"] == 3
        assert api.edits[-1]["message_id"] == notice_id and "одним местом больше, всего 3" in api.edits[-1]["text"]
        assert (3003, notice_id) not in api.deleted and to(1001, "теперь их 3")
        tap(f"rq:{rid}:y", message_id=notice_id)
        assert api.notes[-1] == "На запрос уже ответили"
        # A message to the admin, marked read from the list of requests.
        bot.handle_button(press("help"))
        bot.handle_button(press("msg"))
        bot.handle({**tg("Не открывается YouTube на ноутбуке"), "message_id": 77})
        assert "Сообщение отправлено" in api.screen["text"] and to(3003, "Не открывается YouTube на ноутбуке")
        bot.handle(tg("/start", sender=3003, username="Boss_TG"))
        assert "alice: «Не открывается YouTube на ноутбуке»" in tap("rqs")["text"]
        assert "Отмечено как прочитанное" in tap(data_of(api.screen, "Готово · alice"))["text"] and "Новых нет" in api.screen["text"]
        # Suspend asks first, resume does not; the client hears both.
        assert "Приостановить доступ alice?" in tap("us:" + key)["text"] and not (TMP / "suspended" / "alice").exists()
        screen = tap(f"us:{key}:y")
        assert (TMP / "suspended" / "alice").is_file() and screen["text"].startswith("Доступ приостановлен.\n\nalice · приостановлен")
        assert "Выдать ключ" not in labels(screen) and to(1001, telegram_bot.SUSPENDED)
        assert labels(tap("users:0:sus"))[0] == "⏸ alice · 2/3"
        assert "Доступ возобновлён" in tap("us:" + key)["text"] and not (TMP / "suspended" / "alice").exists()
        assert to(1001, "Доступ снова работает")
        assert not [label for label in labels(tap("users:0:sus")) if "alice" in label]
        # The admin removes one of her devices, then issues a key for her as a link to forward.
        first = tap("ud:" + key)["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
        assert tap(first)["text"].startswith("Удалить «Xray от") and len(panel.clients) == 2
        assert "Устройство удалено" in tap(first + ":y")["text"] and len(panel.clients) == 1
        assert to(1001, "Администратор удалил устройство")
        assert labels(tap("uk:" + key))[:3] == ["OpenVPN", "Apple Relay", "Xray"]
        tap(f"uk:{key}:xray")
        link = to(3003, "Ссылка для alice (Xray)")[-1]
        assert "/p/" in link["text"] and "protect_content" not in link
        # A new device of alice's: the admins are not told (5.2).
        email = xray.keys(db, "alice")[0]["id"]
        db.set_setting("telegram_enrolled", str(int(time.time()) - 100))
        db.execute("UPDATE xray_keys SET created_at = ?, label = 'Pixel' WHERE email = ?", (int(time.time()) - 10, email))
        bot.notice_enrolments()
        assert not [m for m in api.sent if "новое устройство" in m.get("text", "")]
        # A user without a Telegram name: invite link only.
        tap("add")
        bot.handle({**tg("plain_one", sender=3003, username="Boss_TG"), "message_id": 92})
        assert "Telegram: по ссылке-приглашению" in api.screen["text"] and "Имя клиента: plain_one" in api.screen["text"]
        tap("wa:ok")
        assert db.one("SELECT telegram, added_by FROM clients WHERE name = 'plain_one'") == {"telegram": None, "added_by": 3003}
        invite = to(3003, "Приглашение для plain_one")[-1]
        assert "https://t.me/access_bot?start=" in invite["text"] and "Без ссылки" not in invite["text"]
    finally:
        pki.set_suspended("alice", False)
        db.execute("UPDATE clients SET added_by = NULL, config_limit = NULL WHERE name = 'alice'")
        db.execute("DELETE FROM clients WHERE name = 'plain_one'")
        db.execute("DELETE FROM telegram_admins")
        db.execute("DELETE FROM telegram_requests")
        (TMP / "pki" / "index.txt").write_text(index)
        for path in ("issued/plain_one.crt", "private/plain_one.key", "reqs/plain_one.req"):
            (TMP / "pki" / path).unlink(missing_ok=True)


def test_bot_owner_sees_the_server_restarts_once_and_hears_alerts(client, panel, telegram, monkeypatch):
    """2.17: the owner's home and server screen, a restart confirmed once, alerts after a minute down."""
    from app import __version__, bot_service, core
    from app.mgmt import ManagementError
    bot, api = telegram
    bot.admin_chat = 4242
    owner, boss = {"id": 4242, "username": "the_admin", "first_name": "Owner"}, {"id": 3003, "username": "boss_tg"}
    def tap(data, who=owner, message_id=None):
        bot.handle_button(press(data, who["id"], who.get("username"), message_id=message_id) | {"from": who})
        return api.screen
    live = core.collector.snapshot()
    live.update(updated_at=int(time.time()), connected=True, relay_ready=True, clients=[{"cn": "alice", "proto": "udp"}])
    monkeypatch.setattr(core.collector, "snapshot", lambda: live)
    signals = []
    monkeypatch.setattr(core.mgmt, "signal", lambda name: signals.append(name) or "SUCCESS: signal SIGTERM thrown")
    db.execute("DELETE FROM settings WHERE key IN ('telegram_health', 'telegram_mute')")
    db.execute("DELETE FROM telegram_screens")         # message ids of earlier tests' fakes would collide
    db.execute("INSERT INTO telegram_admins (telegram_id, added_at) VALUES (3003, 1)")
    try:
        bot.handle(tg("/start", sender=4242, username="the_admin"))
        text = api.screen["text"]
        assert text.startswith("Вы владелец сервера") and "Сервер: OpenVPN работает · Apple Relay работает · Xray работает" in text
        assert "Подключено сейчас: OpenVPN 1 · Apple Relay 0 · Xray ?" in text and "админов: 1" in text
        assert labels(api.screen)[2:5] == ["Админы", "Сервер", "Рассылка"]
        panel.xray_state = "stop"
        screen = tap("srv")
        assert "Xray: не работает" in screen["text"] and "\nТрафик сегодня: " in screen["text"]
        assert f"Версия: {__version__}" in screen["text"] and labels(screen)[:2] == ["Перезапустить OpenVPN", "Перезапустить Xray"]
        # Only the owner: not a bot admin, not a client.
        for data in ("srv", "rs:openvpn", "adm", "am:new", "bc", "mute"):
            tap(data, boss)
            assert api.notes[-1] == "Это только для владельца сервера", data
        client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
        bot.handle(tg("/start"))
        bot.handle_button(press("srv"))
        assert api.notes[-1] == "Это только для администраторов"
        # A restart asks first and runs once; a confirmation older than two minutes does nothing.
        confirm = tap("rs:openvpn")
        assert confirm["text"].startswith("Перезапустить OpenVPN?") and signals == []
        yes = data_of(confirm, "Да, перезапустить")
        assert "OpenVPN перезапускается" in tap(yes)["text"] and signals == ["SIGTERM"]
        tap(yes)
        assert signals == ["SIGTERM"] and api.notes[-1] == "Кнопка устарела"
        assert "Xray перезапущен" in tap(data_of(tap("rs:xray"), "Да, перезапустить"))["text"] and panel.restarts == 1
        stale = data_of(tap("rs:xray"), "Да, перезапустить")
        with bot._lock:
            what, nonce, at = bot._confirms[4242]
            bot._confirms[4242] = (what, nonce, at - 200)
        tap(stale)
        assert panel.restarts == 1 and api.notes[-1] == "Кнопка устарела"
        events = client.get("/api/events").json()["events"]
        assert {"server_restart", "xray_restarted"} <= {e["kind"] for e in events if e["actor"] == "telegram:@the_admin"}
        # Alerts: a part down for a minute, once; unknown changes nothing; the buttons keep the alert.
        state = {"openvpn": True, "relay": None, "xray": True}
        monkeypatch.setattr(bot_service.BotAdmin, "health", staticmethod(lambda: dict(state)))
        state["xray"] = False
        sent = len(api.sent)
        bot.watch_server()
        assert len(api.sent) == sent                                # not yet: a minute first
        def a_minute_later(seconds=61, at=0):
            saved = json.loads(db.get_setting("telegram_health"))
            for part in saved.values():
                if isinstance(part, dict) and part.get("since"):
                    part["since"] -= seconds
            saved["at"] -= at
            db.set_setting("telegram_health", json.dumps(saved))
        a_minute_later()
        state["openvpn"] = None
        bot.watch_server()
        bot.watch_server()
        alert, alert_id = api.sent[-1], len(api.sent)
        assert len(api.sent) == sent + 1 and alert["chat_id"] == 4242 and alert["text"].startswith("Xray не работает с")
        assert labels(alert) == ["Сервер", "Тихо 1 ч"]
        assert tap("srv:a", message_id=alert_id)["text"].startswith("Сервер") and (4242, alert_id) not in api.deleted
        tap("mute", message_id=alert_id)
        assert api.notes[-1].startswith("Уведомления о сбоях выключены до") and (4242, alert_id) not in api.deleted
        state["xray"] = True
        sent = len(api.sent)
        bot.watch_server()
        # the alert itself says it is over (5.2): no second message
        assert len(api.sent) == sent and api.edits[-1]["message_id"] == alert_id
        assert "снова работает" in api.edits[-1]["text"] and api.edits[-1]["text"].startswith("Xray не работал с")
        state["openvpn"] = False                                    # muted: not told
        bot.watch_server()
        a_minute_later()
        sent = len(api.sent)
        bot.watch_server()
        assert len(api.sent) == sent
        db.execute("DELETE FROM settings WHERE key = 'telegram_mute'")
        bot.watch_server()
        assert api.sent[-1]["text"].startswith("OpenVPN не работает с")
        # The UI itself was down for a while: an outage seen before that starts its minute again.
        state.update(openvpn=True, relay=False)
        bot.watch_server()
        a_minute_later(600, at=600)
        sent = len(api.sent)
        bot.watch_server()
        assert len(api.sent) == sent and json.loads(db.get_setting("telegram_health"))["relay"]["since"] > time.time() - 60
        # A restart the management interface refuses says so.
        def refused(name):
            raise ManagementError("connection refused")
        monkeypatch.setattr(core.mgmt, "signal", refused)
        assert "Не получилось: OpenVPN не ответил: connection refused" in tap(data_of(tap("rs:openvpn"), "Да, перезапустить"))["text"]
        # An owner who is a client too sees the server above their own devices.
        client.put("/api/clients/alice/telegram", json={"username": "@the_admin"}, headers=H)
        bot.handle(tg("/start", sender=4242, username="the_admin"))           # just linked: the first device
        bot.handle(tg("/start", sender=4242, username="the_admin"))
        text = api.screen["text"]
        assert text.startswith("Сервер: OpenVPN работает") and "\nalice" in text and "Админы" in labels(api.screen)
    finally:
        db.execute("DELETE FROM telegram_admins")
        db.execute("DELETE FROM settings WHERE key IN ('telegram_health', 'telegram_mute')")


def test_bot_owner_manages_admins_limits_searches_and_broadcasts(client, telegram, monkeypatch):
    """2.17: admins and their limits from the bot, the owner's view of an admin's users, search, broadcast."""
    from app import pki, telegram_bot
    bot, api = telegram
    bot.admin_chat = 4242
    owner, boss = {"id": 4242, "username": "the_admin", "first_name": "Owner"}, {"id": 3003, "username": "Boss_TG"}
    def tap(data, who=owner, message_id=None):
        bot.handle_button(press(data, who["id"], who.get("username"), message_id=message_id) | {"from": who})
        return api.screen
    def typed(text, who=owner):
        bot.handle({**tg(text, sender=who["id"], username=who["username"]), "message_id": 90 + len(api.sent)})
        return api.screen
    index = (TMP / "pki" / "index.txt").read_text()
    def create(name, days, passphrase, static_ip):
        issue(TMP / "pki", name, "client", "20260101000000Z", "20360101000000Z")
    monkeypatch.setattr(pki, "create_client", create)
    monkeypatch.setattr(pki, "set_static_ip", lambda *args, **kwargs: None)
    db.execute("DELETE FROM telegram_screens")         # message ids of earlier tests' fakes would collide
    try:
        bot.handle(tg("/start", sender=4242, username="the_admin"))
        assert tap("adm")["text"].startswith("Админы · 0")
        tap("am:new")
        screen = typed("@Boss_TG")
        assert "@Boss_TG теперь админ" in screen["text"] and labels(screen)[0] == "○ @boss_tg · 0"
        tap("am:new")
        assert "Не получилось: нужно @имя или числовой Telegram ID." in typed("not valid!")["text"]
        tap("am:new")
        assert "Не получилось: этот аккаунт уже админ." in typed("@boss_tg")["text"]
        aid = db.one("SELECT id FROM telegram_admins WHERE username = 'boss_tg'")["id"]
        assert "ещё не писал боту" in tap(f"am:{aid}")["text"] and "Пользователи админа" not in labels(api.screen)
        bot.handle(tg("/start", sender=3003, username="Boss_TG"))   # the admin writes: linked
        card = tap(f"am:{aid}:q:5", owner)
        assert "Лимит: 5." in card["text"] and "Пользователей: 0 из 5" in card["text"] and "[5]" in labels(card)
        assert client.get("/api/telegram/admins").json()["admins"][0]["max_clients"] == 5
        assert client.put(f"/api/telegram/admins/{aid}", json={"max_clients": -1}, headers=H).status_code == 422
        assert client.put(f"/api/telegram/admins/{aid}", json={"max_clients": 1}, headers=H).status_code == 200
        # At the limit the admin adds no more, in the bot or with /add.
        tap("add", boss)
        typed("first_one", boss)
        tap("wa:ok", boss)
        assert db.one("SELECT added_by FROM clients WHERE name = 'first_one'") == {"added_by": 3003}
        tap("add", boss)
        typed("second_one", boss)
        assert "Вы уже добавили максимум пользователей: 1" in tap("wa:ok", boss)["text"]
        bot.handle(tg("/add second_one @second_tg", sender=3003, username="Boss_TG"))
        assert "максимум пользователей: 1" in api.sent[-1]["text"] and db.one("SELECT 1 AS x FROM clients WHERE name = 'second_one'") is None
        # The owner sees that admin's users; a search keeps to the filter and the pages.
        screen = tap("users:0:all:3003")
        assert screen["text"].startswith("Пользователи админа @boss_tg · 1") and [l.split(" · ")[0][2:] for l in labels(screen)[:-4]] == ["first_one"]
        tap("find:0")
        screen = typed("ALI")
        assert "поиск «ali»: 1" in screen["text"] and labels(screen)[0].split(" · ")[0][2:] == "alice" and "Сбросить поиск" in labels(screen)
        assert "поиск «ali», в сети: 0" in tap(data_of(screen, "Фильтр: все"))["text"]
        assert "поиск" not in tap(data_of(api.screen, "Сбросить поиск"))["text"]
        client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
        tap("find:0")
        assert labels(typed("@Alice_T"))[0].split(" · ")[0][2:] == "alice"
        # Broadcast: to bound clients whose access works, after a preview; one at a time; refusals counted.
        bot.handle(tg("/start"))                                    # alice links her Telegram
        bot.admin_chat = -100                                       # a group as the admin chat: typing is read in private only
        group = {"id": "cb-group", "data": "bc:t:all", "from": owner,
                 "message": {"message_id": 5, "date": int(time.time()), "chat": {"id": -100, "type": "group"}}}
        bot.handle_button(group)
        assert api.notes[-1] == "Откройте бота в личном чате"
        bot.admin_chat = 4242
        tap("bc:t:all")                                             # rights checked again when the text comes
        bot.admin_chat = None
        db.execute("INSERT INTO telegram_admins (telegram_id, added_at) VALUES (4242, 1)")
        assert typed("Не от владельца")["text"].startswith("Вы администратор бота") and not bot._drafts
        db.execute("DELETE FROM telegram_admins WHERE telegram_id = 4242")
        bot.admin_chat = 4242
        tap("bc")
        assert "Некому отправить" in (tap("bc:t:relay"), typed("Работы ночью"))[1]["text"]
        tap("bc:t:all")
        preview = typed("Сегодня ночью работы на сервере: a_b <b>")       # plain text: no markup read
        assert "получателей: 1" in preview["text"] and "Сегодня ночью работы на сервере: a_b <b>" in preview["text"]
        jobs = []
        bot.spawn = jobs.append
        send = data_of(preview, "Отправить (1)")
        assert "Рассылка началась" in tap(send)["text"] and len(jobs) == 1
        tap("bc:t:all")
        second = data_of(typed("Ещё одно"), "Отправить (1)")
        tap(second)
        assert api.notes[-1] == "Идёт другая рассылка" and len(jobs) == 1
        jobs[0]()                                                   # the worker, run here
        delivered = [m for m in api.sent if m["chat_id"] == 1001 and m["text"] == "Сегодня ночью работы на сервере: a_b <b>"]
        assert delivered and "parse_mode" not in delivered[0]
        assert api.sent[-1]["chat_id"] == 4242 and "закончена: доставлено 1 из 1." in api.sent[-1]["text"]
        tap(send)
        assert api.notes[-1] == "Кнопка устарела" and len(jobs) == 1
        def blocked(method, http_timeout=15, **params):
            if method == "sendMessage" and params.get("chat_id") == 1001:
                raise telegram_bot.ApiError("Forbidden: bot was blocked by the user")
            return FakeTelegram.call(api, method, http_timeout, **params)
        monkeypatch.setattr(api, "call", blocked)
        tap(second)                                                 # the draft waited for the first to end
        jobs[-1]()
        assert len(jobs) == 2 and "закончена: доставлено 0 из 1, не доставлено 1" in api.sent[-1]["text"]
        assert any(e["kind"] == "telegram_broadcast" for e in client.get("/api/events").json()["events"])
        # Removing an admin keeps their users.
        assert tap(f"am:{aid}:rm")["text"].startswith("Убрать @boss_tg из админов?")
        assert "@boss_tg больше не админ" in tap(f"am:{aid}:rm:y")["text"]
        assert db.one("SELECT added_by FROM clients WHERE name = 'first_one'") == {"added_by": 3003}
    finally:
        db.execute("DELETE FROM clients WHERE name = 'first_one'")
        db.execute("DELETE FROM telegram_admins")
        (TMP / "pki" / "index.txt").write_text(index)
        for path in ("issued/first_one.crt", "private/first_one.key", "reqs/first_one.req"):
            (TMP / "pki" / path).unlink(missing_ok=True)


def test_clients_list_counts_devices_now_and_configs(client, panel, monkeypatch):
    from app import core, xray
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    live = core.collector.snapshot()
    live["clients"] = [{"cn": "alice", "proto": "udp"}, {"cn": "alice", "proto": "tcp"}]
    live["relay"] = [{"client": "alice", "active": 4, "devices": 1}]
    monkeypatch.setattr(core.collector, "snapshot", lambda: live)
    monkeypatch.setattr(xray, "online", lambda: {"alice": 1})
    row = next(c for c in client.get("/api/clients").json()["clients"] if c["name"] == "alice")
    assert row["devices"]["vpn"] == 2 and row["devices"]["relay"] == 1 and row["devices"]["xray"] == 1
    assert row["devices"]["configs"] == {"relay": 0, "waiting": 0, "xray": 1, "limit": 2} and row["online_via"] == ["vpn", "relay", "xray"]
    monkeypatch.setattr(xray, "online", lambda: None)               # 3x-ui does not answer: unknown, not 0
    row = next(c for c in client.get("/api/clients").json()["clients"] if c["name"] == "alice")
    assert row["devices"]["xray"] is None and "xray" not in row["online_via"]


def test_xray_online_keys_are_counted_per_client(client, panel, monkeypatch):
    from app import xray
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    keys = [k["id"] for k in xray.keys(db, "alice")]
    monkeypatch.setattr(xray, "call", lambda method, path, **kw: keys + ["hand-made-in-panel"] if path == "panel/api/clients/onlines" else None)
    xray.poll_online(db)
    assert xray.online() == {"alice": 1}
    def down(*args, **kwargs):
        raise pki.PkiError("3x-ui is not reachable")
    monkeypatch.setattr(xray, "call", down)
    xray.poll_online(db)
    assert xray.online() is None
