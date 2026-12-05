"""The bot's poller and workers (2.13)."""
import json
import re
import threading
import time

import pytest
from app.core import db

from .env import FakeTelegram, H, press, tg


# -- the bot's poller, workers and the steps of 2.13 ------------------------------
class PolledTelegram(FakeTelegram):
    """getUpdates hands out the batches in turn (an exception is raised), then stops the bot."""
    def __init__(self, batches=()):
        super().__init__()
        self.bot, self.batches, self.polls = None, list(batches), []

    def call(self, method, http_timeout=15, **params):
        if method == "getUpdates":
            self.polls.append(params)
            if not self.batches:
                self.bot._stop.set()
                return []
            batch = self.batches.pop(0)
            if isinstance(batch, Exception):
                raise batch
            return [u for u in batch if u["update_id"] >= params.get("offset", 0)]      # as Telegram does
        return super().call(method, http_timeout, **params)


def tg_update(update_id, text, sender=1001, age=0):
    return {"update_id": update_id, "message": {**tg(text, sender=sender), "message_id": update_id, "date": int(time.time()) - age}}


def new_bot(api):
    from app import bot_service, telegram_bot
    bot = telegram_bot.Bot(api, db, link=bot_service.bot_link, info=bot_service.bot_info,
                           configs=bot_service.bot_configs, remove=bot_service.bot_remove_config, add_client=bot_service.bot_add_client,
                           admin=bot_service.BotAdmin(), rename=bot_service.bot_rename_config)
    api.bot = bot
    return bot


def run_bot(bot):
    bot.run()
    bot._pool.shutdown(wait=True)


def test_bot_poller_keeps_its_place_across_a_restart_and_drops_old_messages(client, telegram):
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    db.execute("DELETE FROM settings WHERE key = 'telegram_offset'")
    first = PolledTelegram([[tg_update(10, "OpenVPN")]])
    run_bot(new_bot(first))
    assert first.calls[:2] == ["getMe", "setMyCommands"]
    assert first.polls[0]["timeout"] == 0 and "offset" not in first.polls[0] and first.polls[1]["timeout"] == 50
    assert "/p/" in first.screen["text"] and first.screen["protect_content"] is True
    assert json.loads(db.get_setting("telegram_offset")) == {"bot": 1, "offset": 11}
    # A restart: no update handed out again, and a press made while the bot was down is dropped.
    old_press = {"update_id": 13, "callback_query": press("home", date=int(time.time()) - 600) | {"id": "old-press"}}
    again = PolledTelegram([[tg_update(10, "OpenVPN"), tg_update(11, "OpenVPN", age=600), tg_update(12, "Мой доступ"), old_press]])
    run_bot(new_bot(again))
    assert again.polls[0]["offset"] == 11
    assert again.screens() == ["alice"]
    assert again.answered == ["old-press"] and "Нажмите ещё раз" in again.notes[-1]     # a dropped press is still answered
    assert json.loads(db.get_setting("telegram_offset"))["offset"] == 14


def test_bot_poller_survives_errors_and_waits_as_telegram_asks(client, telegram, monkeypatch):
    from app import telegram_bot
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    db.execute("DELETE FROM settings WHERE key = 'telegram_offset'")
    api = PolledTelegram([RuntimeError("unforeseen"), telegram_bot.ApiError("getUpdates: Too Many Requests", retry_after=30),
                          [tg_update(20, "Мой доступ"), tg_update(21, "Мой доступ")]])
    bot = new_bot(api)
    waits, real, asked = [], bot.info, []
    def info(name):
        asked.append(name)
        if len(asked) == 1:
            raise RuntimeError("one bad update")
        return real(name)
    bot.info = info
    monkeypatch.setattr(bot._stop, "wait", waits.append)
    run_bot(bot)
    assert waits == [5, 30]
    assert api.screens() == ["Не получилось выполнить запрос. Попробуйте ещё раз через минуту.", "alice"]


def test_bot_waits_out_a_429_and_then_sends(client, telegram, monkeypatch):
    import io
    import urllib.error
    import urllib.request

    from app import telegram_bot
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    def urlopen(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, io.BytesIO(
            b'{"ok": false, "error_code": 429, "description": "Too Many Requests: retry after 7", "parameters": {"retry_after": 7}}'))
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    with pytest.raises(telegram_bot.ApiError) as error:
        telegram_bot.Api("1:SECRET").call("sendMessage", chat_id=1, text="x")
    assert error.value.retry_after == 7 and "SECRET" not in str(error.value)

    class Throttled(FakeTelegram):
        refused = 1
        def call(self, method, http_timeout=15, **params):
            if method == "sendMessage" and self.refused:
                self.refused -= 1
                raise telegram_bot.ApiError("sendMessage: Too Many Requests", retry_after=2)
            return super().call(method, http_timeout, **params)
    api = Throttled()
    bot = new_bot(api)
    waits = []
    monkeypatch.setattr(bot._stop, "wait", waits.append)
    bot.process(api, tg_update(30, "Мой доступ"))
    assert waits == [2] and api.screens() == ["alice"]


def test_bot_answers_through_the_bot_that_got_the_message(client, telegram):
    bot, old = telegram
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    new = FakeTelegram()
    bot.configure(new, None, "new_bot")
    bot.process(old, tg_update(40, "Мой доступ"))
    assert old.screen["text"].startswith("alice\n") and new.sent == []
    bot.configure(None, None)                  # the token removed while the update was in hand
    bot.process(old, tg_update(41, "Мой доступ"))
    assert len(old.screens()) == 2 and new.calls == []
    # A token saved at runtime: the poller asks who it is and sets its command menu.
    polled = PolledTelegram()
    polled.bot = bot
    bot.configure(polled, None, "from_settings")
    bot.run()
    assert polled.calls[:2] == ["getMe", "setMyCommands"] and bot.username == "access_bot"


def test_admin_adds_a_client_from_the_bot_and_its_start_link_binds_once(client, telegram, monkeypatch):
    from app import bot_service, pki
    from app.api import clients as clients_api
    bot, api = telegram
    bot.admin_chat = 4242
    for stub in ("create_client", "set_guest", "set_static_ip"):
        monkeypatch.setattr(pki, stub, lambda *args, **kwargs: None)
    for module in (clients_api, bot_service):      # the stubbed PKI issues no certificate
        monkeypatch.setattr(module, "find_client", lambda name: {"name": name})
    def admin(text):
        bot.handle(tg(text, sender=4242, username="the_admin"))
        assert api.sent[-1]["chat_id"] == 4242
        return api.text
    try:
        bot.handle(tg("/add frank @frank_tg"))          # not from the admin chat: the usual answer, nothing made
        assert "нет доступа" in api.sent[-2]["text"] and db.one("SELECT 1 FROM clients WHERE name = 'frank'") is None
        reply = admin("/add erin @Erin_TG")
        link = re.search(r"https://t\.me/access_bot\?start=(\S+)", reply)
        assert "Клиент erin создан" in reply and "@erin_tg" in reply and link
        assert db.one("SELECT telegram, telegram_id FROM clients WHERE name = 'erin'") == {"telegram": "erin_tg", "telegram_id": None}
        assert "Клиент alice уже есть" in admin("/add alice @alice_two")
        assert "Имя клиента не подходит" in admin("/add -bad @gina_tg")
        assert "Имя в Telegram не подходит" in admin("/add gina @ab")
        assert "@erin_tg уже указан у клиента erin" in admin("/add gina @erin_tg")
        assert "/add имя @имя_в_telegram" in admin("/add gina")
        assert db.one("SELECT 1 FROM clients WHERE name = 'gina'") is None
        # The link binds whoever opens it, whatever their username; then it is dead.
        bot.handle(tg("/start " + link.group(1), sender=6006, username="someone"))
        assert db.one("SELECT telegram_id FROM clients WHERE name = 'erin'")["telegram_id"] == 6006
        assert any(m["chat_id"] == 4242 and "привязан к клиенту erin" in m["text"] for m in api.sent[-3:])
        assert api.screen["chat_id"] == 6006 and api.screen["text"].startswith("erin\n")
        bot.handle(tg("/start " + link.group(1), sender=7007, username="another"))
        assert api.sent[-2]["chat_id"] == 7007 and "уже использована" in api.sent[-2]["text"]     # then the admin hears of it
        # A client bound by its username first cannot be taken over with its link.
        reply = admin("/add hana @hana_tg")
        token = re.search(r"\?start=(\S+)", reply).group(1)
        bot.handle(tg("/start", sender=8008, username="hana_tg"))
        bot.handle(tg("/start " + token, sender=9009, username="mallory_tg"))
        assert db.one("SELECT telegram_id FROM clients WHERE name = 'hana'")["telegram_id"] == 8008
        assert any(m["chat_id"] == 9009 and "уже использована" in m["text"] for m in api.sent[-2:])
    finally:
        db.execute("DELETE FROM clients WHERE name IN ('erin', 'gina', 'frank', 'hana')")


def test_bot_handles_chats_side_by_side_and_each_chat_in_order(monkeypatch):
    from app import telegram_bot
    bot = telegram_bot.Bot(FakeTelegram(), None, link=None, info=None)
    seen, gate = [], threading.Event()
    def handle(message):
        if message["text"] == "a1":
            assert gate.wait(10)
        seen.append(message["text"])
    monkeypatch.setattr(bot, "handle", handle)
    for i, (chat, text) in enumerate(((1, "a1"), (1, "a2"), (2, "b1"))):
        bot.dispatch(bot.api, {"update_id": i, "message": {"chat": {"id": chat}, "text": text}})
    deadline = time.monotonic() + 10
    while "b1" not in seen and time.monotonic() < deadline:
        time.sleep(0.01)
    assert seen == ["b1"]                   # a slow chat does not hold up another
    gate.set()
    bot._pool.shutdown(wait=True)
    assert seen == ["b1", "a1", "a2"]


def test_bot_notify_client_never_raises(client, telegram):
    from app import telegram_bot
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    assert bot.notify_client("alice", "x") is False            # not bound yet
    db.execute("UPDATE clients SET telegram_id = 9009 WHERE name = 'alice'")
    try:
        assert bot.notify_client("alice", "Готово.") is True and api.sent[-1] == {
            "chat_id": 9009, "text": "Готово.", "link_preview_options": {"is_disabled": True}}
        def down(*args, **kwargs):
            raise telegram_bot.ApiError("sendMessage: Forbidden: bot was blocked by the user")
        api.call = down
        assert bot.notify_client("alice", "x") is False and bot.notify_client("nobody", "x") is False
    finally:
        db.execute("UPDATE clients SET telegram_id = NULL WHERE name = 'alice'")
