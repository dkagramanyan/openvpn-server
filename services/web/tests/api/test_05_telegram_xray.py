"""The Telegram bot's first steps and Xray keys."""
import json
import plistlib
import re

import pytest
from app import pki, relay
from app.core import db

from .env import TMP, H, data_of, labels, press, tg


def test_telegram_bot_binds_a_username_once_then_trusts_the_id(client, configured, telegram):
    bot, api = telegram
    bot.handle(tg("/start"))
    assert "нет доступа" in api.text and "@Alice_TG" in api.text
    assert client.put("/api/clients/alice/telegram", json={"username": "not valid"}, headers=H).status_code == 400
    r = client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    assert r.status_code == 200 and r.json()["telegram"] == "alice_tg" and not r.json()["telegram_linked"]
    assert r.json()["bot_username"] == "access_bot"
    db.execute("DELETE FROM telegram_screens WHERE chat_id = 1001")
    bot.handle({**tg("/start"), "message_id": 55})               # usernames match without regard to case
    # The person's own message goes.
    assert (1001, 55) in api.deleted
    # Someone new starts with setting up a device: the first question is what it is.
    screen = api.screen
    assert screen["text"].startswith("Привет, Alice!") and labels(screen)[:2] == ["iPhone / iPad", "Android"]
    assert screen["protect_content"] is True
    bot.handle_button(press("home"))
    screen = api.screen
    assert screen["text"].startswith("alice") and "Полный доступ до 01.01.2036" in screen["text"]
    assert labels(screen) == ["+ Подключить устройство", "OpenVPN", "Помощь"]
    assert screen["entities"] == [{"type": "bold", "offset": 0, "length": 5}]
    info = client.get("/api/clients/alice/telegram").json()
    assert info["telegram_linked"] and info["telegram_name"] == "Alice"
    assert any(e["kind"] == "telegram_linked" for e in client.get("/api/events").json()["events"])
    # Someone who takes the username later is not the bound account.
    bot.handle(tg("/start", sender=2002))
    assert "нет доступа" in api.text
    # The bound account keeps working after it changes its username.
    bot.handle(tg("/start", username="renamed"))
    bot.handle_button(press("st:-:openvpn", username="renamed"))
    url = re.search(r"https://vpn\.example\.test(/p/\S+)", api.screen["text"])
    assert url and "OpenVPN Connect" in api.screen["text"] and "одноразовая" in api.screen["text"]
    assert "<cert>" in client.get(url.group(1) + "/download").text
    bot.handle_button(press("st:-:relay"))
    assert "Safari" in api.screen["text"]
    url = re.search(r"https://vpn\.example\.test(/p/\S+)", api.screen["text"])
    assert plistlib.loads(client.get(url.group(1) + "/download").content)["PayloadContent"][0]["Relays"]
    bot.handle(tg("/start"))
    assert api.screen["text"].startswith("alice") and "до 01.01.2036" in api.screen["text"]
    calls = len(api.calls)
    bot.handle(tg("Status", kind="group"))                       # groups are ignored
    assert len(api.calls) == calls
    # A new username from the admin unbinds the old account.
    assert not client.put("/api/clients/alice/telegram", json={"username": "someone_else"}, headers=H).json()["telegram_linked"]
    bot.handle(tg("Status"))
    assert "нет доступа" in api.text


def test_telegram_bot_refuses_ended_access_and_limits_requests(client, telegram, monkeypatch):
    from app import telegram_bot
    bot, api = telegram
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    r = client.put("/api/clients/old/telegram", json={"username": "ALICE_TG"}, headers=H)
    assert r.status_code == 400 and "already set for alice" in r.json()["detail"]
    monkeypatch.setattr(telegram_bot.bot, "ACTIONS_PER_HOUR", 2)
    bot.handle(tg("/start"))
    seen = set()
    for _ in range(2):
        for _ in range(2):              # back and forth: the link nobody has used is shown again
            bot.handle_button(press("st:-:openvpn"))
            seen.add(re.search(r"/p/\S+", api.screen["text"]).group(0))
        db.execute("UPDATE share_tokens SET used_at = 1 WHERE used_at IS NULL")
    assert len(seen) == 2
    bot.handle_button(press("st:-:openvpn"))
    assert "Слишком много запросов" in api.screen["text"]
    monkeypatch.setattr(relay, "eligible", lambda name: None)
    bot.handle(tg("Status"))
    assert "закончился или отозван" in api.text


def test_telegram_api_errors_never_carry_the_token():
    from app import telegram_bot
    api = telegram_bot.Api("123:SECRET-TOKEN", base="http://127.0.0.1:9")
    with pytest.raises(telegram_bot.ApiError) as error:
        api.call("getMe", http_timeout=2)
    assert "SECRET" not in str(error.value)


def test_a_reused_client_name_does_not_inherit_a_telegram_binding(client, monkeypatch):
    from app import pki
    db.execute("INSERT INTO clients (name, created_at, telegram, telegram_id, telegram_name) VALUES ('dave', 1, 'dave_tg', 777, 'Dave')")
    for stub in ("create_client", "set_guest", "set_static_ip"):
        monkeypatch.setattr(pki, stub, lambda *args, **kwargs: None)
    monkeypatch.setattr(pki, "list_clients", lambda *args, **kwargs: {})
    try:
        # the stubbed PKI issues no certificate, so the answer's final lookup of the client is a 404
        assert client.post("/api/clients", json={"name": "dave"}, headers=H).status_code in (201, 404)
        assert db.one("SELECT telegram, telegram_id, telegram_name FROM clients WHERE name = 'dave'") == \
            {"telegram": None, "telegram_id": None, "telegram_name": None}
    finally:
        db.execute("DELETE FROM clients WHERE name = 'dave'")


def test_telegram_bot_makes_no_link_without_a_public_address(client, telegram, monkeypatch):
    from app import network
    from app.settings import settings
    bot, api = telegram
    monkeypatch.setattr(settings, "profile_base_url", "")
    monkeypatch.setattr(network, "get_settings", lambda db=None: {"gateway": {"openvpn_host": ""}})
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    before = db.one("SELECT count(*) AS n FROM share_tokens")["n"]
    bot.handle(tg("/start"))
    bot.handle_button(press("st:-:openvpn"))
    assert "адрес сайта" in api.screen["text"] and db.one("SELECT count(*) AS n FROM share_tokens")["n"] == before


def test_xray_share_link_shows_the_clients_link(client, xray_on):
    from app.core import limiter
    r = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H)
    assert r.status_code == 200 and r.json()["import_url"] == ""
    path = "/p/" + r.json()["url"].rsplit("/p/", 1)[1]
    try:
        page = client.get(path)
        assert page.status_code == 200 and "Показать мою ссылку" in page.text and "/s/" not in page.text
        shown = client.get(path + "/download")
        assert shown.status_code == 200 and shown.headers["content-type"].startswith("text/html")
        token = db.one("SELECT token FROM xray_links WHERE client_name = 'alice' AND closed_at IS NULL")["token"]
        for button in ("happ://add/https://", "incy://add/https://", "v2raytun://import/https://"):
            assert re.search(f'href="{button}[^"]+/s/{re.escape(token)}"', shown.text), button
        assert "<svg" in shown.text and "<?xml" not in shown.text and "script-src" not in shown.headers["content-security-policy"]
        assert client.get(path + "/download").text == shown.text      # the same page for a few minutes
        db.execute("UPDATE share_tokens SET served_until = 1")
        used = client.get(path + "/download")
        assert used.status_code == 404 and "Ссылка недействительна" in used.text     # a page, not an API error
    finally:
        limiter._state.clear()
    assert client.get("/api/clients/alice").json()["xray_available"] is True


def test_xray_links_need_xray_on_and_its_panel(client):
    db.execute("DELETE FROM settings WHERE key = 'xray'")
    r = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H)
    assert r.status_code == 400 and "Xray is off" in r.json()["detail"]
    info = client.get("/api/xray/settings").json()     # no 3x-ui here: its state file is missing
    assert info["enabled"] is False and info["inbounds"] == [] and "xui" in info["error"]
    assert client.put("/api/xray/settings", json={"enabled": True}, headers=H).status_code == 400


def test_telegram_bot_sets_a_device_up_on_one_screen(client, telegram, xray_on, monkeypatch):
    """What the device is, then the app, the link, the check and the other ways together."""
    from app import auth, xray
    bot, api = telegram
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    bot.handle(tg("/start"))
    menu = len(api.sent)
    bot.handle_button(press("pf:android"))                      # Android: Xray (Happ) first
    assert api.screen["text"].startswith("Android · Xray\n") and "Через OpenVPN" in labels(api.screen)
    assert "роутера" not in api.screen["text"]
    bot.handle_button(press("pf:linux"))
    assert "Для роутера нажмите «Через OpenVPN»" in api.screen["text"]
    with monkeypatch.context() as m:                            # no place for a device is free: the way that needs none
        info = bot.info
        m.setattr(bot, "info", lambda name: {**info(name), "used": 2, "limit": 2})
        bot.handle_button(press("pf:android"))
        assert api.screen["text"].startswith("Android · OpenVPN\n")
    bot.handle_button(press("st:android:openvpn"))
    screen = api.screen
    url = re.search(r"https://vpn\.example\.test/p/\S+", screen["text"]).group(0)
    assert screen["message_id"] == menu and screen["text"].startswith("Android · OpenVPN\n") and "шаг" not in screen["text"]
    keyboard = screen["reply_markup"]["inline_keyboard"]
    assert keyboard[0][0]["url"].endswith("id=net.openvpn.openvpn") and keyboard[1][0]["url"] == url
    assert keyboard[2][0]["copy_text"] == {"text": url}
    assert labels(screen) == ["Скачать OpenVPN Connect", "Открыть ссылку", "Скопировать ссылку", "QR-код", "Проверить подключение",
                              "Не получается", "Через Xray", "Назад", "Главное меню"]
    # The title is bold and a tap on the link copies it.
    assert [e["type"] for e in screen["entities"]] == ["bold", "code"]
    code = screen["entities"][1]
    assert screen["text"].encode("utf-16-le")[code["offset"] * 2:(code["offset"] + code["length"]) * 2].decode("utf-16-le") == url
    bot.handle_button(press("qr"))                              # the QR code: a photo of its own, gone in 10 minutes
    photo = api.photos[-1]
    assert photo["protect_content"] is True and photo["files"]["photo"][1].startswith(b"\x89PNG") and api.notes[-1] == "QR-код отправлен"
    assert 1000 + len(api.photos) in [entry[2] for entry in json.loads(db.get_setting("telegram_delete", "[]"))]
    # Another way and back: the same link, and a download still works.
    bot.handle_button(press(data_of(screen, "Через Xray")))
    assert api.screen["text"].startswith("Android · Xray\n") and "/s/" in api.screen["text"]
    bot.handle_button(press(data_of(api.screen, "Через OpenVPN")))
    assert url in api.screen["text"] and "<cert>" in client.get(url.removeprefix("https://vpn.example.test") + "/download").text
    # The check: not yet - a note that stays, over the same screen; connected - the main menu.
    edits, check = len(api.edits), data_of(api.screen, "Проверить подключение")
    bot.handle_button(press(check))
    assert len(api.edits) == edits and api.notes[-1].startswith("Подключения пока не видно") and api.log[-1][1]["show_alert"] is True
    from app import core
    live = {**core.collector.snapshot(), "clients": [{"cn": "alice", "proto": "udp"}]}
    monkeypatch.setattr(core.collector, "snapshot", lambda: live)
    bot.handle_button(press(check))
    assert api.screen["text"].startswith("Подключено. OpenVPN в сети: 1.\n\nalice") and "show_alert" not in api.log[-1][1]
    bot.handle_button(press("st:linux:openvpn"))                        # no app to offer: a package and the file
    assert "NetworkManager" in api.screen["text"] and labels(api.screen)[0] == "Открыть ссылку"
    bot.handle_button(press("st:-:relay"))                      # a way that is off
    assert "Этот способ сейчас не работает" in api.screen["text"]
    monkeypatch.setattr(xray, "online", lambda: None)
    bot.handle_button(press("st:-:xray:3"))
    assert "сервер Xray не отвечает" in api.notes[-1]


def test_telegram_bot_shows_the_xray_key_in_one_tap(client, telegram, xray_on):
    bot, api = telegram
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    bot.handle(tg("/start"))
    bot.handle_button(press("st:-:openvpn"))
    bot.handle_button(press("home"))
    db.execute("DELETE FROM events WHERE kind = 'xray_link_shown'")
    before = db.one("SELECT count(*) AS n FROM share_tokens")["n"]
    key = data_of(api.screen, "Ключ Xray")
    for data in (key, key, "st:-:openvpn", key):                # another link in between is not a new showing
        bot.handle_button(press(data))
    token = db.one("SELECT token FROM xray_links WHERE client_name = 'alice' AND closed_at IS NULL")["token"]
    url, screen = "https://vpn.example.test/s/" + token, api.screen
    assert screen["text"].startswith("Ключ Xray\n\n" + url + "\n") and "одноразовая" not in screen["text"]
    assert labels(screen) == ["Скачать Happ", "Открыть ссылку", "Скопировать ссылку", "QR-код", "Проверить подключение", "Не получается", "Главное меню"]
    assert screen["reply_markup"]["inline_keyboard"][1][0]["url"] == url
    assert "Excluded routes" in screen["text"]                  # full access: how the app lets the LAN in; a guest has no LAN
    pki.set_guest("alice", True)
    bot.handle_button(press(key))
    assert "Excluded routes" not in api.screen["text"] and "Установите Happ" in api.screen["text"]
    pki.set_guest("alice", False)
    # The client's own link, no one-time one; the event log has it once.
    assert db.one("SELECT count(*) AS n FROM share_tokens")["n"] == before
    assert len([e for e in client.get("/api/events").json()["events"] if e["kind"] == "xray_link_shown"]) == 1
    page = client.get("/s/" + token, headers={"accept": "text/html"})       # the button's page adds it to the app at once
    assert page.status_code == 200 and f'href="happ://add/{url}"' in page.text
    photos = len(api.photos)
    bot._links.clear()                                          # a restart, or an hour later: this link does not expire
    bot.handle_button(press(data_of(screen, "QR-код")))
    assert len(api.photos) == photos + 1 and api.notes[-1] == "QR-код отправлен"


def test_a_new_telegram_username_closes_the_xray_link_of_the_old_account(client, telegram, xray_on):
    """The old account has the link in its chat; the same username saved again changes nothing."""
    bot, api = telegram
    opened = lambda: db.one("SELECT token FROM xray_links WHERE client_name = 'alice' AND closed_at IS NULL")
    save = lambda username: client.put("/api/clients/alice/telegram", json={"username": username}, headers=H)
    save("alice_tg")
    bot.handle(tg("/start"))
    bot.handle_button(press("st:-:xray"))
    token = opened()["token"]
    assert token in api.screen["text"] and save("@Alice_TG").status_code == 200 and opened()["token"] == token
    assert save("bob_tg").status_code == 200 and opened() is None
    bot.handle(tg("/start", sender=3003, username="bob_tg"))
    bot.handle_button(press("st:-:xray", sender=3003, username="bob_tg"))
    assert opened()["token"] != token and save("").status_code == 200 and opened() is None
    # A link sent before anyone was linked (by email) stays open.
    from app import xray_link
    token = xray_link.current(db, "alice")
    assert save("alice_tg").status_code == 200 and opened()["token"] == token


def test_a_way_turned_off_and_a_suspended_client_are_told_so(client, telegram, xray_on, monkeypatch):
    from app import pki, xray
    bot, api = telegram
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    bot.handle(tg("/start"))
    with monkeypatch.context() as off:
        off.setattr(xray, "enabled", lambda db: False)
        bot.handle_button(press("st:-:xray:3"))
    assert api.notes[-1] == "Этот способ сейчас не работает" and api.screen["text"].startswith("Этот способ сейчас не работает")
    monkeypatch.setattr(pki, "is_suspended", lambda name: True)
    bot.handle_button(press("dv:openvpn:-"))
    assert api.notes[-1] != "Кнопка устарела" and "приостановил ваш доступ" in api.screen["text"]


def test_buttons_of_menus_sent_before_5_11_still_work(client, telegram, xray_on):
    bot, api = telegram
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    bot.handle(tg("/start"))
    for data, title in (("st:android:openvpn:1", "Android · OpenVPN"), ("st:android:xray:2", "Android · Xray"), ("alt:win", "Windows · Xray"),
                        ("st:-:openvpn:2", "OpenVPN"), ("devices", "alice"), ("dv:openvpn:-", "alice"), ("qr", None)):
        bot.handle_button(press(data))
        assert api.notes[-1] != "Кнопка устарела" and (title is None or api.screen["text"].split("\n")[0] == title), data
    for data in ("pf:-", "pf:tv", "st:android:smoke", "st:tv:xray", "dv:smoke:1"):
        bot.handle_button(press(data))
        assert api.notes[-1] == "Кнопка устарела", data


def test_xray_rules_sit_after_the_api_rule_and_are_written_once(monkeypatch):
    from app import xray
    full, servers = [], []
    monkeypatch.setattr(xray, "full_users", lambda db: list(full))
    monkeypatch.setattr(xray, "lan_dns", lambda db: list(servers))
    template = {"routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                                      {"type": "field", "ip": ["geoip:cn"], "outboundTag": "blocked"}]},
                "outbounds": [{"protocol": "freedom", "tag": "direct"},
                              {"protocol": "freedom", "tag": "own", "settings": {"finalRules": [
                                  {"action": "block", "ip": ["geoip:private"]}, {"action": "block", "port": "25"}, {"action": "allow"}]}}]}
    calls = []
    def call(method, path, body=None, form=None, host=None):
        calls.append(path)
        if path == "panel/api/xray/":
            return json.dumps({"xraySetting": template})        # 3x-ui sends it JSON-encoded
        if path == "panel/api/xray/update":
            template.clear(); template.update(json.loads(form["xraySetting"]))
    monkeypatch.setattr(xray, "call", call)
    monkeypatch.setattr(xray, "host_networks", lambda: ["192.0.3.0/24", "10.0.0.0/8", "172.18.0.0/16"])
    monkeypatch.setattr(xray.network, "pushed_routes", lambda: ["198.52.100.0/24"])
    ensure = lambda: xray.ensure_rules(db, ["in-8445-tcp"])
    assert ensure() is True
    rules = template["routing"]["rules"]
    assert rules[0]["inboundTag"] == ["api"] and rules[1]["ruleTag"] == xray.RULE_TAG and rules[2]["ip"] == ["geoip:cn"]
    assert rules[1]["ip"] == [*xray.PRIVATE, "192.0.3.0/24", "198.52.100.0/24"] and rules[1]["inboundTag"] == ["in-8445-tcp"]
    assert not any(net.startswith("198.18.") for net in rules[1]["ip"])         # FakeIP: the sites the router's podkop reroutes
    assert {"protocol": "blackhole", "tag": "blocked"} in template["outbounds"]
    ours = {"action": "block", "ip": rules[1]["ip"]}            # the same networks after a name is looked up
    assert template["outbounds"][0]["settings"]["finalRules"] == [ours, {"action": "allow"}]
    assert template["outbounds"][1]["settings"]["finalRules"] == [ours, {"action": "block", "port": "25"}, {"action": "allow"}]
    assert "panel/api/server/restartXrayService" not in calls       # 3x-ui applies it to the running Xray
    calls.clear()
    assert ensure() is False and calls == ["panel/api/xray/"]       # unchanged: nothing is written
    # Full access: the LAN by address before the block, by name after every rule of the panel; never this server's loopback.
    full.append("alice~12ab34")
    assert ensure() is True and ensure() is False
    rules, outbound = template["routing"]["rules"], template["outbounds"][-1]
    assert [r.get("ruleTag") for r in rules] == [None, xray.FULL_TAG, xray.RULE_TAG, None, xray.FULL_TAG + "-names"]
    assert all(rules[i]["user"] == full and rules[i]["outboundTag"] == outbound["tag"] == xray.FULL_TAG for i in (1, 4))
    assert outbound["settings"]["finalRules"] == [{"action": "block", "ip": xray.NEVER}, {"action": "allow"}] and "127.0.0.0/8" in xray.NEVER
    assert template["outbounds"][0]["settings"]["finalRules"] == [ours, {"action": "allow"}]       # guests: as before
    # Their lookups go to the LAN's DNS servers, whichever server the device asks; the next one answers when the first is down.
    servers.extend(["192.0.3.1", "192.0.3.2"])
    assert ensure() is True and ensure() is False
    rules, outbounds = template["routing"]["rules"], {o["tag"]: o for o in template["outbounds"]}
    assert [r.get("ruleTag") for r in rules] == [None, xray.DNS_TAG + "-lookups", xray.DNS_TAG, xray.FULL_TAG, xray.RULE_TAG, None, xray.FULL_TAG + "-names"]
    assert rules[1]["inboundTag"] == [xray.DNS_TAG] == [template["dns"]["tag"]] and rules[1]["outboundTag"] == xray.FULL_TAG
    assert rules[2]["user"] == full and rules[2]["port"] == "53" and outbounds[rules[2]["outboundTag"]]["protocol"] == "dns"
    assert [s["address"] for s in template["dns"]["servers"]] == servers and outbounds[xray.FULL_TAG]["settings"]["domainStrategy"] == "UseIPv4v6"
    assert outbounds[xray.FULL_TAG]["settings"]["finalRules"][0] == {"action": "allow", "ip": servers, "port": "53"}
    template["dns"] = {"servers": ["192.0.3.9"]}                # set in the panel: it stays, and lookups go their usual way
    assert ensure() is True and template["dns"] == {"servers": ["192.0.3.9"]} and ensure() is False
    assert not any(str(r.get("ruleTag")).startswith(xray.DNS_TAG) for r in template["routing"]["rules"])
    assert not any(o["tag"] == xray.DNS_TAG for o in template["outbounds"])
    del template["dns"]
    assert ensure() is True and template["dns"]["tag"] == xray.DNS_TAG
    servers.clear()
    assert ensure() is True and "dns" not in template
    template["outbounds"].insert(0, {"protocol": "wireguard", "tag": "warp"})       # the panel sends everything elsewhere: names stay there
    assert ensure() is True and [r.get("ruleTag") for r in template["routing"]["rules"]][-1] is None
    full.clear()
    assert ensure() is True and not any(o["tag"] == xray.FULL_TAG for o in template["outbounds"])
    assert [r.get("ruleTag") for r in template["routing"]["rules"]] == [None, xray.RULE_TAG, None]


def test_telegram_token_and_admin_chat_are_set_in_the_ui(client, monkeypatch):
    from app import bot_service, core, telegram_bot
    from app.api import telegram as telegram_api
    from app.settings import settings
    sent, known = [], {"123:GOOD": "access_bot", "456:OTHER": "other_bot"}
    def call(self, method, http_timeout=15, **params):
        token = self._url.rsplit("/bot", 1)[1].rstrip("/")
        if token not in known:
            raise telegram_bot.ApiError(f"{method}: Unauthorized")
        if method == "getMe":
            return {"username": known[token]}
        sent.append((token, params))
        return {}
    monkeypatch.setattr(telegram_bot.Api, "call", call)
    bot = telegram_bot.Bot(None, db, link=bot_service.bot_link, info=bot_service.bot_info)
    monkeypatch.setattr(core, "bot", bot)
    monkeypatch.setattr(settings, "telegram_token", "")
    old = db.get_setting("telegram")
    try:
        assert client.get("/api/telegram/settings").json() == {"configured": False, "bot_username": None, "token_from_env": False, "admin_chat_id": None}
        assert client.post("/api/telegram/test", headers=H).status_code == 400
        r = client.put("/api/telegram/settings", json={"token": "999:BAD", "admin_chat_id": None}, headers=H)
        assert r.status_code == 400 and "refused" in r.json()["detail"] and not bot.configured
        r = client.put("/api/telegram/settings", json={"token": "123:GOOD", "admin_chat_id": 4242}, headers=H)
        assert r.status_code == 200 and r.json() == {"configured": True, "bot_username": "access_bot", "token_from_env": False, "admin_chat_id": 4242}
        assert "123:GOOD" not in r.text and "123:GOOD" not in client.get("/api/telegram/settings").text
        assert bot.configured and bot.admin_chat == 4242
        assert client.post("/api/telegram/test", headers=H).status_code == 200 and sent[-1][1]["chat_id"] == 4242
        # a blank token keeps the saved one; the chat can change alone
        assert client.put("/api/telegram/settings", json={"token": None, "admin_chat_id": 77}, headers=H).json()["bot_username"] == "access_bot"
        assert json.loads(db.get_setting("telegram")) == {"token": "123:GOOD", "admin_chat_id": 77}
        # the .env token is the fallback once the saved one is removed
        monkeypatch.setattr(settings, "telegram_token", "456:OTHER")
        r = client.put("/api/telegram/settings", json={"token": "", "admin_chat_id": 77}, headers=H).json()
        assert r["token_from_env"] is True and r["bot_username"] == "other_bot"
        assert telegram_api.telegram_config()["token"] == "456:OTHER"
    finally:
        if old is None:
            db.execute("DELETE FROM settings WHERE key = 'telegram'")
        else:
            db.set_setting("telegram", old)


def test_unknown_telegram_accounts_learn_their_id_and_the_admin_hears_once(client, telegram):
    bot, api = telegram
    bot.admin_chat = 4242
    bot.handle(tg("/start", sender=5555, username="stranger"))
    reply, notice = api.sent[-2], api.sent[-1]
    assert reply["chat_id"] == 5555 and "Ваш Telegram ID: 5555" in reply["text"]
    assert notice["chat_id"] == 4242 and "@stranger" in notice["text"] and "5555" in notice["text"]
    assert data_of(notice, "Добавить") == "add:stranger"          # the owner adds them from the notice
    bot.handle_button(press("add:stranger", sender=4242, username="the_admin", message_id=len(api.sent)))
    assert api.screen["chat_id"] == 4242 and "Telegram: @stranger" in api.screen["text"] and api.screen["protect_content"] is True
    assert (4242, len(api.sent) - 1) in api.deleted
    sent = len(api.sent)
    bot.handle(tg("hello", sender=5555, username="stranger"))
    assert len(api.sent) == sent                      # one answer an hour: a flood gets no flood back
    bot.handle(tg("/start", sender=4242, username="the_admin"))     # the owner: the admin's menu
    assert api.screen["chat_id"] == 4242 and "Вы владелец сервера" in api.screen["text"] and "Все пользователи" in labels(api.screen)
    assert client.put("/api/clients/alice/telegram", json={"username": "stranger"}, headers=H).status_code == 200
    sent = len(api.sent)
    bot.handle(tg("/start", sender=5555, username="stranger"))
    assert {m["chat_id"] for m in api.sent[sent:]} == {5555}        # 5.8: the admin is not told of a first contact
    assert bot.bound_client(5555) == "alice"


def test_the_3x_ui_panel_is_linked_on_this_website(client):
    from app import xray
    state = TMP / "xui" / "openvpn-ui.json"
    assert xray.panel() is None and client.get("/api/me").json()["xui_url"] is None         # 3x-ui has not started: no link
    state.parent.mkdir(exist_ok=True)
    state.write_text(json.dumps({"base_path": "/AbC123xyz/", "token": "t"}))
    try:
        # A path: the session of this UI is on the host the page was opened at.
        assert xray.panel() == client.get("/api/me").json()["xui_url"] == "/AbC123xyz/"
    finally:
        state.unlink()


def test_telegram_api_uploads_a_photo_as_a_form():
    """sendPhoto with a file: a multipart form whose other fields Telegram reads as text or JSON."""
    import email.parser
    import email.policy
    import http.server
    import threading

    from app import telegram_bot
    got = {}

    class Telegram(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            form = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + body)
            got.update({part.get_param("name", header="content-disposition"): part.get_payload(decode=True) for part in form.iter_parts()})
            data = json.dumps({"ok": True, "result": {"message_id": 3}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Telegram)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        api = telegram_bot.Api("123:ABC", base=f"http://127.0.0.1:{server.server_port}")
        assert api.call("sendPhoto", chat_id=5, caption="QR", protect_content=True, files={"photo": ("qr.png", b"\x89PNG-data")}) == {"message_id": 3}
    finally:
        server.shutdown()
    assert got == {"chat_id": b"5", "caption": b"QR", "protect_content": b"true", "photo": b"\x89PNG-data"}


def test_telegram_bot_polls_and_answers_over_real_http():
    """The real Api and polling loop against a local stand-in for api.telegram.org: getUpdates
    carries its own "timeout" (the long poll), which must not collide with the HTTP timeout."""
    import http.server
    import threading
    import time

    from app import telegram_bot
    seen, first = [], [True]

    class Telegram(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
            method = self.path.rsplit("/", 1)[1]
            seen.append((method, body))
            if method == "getMe":
                result = {"username": "access_bot"}
            elif method == "getUpdates":
                result = [{"update_id": 7, "message": {"chat": {"id": 5, "type": "private"}, "text": "/start", "date": int(time.time()),
                                                       "from": {"id": 5, "username": "stranger"}}}] if first[0] else []
                first[0] = False
            else:
                result = {}
            data = json.dumps({"ok": True, "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Telegram)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    import contextlib
    import types

    class NoClients:           # no client has this Telegram account or username, no setting is saved
        def one(self, *args):
            return None

        def query(self, *args):
            return []

        def get_setting(self, key, default=None):
            return default

        def set_setting(self, key, value):
            pass

        @contextlib.contextmanager
        def tx(self):
            yield types.SimpleNamespace(execute=lambda *args: types.SimpleNamespace(fetchone=lambda: None))
    bot = telegram_bot.Bot(telegram_bot.Api("123:ABC", base=f"http://127.0.0.1:{server.server_port}"), NoClients(),
                           link=None, info=None)
    bot.start()
    try:
        for _ in range(50):
            if any(method == "sendMessage" for method, _ in seen) and \
                    any(method == "getUpdates" and body["timeout"] == 50 for method, body in seen):
                break
            time.sleep(0.1)
    finally:
        bot.stop()
        server.shutdown()
    polls = [body for method, body in seen if method == "getUpdates"]
    assert polls and polls[0]["timeout"] == 0 and polls[-1]["timeout"] == 50     # the backlog first, then the long poll
    replies = [body for method, body in seen if method == "sendMessage"]
    assert replies and replies[0]["chat_id"] == 5 and "Ваш Telegram ID: 5" in replies[0]["text"]
    assert any(method == "setMyCommands" for method, _ in seen)              # the "/" menu with Russian descriptions
