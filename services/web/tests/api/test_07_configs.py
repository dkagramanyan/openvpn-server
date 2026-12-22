"""One number of configs per client: relay devices and Xray keys together (2.11)."""
import re
import time

from app import pki, relay
from app.core import db

from .env import ACME_BASE, TMP, H, Phone, bound_download, data_of, fingerprint, labels, press, tg, urlsplit_path


def test_relay_devices_and_xray_keys_share_one_number(client, panel, tmp_path):
    info = client.get("/api/clients/alice/relay-devices").json()
    assert (info["used"], info["limit"], info["default_limit"], info["own_limit"]) == (0, 2, 2, None)
    first = client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    assert first.status_code == 200 and first.json()["link"].startswith("vless://") and "<svg" in first.json()["qr_svg"]
    bound_download(client)                           # a downloaded relay profile holds the second slot
    assert client.get("/api/clients/alice/relay-devices").json()["used"] == 2
    for refused in (client.post("/api/clients/alice/xray-keys", json={}, headers=H),
                    client.post("/api/clients/alice/relay.mobileconfig", headers=H),
                    client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H),
                    client.post("/api/clients/alice/share", json={"kind": "relay"}, headers=H)):
        assert refused.status_code == 409 and "remove one" in refused.json()["detail"], refused.text
    assert len(panel.clients) == 1                   # a refused key is never made in 3x-ui
    # The client's own number wins over the default; clearing it brings the default back.
    assert client.put("/api/clients/alice/config-limit", json={"limit": 3}, headers=H).json() == {"limit": 3, "own_limit": 3}
    second = client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    assert second.status_code == 200 and second.json()["link"] != first.json()["link"]
    assert client.post("/api/clients/alice/xray-keys", json={}, headers=H).status_code == 409
    listed = client.get("/api/clients/alice/relay-devices").json()
    assert listed["used"] == 3 and len(listed["xray_keys"]) == 2 and all(k["id"].startswith("alice~") for k in listed["xray_keys"])
    # A key can be shown again and removed; removing frees its slot.
    shown = {k["id"]: client.get(f"/api/clients/alice/xray-keys/{k['id']}").json()["link"] for k in listed["xray_keys"]}
    assert set(shown.values()) == {first.json()["link"], second.json()["link"]}
    key = listed["xray_keys"][0]["id"]
    assert client.delete(f"/api/clients/alice/xray-keys/{key}", headers=H).status_code == 200
    assert key not in panel.clients and client.get("/api/clients/alice/relay-devices").json()["used"] == 2
    assert client.get("/api/clients/alice/xray-keys/bob~123456").status_code == 400      # not this client's
    assert client.put("/api/clients/alice/config-limit", json={"limit": None}, headers=H).json()["limit"] == 2
    assert client.put("/api/clients/alice/config-limit", json={"limit": 3}).status_code == 403


def test_a_full_client_cannot_install_a_waiting_profile(client, panel, tmp_path):
    """Lowering the number, or filling it with keys, also stops profiles downloaded earlier."""
    _, code, device = bound_download(client)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    assert client.put("/api/clients/alice/config-limit", json={"limit": 1}, headers=H).status_code == 200
    response, _ = Phone(client, tmp_path / "phone").enrol(code, "relay-device-" + device)
    assert response.status_code == 403 and "Too many devices" in response.json()["detail"]
    client.put("/api/clients/alice/config-limit", json={"limit": 2}, headers=H)
    response, _ = Phone(client, tmp_path / "phone2").enrol(code, "relay-device-" + device)
    assert response.status_code == 200


def test_keys_made_before_or_outside_follow_the_panel(client, panel):
    from app import xray
    # The single key of 2.8-2.10 (email = the client name) counts as one config after a check.
    panel.clients["alice"] = {"email": "alice", "comment": xray.MARK, "enable": True, "expiryTime": 0}
    panel.clients["by-hand"] = {"email": "by-hand", "comment": "", "enable": True}
    xray.sync(db)
    listed = client.get("/api/clients/alice/relay-devices").json()
    assert [k["id"] for k in listed["xray_keys"]] == ["alice"] and listed["used"] == 1
    assert client.get("/api/clients/alice/xray-keys/alice").json()["link"].startswith("vless://uuid-alice@vpn.example.com")
    # Deleted in the panel: gone here, and its slot is free.
    del panel.clients["alice"]
    xray.sync(db)
    assert client.get("/api/clients/alice/relay-devices").json()["used"] == 0
    # Revoking the client removes every key of it, and only its own.
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    xray.forget(db, "alice")
    assert list(panel.clients) == ["by-hand"] and xray.keys(db, "alice") == []


def test_one_time_xray_link_at_the_limit(client, panel):
    link = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H).json()["url"]
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)     # used up after the link was made
    page = client.get(urlsplit_path(link) + "/download")
    assert page.status_code == 409 and "Слишком много устройств" in page.text
    assert len(panel.clients) == 2


def test_a_suspended_client_is_refused_everywhere_and_comes_back(client, panel, tmp_path, monkeypatch):
    """Suspend: OpenVPN sessions end, relay devices and Xray keys stop, links go; nothing is removed."""
    from app import core, xray
    killed = []
    monkeypatch.setattr(core.mgmt, "kill", lambda name: killed.append(name) or "SUCCESS")
    monkeypatch.setattr(xray, "ensure_rules", lambda db, tags: False)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    email = next(iter(panel.clients))
    _, code, device = bound_download(client)
    token, fp = "Bearer device:" + device, fingerprint(Phone(client, tmp_path / "phone").enrol(code, "relay-device-" + device)[1])
    assert relay.authorize(db, token, device=fp)["client"] == "alice"
    link = client.post("/api/clients/alice/share", json={"kind": "openvpn"}, headers=H).json()["url"]
    try:
        assert client.put("/api/clients/alice/suspend", json={"suspended": True}).status_code == 403
        r = client.put("/api/clients/alice/suspend", json={"suspended": True}, headers=H)
        assert r.status_code == 200 and killed == ["alice"] and (TMP / "suspended" / "alice").is_file()
        assert relay.authorize(db, token, device=fp) is None
        assert panel.clients[email]["enable"] is False
        xray.reconcile(db)                                      # the hourly check keeps it off
        assert panel.clients[email]["enable"] is False and email in panel.clients
        assert client.get(urlsplit_path(link)).status_code == 404
        assert client.post("/api/clients/alice/share", json={"kind": "openvpn"}, headers=H).status_code == 400
        assert client.get("/api/clients/alice").json()["suspended"] is True
        assert client.get("/api/clients/alice/relay-devices").json()["used"] == 2     # kept for the return
        r = client.put("/api/clients/alice/suspend", json={"suspended": False}, headers=H)
        assert r.status_code == 200 and not (TMP / "suspended" / "alice").exists()
        assert relay.authorize(db, token, device=fp)["client"] == "alice" and panel.clients[email]["enable"] is True
        kinds = [e["kind"] for e in client.get("/api/events").json()["events"]]
        assert "client_suspended" in kinds and "client_resumed" in kinds
    finally:
        pki.set_suspended("alice", False)


def test_bot_says_when_the_number_is_used_up(client, panel, telegram):
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    bot.handle_button(press("st:-:xray"))
    text = api.screen["text"]
    assert "/s/" not in text        # two single keys: the link would open nothing
    assert "Все места заняты: 2 из 2" in text and "администратор" not in text and "/p/" not in text
    # The way out is one tap: the device unused the longest.
    assert labels(api.screen)[0].startswith("Удалить «Xray от") and api.screen["reply_markup"]["inline_keyboard"][0][0]["style"] == "danger"
    assert labels(api.screen)[1:] == ["Попросить ещё место", "Подключить через OpenVPN", "Главное меню"]
    # A device that has the link may need it again: it is shown, with a word about new devices.
    db.execute("UPDATE xray_keys SET hwid = 'x' WHERE email = (SELECT min(email) FROM xray_keys)")
    bot.handle_button(press("st:-:xray"))
    assert "/s/" in api.screen["text"] and "Все места заняты: 2 из 2. Новое устройство не подключится" in api.screen["text"]
    assert "Попросить ещё место" in labels(api.screen)
    db.execute("UPDATE clients SET config_limit = 0 WHERE name = 'alice'")
    bot.handle_button(press("st:-:xray"))
    assert "вам не выданы" in api.screen["text"] and labels(api.screen) == ["Подключить через OpenVPN", "Главное меню"]


def test_an_unused_relay_link_is_shown_again_only_while_it_works(client, panel, telegram, monkeypatch):
    from app.settings import settings
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)

    def link():
        bot.handle_button(press("st:-:relay"))
        found = re.search(r"https://\S+/p/\S+", api.screen["text"])
        return found and found.group(0)

    url = link()
    made = next(iter(bot._made.values()))[1]
    assert url and link() == url and bot._links[1001] == (url, made)      # its QR code ends with the link
    monkeypatch.setattr(settings, "profile_base_url", "https://new.example.test")
    moved = link()
    assert moved.startswith("https://new.example.test/p/") and link() == moved
    for _ in range(2):
        assert client.post("/api/clients/alice/xray-keys", json={}, headers=H).status_code == 200
    assert link() is None and "Все места заняты: 2 из 2" in api.screen["text"]


def test_a_relay_profile_not_installed_yet_can_be_removed_and_reissued(client, panel, telegram, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", ACME_BASE)     # the telegram fixture sets its own
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    left = lambda: client.get("/api/clients/alice/relay-devices").json()["devices"]
    device = bound_download(client)[2]
    bot.handle_button(press(f"re:relay:{device}:y"))
    assert left() == [] and "новый профиль" in api.screen["text"] and "/p/" in api.screen["text"] and api.notes[-1] == "Старый удалён"
    device = bound_download(client)[2]
    bot.handle_button(press(f"rm:relay:{device}"))
    assert left() == [] and api.notes[-1] == "Удалено"
    device = bound_download(client)[2]
    assert client.delete(f"/api/clients/alice/relay-devices/{device}", headers=H).status_code == 200 and left() == []
    assert client.delete(f"/api/clients/alice/relay-devices/{device}", headers=H).status_code == 404


def test_bot_lists_configs_and_removes_one_after_asking(client, panel, telegram, tmp_path, monkeypatch):
    from app import auth
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", ACME_BASE)     # the telegram fixture sets its own
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    bot.handle(tg("/start"))
    bot.handle_button(press("home"))
    assert api.screen["text"].startswith("alice\n") and "Мои устройства: 0 из 2\n" in api.screen["text"]
    _, code, device = bound_download(client)
    db.set_setting("telegram_enrolled", str(int(time.time()) - 100))
    assert Phone(client, tmp_path / "phone").enrol(code, "relay-device-" + device)[0].status_code == 200
    # The bot says when the profile got installed, once.
    db.execute("UPDATE relay_devices SET enrolled_at = enrolled_at - 10 WHERE id = ?", (device,))
    bot.notice_enrolments()
    assert api.sent[-1]["chat_id"] == 1001 and "Apple Relay установлен" in api.text
    sent = len(api.sent)
    bot.notice_enrolments()
    assert len(api.sent) == sent
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    key = db.one("SELECT email FROM xray_keys WHERE client_name = 'alice'")["email"].partition("~")[2]
    bot.handle(tg("/devices"))
    message = api.screen
    assert "Мои устройства: 2 из 2\n" in message["text"] and "○ Apple Relay от" in message["text"] and "○ Xray от" in message["text"]
    assert [label.split(" от ")[0] for label in labels(message)] == \
        ["+ Подключить устройство", "Ключ Xray", "OpenVPN", "Apple Relay", "Xray", "Помощь"]
    buttons = [b for row in message["reply_markup"]["inline_keyboard"] for b in row]
    assert all(len(b["callback_data"].encode()) <= 64 for b in buttons)
    sent = len(api.sent)
    # A device's card; removing asks first, in the same message; "Нет" keeps everything.
    bot.handle_button(press(f"dv:xray:{key}"))
    assert "Тип: Xray" in api.edits[-1]["text"] and labels(api.edits[-1]) == ["Переименовать", "Перевыпустить", "Удалить", "Назад"]
    bot.handle_button(press(f"ask:xray:{key}", date=int(time.time()) - 600))     # a list of 10 minutes ago
    edit = api.edits[-1]
    assert edit["message_id"] == len(api.sent) and "Удалить «Xray от" in edit["text"] and labels(edit) == ["Да, удалить", "Нет"]
    assert edit["reply_markup"]["inline_keyboard"][0][0]["style"] == "danger" and api.notes[-1] == "Подтвердите удаление"
    confirm = data_of(edit, "Да, удалить")
    bot.handle_button(press("keep"))
    assert "Мои устройства" in api.edits[-1]["text"] and api.notes[-1] == "Ничего не удалено" and len(panel.clients) == 1
    # Someone else's button data cannot remove alice's config.
    bot.handle_button(press(confirm, sender=2002, username="mallory_tg"))
    assert len(panel.clients) == 1 and api.notes[-1] == "У вас нет доступа"
    bot.handle_button(press(confirm))
    assert panel.clients == {} and api.edits[-1]["text"].startswith("Удалено.") and ": 1 из 2" in api.edits[-1]["text"]
    assert api.notes[-1] == "Удалено"
    assert client.post("/api/clients/alice/xray-keys", json={}, headers=H).status_code == 200      # room again
    # A device gets a name of its own, typed as an answer.
    bot.handle_button(press(f"rn:relay:{device}"))
    assert "Пришлите название" in api.edits[-1]["text"]
    bot.handle({**tg("  iPhone   Анны "), "message_id": 77})
    assert (1001, 77) in api.deleted and api.edits[-1]["text"].startswith("Переименовано.\n\niPhone Анны")
    assert db.one("SELECT label FROM relay_devices WHERE id = ?", (device,))["label"] == "iPhone Анны"
    bot.handle(tg("/devices"))
    assert "○ iPhone Анны · Apple Relay" in api.screen["text"]
    sent = len(api.sent)
    # Reissue: the old profile stops at once and a link to a new one, for the same device, takes its place.
    bot.handle_button(press(f"re:relay:{device}"))
    assert "Перевыпустить «iPhone Анны»" in api.edits[-1]["text"] and "удалите старый профиль на устройстве" in api.edits[-1]["text"]
    bot.handle_button(press(f"re:relay:{device}:y"))
    assert client.get("/api/clients/alice/relay-devices").json()["devices"][0]["state"] == "revoked"
    assert api.edits[-1]["text"].startswith("iPhone Анны · новый профиль") and "/p/" in api.edits[-1]["text"]
    url = re.search(r"/p/(\S+)", api.edits[-1]["text"]).group(1)
    assert db.one("SELECT label FROM share_tokens WHERE token_hash = ?", (auth.token_hash(url),))["label"] == "iPhone Анны"
    # An old button pressed again changes nothing: the message shows what is left.
    edits = len(api.edits)
    bot.handle_button(press(f"rm:relay:{device}"))
    assert api.notes[-1] == "Уже удалено" and len(api.edits) == edits + 1 and ": 1 из 2" in api.edits[-1]["text"]
    assert len(api.sent) == sent and len(api.answered) == len(api.notes)      # no new messages; every press answered


def test_bot_home_shows_each_device_and_help_answers(client, panel, telegram, monkeypatch):
    from app import core, xray
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", ACME_BASE)     # the telegram fixture sets its own
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    email = db.one("SELECT email FROM xray_keys WHERE client_name = 'alice'")["email"]
    db.execute("UPDATE xray_keys SET label = 'Pixel' WHERE email = ?", (email,))
    bound_download(client)                                      # a relay profile, not installed yet
    live = core.collector.snapshot()
    live["clients"] = [{"cn": "alice", "proto": "udp"}]
    monkeypatch.setattr(core.collector, "snapshot", lambda: live)
    monkeypatch.setattr(xray, "online", lambda: {"alice": 1})
    monkeypatch.setattr(xray, "online_keys", lambda: {email})
    bot.handle(tg("/start"))
    bot.handle(tg("/start"))
    text = api.screen["text"]
    assert "Мои устройства: 2 из 2\n" in text and "● Pixel · Xray · в сети" in text
    assert "○ Apple Relay от" in text and "не установлен" in text and "● OpenVPN · в сети: 1" in text
    bot.handle_button(press("help"))
    assert labels(api.screen)[:2] == ["Не подключается", "Не открывается сайт или приложение"]
    bot.handle_button(press("hp:conn"))
    assert api.screen["text"].startswith("Не подключается\n\n1.") and labels(api.screen)[1:] == ["Назад", "Главное меню"]
    bot.handle_button(press("hp:about"))
    assert "всего их у вас до 2" in api.screen["text"] and "\nXray: приложение Happ" in api.screen["text"]
    bot.handle_button(press("hp:nothing"))
    assert api.notes[-1] == "Кнопка устарела"


def test_bot_hides_configs_when_nothing_is_counted(client, configured, telegram):
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    bot.handle(tg("/start"))
    bot.handle_button(press("home"))
    assert "Мои устройства\n" in api.screen["text"] and "Apple Relay и Xray" not in api.screen["text"]
    bot.handle(tg("/devices"))
    assert "○ OpenVPN" in api.screen["text"] and labels(api.screen) == ["+ Подключить устройство", "OpenVPN", "Помощь"]


def test_a_spent_link_gives_the_same_config_without_a_second_slot(client, panel):
    link = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H).json()["url"]
    first = client.get(urlsplit_path(link) + "/download")
    second = client.get(urlsplit_path(link) + "/download")
    assert first.status_code == second.status_code == 200 and first.text == second.text and "/s/" in first.text
    assert not panel.clients and client.get("/api/clients/alice/relay-devices").json()["used"] == 0     # the device takes the place, not the link
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    relay_link = client.post("/api/clients/alice/share", json={"kind": "relay"}, headers=H).json()["url"]
    a = client.get(urlsplit_path(relay_link) + "/download")
    b = client.get(urlsplit_path(relay_link) + "/download")
    assert a.status_code == b.status_code == 200 and a.content == b.content
    assert len([d for d in client.get("/api/clients/alice/relay-devices").json()["devices"] if d["state"] == "waiting"]) == 1
    # A link that could not be served stays unused: the next try works.
    full = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H)
    assert full.status_code == 409


def test_a_failed_download_leaves_the_link_usable(client, panel, monkeypatch):
    from app import share_links
    link = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H).json()["url"]
    real = share_links.xray_url
    monkeypatch.setattr(share_links, "xray_url", lambda name, request=None: (_ for _ in ()).throw(pki.PkiError("no link now")))
    assert client.get(urlsplit_path(link) + "/download").status_code == 400
    monkeypatch.setattr(share_links, "xray_url", real)
    assert client.get(urlsplit_path(link) + "/download").status_code == 200
