"""Fixtures of the API tests. client: one signed-in admin session for the whole package."""
import json
import shutil

import pytest

from .env import ACME_BASE, TMP, FakePanel, FakeTelegram, H  # first: the environment before the app is imported
from app import pki, relay  # noqa: E402
from app.core import db  # noqa: E402
from app.main import app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="package")
def client():
    with TestClient(app) as c:
        r = c.post("/api/login", json={"username": "admin", "password": "test-password"}, headers=H)
        assert r.status_code == 200, r.text
        yield c
    shutil.rmtree(TMP, ignore_errors=True)


@pytest.fixture(autouse=True)
def relay_dns(monkeypatch):
    """The DNS servers the relay settings checks ask: answers[server] = (rcode, addresses), or
    None for no answer; any other server answers with a public address."""
    from app import relay_checks
    answers = {}
    public = (0, ["93.184.215.14"])
    monkeypatch.setattr(relay_checks, "ask", lambda server, name: answers.get(server, public))
    monkeypatch.setattr(relay_checks, "system_lookup", lambda host: answers.get("system", public))
    return answers


# Relay API behavior, including identity lifecycle and credential boundaries.


@pytest.fixture
def configured(client):
    old = relay.get_settings(db)
    body = {"enabled": True, "url": "https://relay.example.com:8443"}
    response = client.put("/api/relay/settings", json=body, headers=H)
    assert response.status_code == 200
    yield response.json()
    db.set_setting("apple_relay", json.dumps(old))
    relay.revoke(db, "alice")


@pytest.fixture
def telegram(client, monkeypatch):
    from app import bot_service, core, telegram_bot
    from app.core import limiter
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", "https://vpn.example.test")
    api = FakeTelegram()
    bot = telegram_bot.Bot(api, db, link=bot_service.bot_link, info=bot_service.bot_info,
                           configs=bot_service.bot_configs, remove=bot_service.bot_remove_config,
                           add_client=bot_service.bot_add_client, admin=bot_service.BotAdmin(),
                           rename=bot_service.bot_rename_config)
    bot.username = "access_bot"
    monkeypatch.setattr(core, "bot", bot)
    yield bot, api
    client.put("/api/clients/alice/telegram", json={"username": ""}, headers=H)
    limiter._state.clear()


@pytest.fixture
def xray_on(monkeypatch):
    from app import xray
    old = db.get_setting("xray")
    db.set_setting("xray", json.dumps({"enabled": True, "inbound_id": 1}))
    monkeypatch.setattr(xray, "link", lambda db, name, label=None: f"vless://uuid@vpn.example.test:8445?pbk=QRkey&sid=1#{name}<x>")
    yield
    if old is None:
        db.execute("DELETE FROM settings WHERE key = 'xray'")
    else:
        db.set_setting("xray", old)


@pytest.fixture
def bound(client, configured, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", ACME_BASE)
    monkeypatch.setattr(relay, "device_self_test", lambda db, config: None)
    response = client.put("/api/relay/settings", json={**configured, "devices": True, "device_limit": 2}, headers=H)
    assert response.status_code == 200, response.text
    yield response.json()
    from app import relay_devices
    relay_devices.forget(db, "alice")
    db.execute("DELETE FROM xray_keys")
    db.execute("UPDATE clients SET config_limit = NULL")


@pytest.fixture
def panel(client, bound, monkeypatch):
    from app import xray
    fake = FakePanel()
    old = db.get_setting("xray")
    db.set_setting("xray", json.dumps({"enabled": True, "inbound_id": 1}))
    monkeypatch.setattr(xray, "call", fake)
    monkeypatch.setattr(pki, "get_remote", lambda: {"host": "vpn.example.com", "remotes": []})
    yield fake
    if old is None:
        db.execute("DELETE FROM settings WHERE key = 'xray'")
    else:
        db.set_setting("xray", old)
