"""The client's one Xray link (/s/<token>) and the protocols behind it (5.9)."""
import base64
import json
import threading
from urllib.parse import unquote

import pytest
from app import pki
from app.core import db, limiter

from .env import H

APP = {"user-agent": "Happ/3.0", "accept": "*/*"}


@pytest.fixture(autouse=True)
def clean():
    yield
    limiter._state.clear()
    db.execute("DELETE FROM events WHERE kind LIKE 'xray%'")


@pytest.fixture
def three(panel, monkeypatch, tmp_path):
    """3x-ui with all three protocols, all chosen."""
    from app import xray
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_cert_domain", "relay.example.com")
    monkeypatch.setattr(xray, "ensure_rule", lambda tags: False)
    (tmp_path / "fullchain.pem").touch()
    monkeypatch.setattr(xray, "CERT_SEEN", tmp_path / "fullchain.pem")
    for kind, port in (("xhttp", 8446), ("hysteria2", 8446)):
        xray.add_protocol(db, kind, port, "relay.example.com")
    return panel


def link_path(client, renew=False):
    r = client.post("/api/clients/alice/xray-link", json={"renew": renew}, headers=H)
    assert r.status_code == 200, r.text
    return "/s/" + r.json()["url"].rsplit("/s/", 1)[1]


def load(client, path, hwid=None, **headers):
    return client.get(path, headers={**APP, **({"x-hwid": hwid} if hwid else {}), **headers})


def servers(response):
    assert response.status_code == 200, response.text
    return [unquote(line.partition("#")[2]) for line in base64.b64decode(response.text).decode().splitlines()]


def devices(client):
    return [k for k in client.get("/api/clients/alice/relay-devices").json()["xray_keys"] if k["device"]]


def test_every_device_gets_its_own_key_on_every_protocol(client, three):
    path = link_path(client)
    first = load(client, path, "phone-0001", **{"x-device-model": "iPhone 15"})
    assert servers(first) == ["VLESS REALITY", "VLESS REALITY XHTTP", "Hysteria2"]
    assert base64.b64decode(first.headers["profile-title"].removeprefix("base64:")).decode() == "VPN · alice"
    assert first.headers["cache-control"] == "no-store" and first.headers["profile-update-interval"] == "6"
    assert "expire=" in first.headers["subscription-userinfo"]
    assert load(client, path, "phone-0001").text == first.text and len(three.clients) == 1         # an update, not a new device
    second = load(client, path, "laptop-0002")
    assert second.text != first.text and len(three.clients) == 2
    listed = devices(client)
    assert {d["label"] for d in listed} == {"iPhone 15", None} and all(d["last_seen"] for d in listed)
    assert all(three.on[d["id"]] == [1, 2, 3] for d in listed)
    stored = json.dumps(db.query("SELECT * FROM xray_keys"))
    assert "phone-0001" not in stored                                # only a hash of the ID is kept
    # Both places are taken: the third device is told so in the app, and gets no key.
    third = load(client, path, "tablet-0003")
    assert servers(third) == ["Все места заняты: 2 из 2. Удалите старое устройство в боте"]
    assert third.headers["x-hwid-limit"] == "true" and len(three.clients) == 2
    assert load(client, path, "phone-0001").text == first.text       # the others are not disturbed


def test_a_removed_device_does_not_come_back_with_the_old_link(client, three):
    path = link_path(client)
    phone, laptop = load(client, path, "phone-0001"), load(client, path, "laptop-0002")
    key = next(d["id"] for d in devices(client) if f"uuid-{d['id']}@" in base64.b64decode(phone.text).decode())
    assert client.delete(f"/api/clients/alice/xray-keys/{key}", headers=H).status_code == 200
    assert key not in three.clients
    assert servers(load(client, path, "phone-0001"))[0].startswith("Эта ссылка закрыта") and len(three.clients) == 1
    assert load(client, path, "laptop-0002").text == laptop.text     # the other device keeps the old link
    new = link_path(client)
    assert new != path and link_path(client) == new
    assert len(servers(load(client, new, "phone-0001"))) == 3 and len(devices(client)) == 2


def test_a_new_link_closes_the_old_one_for_new_devices_only(client, three):
    old = link_path(client)
    phone = load(client, old, "phone-0001")
    new = link_path(client, renew=True)
    assert new != old and load(client, old, "phone-0001").text == phone.text == load(client, new, "phone-0001").text
    assert servers(load(client, old, "laptop-0002"))[0].startswith("Эта ссылка закрыта") and len(three.clients) == 1


def test_an_app_without_a_device_id_gets_a_message_and_a_browser_the_page(client, three):
    path = link_path(client)
    for r in (load(client, path), load(client, path, "x")):
        assert servers(r)[0].startswith("Включите отправку HWID") and r.headers["x-hwid-not-supported"] == "true"
    page = client.get(path, headers={"accept": "text/html,*/*"})
    assert page.headers["content-type"].startswith("text/html") and "happ://add/" in page.text and "vless://" not in page.text
    assert client.get(path, headers={"accept": "text/html", "X-OpenVPN-Portal-Only": "1"}).status_code == 200      # the public website host
    assert not three.clients
    assert load(client, "/s/nothing", "phone-0001").status_code == 404


def test_no_access_and_no_panel_give_no_list(client, three, monkeypatch):
    from app import relay, xray
    path = link_path(client)
    load(client, path, "phone-0001")
    with monkeypatch.context() as m:
        m.setattr(pki, "is_suspended", lambda name: True)
        assert load(client, path, "phone-0001").status_code == 403
    with monkeypatch.context() as m:
        m.setattr(relay, "eligible", lambda name: None)
        assert load(client, path, "phone-0001").status_code == 403
    with monkeypatch.context() as m:
        m.setattr(xray, "call", lambda *a, **k: (_ for _ in ()).throw(pki.PkiError("3x-ui is not reachable: refused")))
        r = load(client, path, "phone-0001")
        assert r.status_code == 503 and "3x-ui" not in r.text
        assert load(client, path, "laptop-0002").status_code == 503
    assert len(devices(client)) == 1                                 # a failed try holds no place
    xray.forget(db, "alice")
    assert load(client, path, "phone-0001").status_code == 404       # revoked: the link is gone
    db.execute("DELETE FROM xray_removals")


def test_a_key_3x_ui_lost_is_made_again(client, three):
    from app import xray
    path = link_path(client)
    load(client, path, "phone-0001")
    three.clients.clear()
    assert len(servers(load(client, path, "phone-0001"))) == 3 and len(three.clients) == len(devices(client)) == 1
    three.clients.clear()
    xray.sync(db)                                                    # the hourly check saw it first
    assert len(servers(load(client, path, "phone-0001"))) == 3 and len(three.clients) == 1


def test_one_device_asking_twice_at_once_is_one_device(client, three):
    path = link_path(client)
    out = []
    threads = [threading.Thread(target=lambda: out.append(load(client, path, "phone-0001").text)) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    assert len(out) == 4 and len(set(out)) == 1 and len(three.clients) == 1


def test_keys_follow_the_chosen_protocols(client, three):
    from app import xray
    path = link_path(client)
    load(client, path, "phone-0001")
    (email,) = three.clients
    saved = client.put("/api/xray/settings", json={"enabled": True, "inbound_ids": [3, 1]}, headers=H)
    assert saved.status_code == 200 and saved.json()["inbound_ids"] == [3, 1]
    assert sorted(three.on[email]) == [1, 3]
    assert servers(load(client, path, "phone-0001")) == ["Hysteria2", "VLESS REALITY"]
    assert client.put("/api/xray/settings", json={"enabled": True, "inbound_ids": [9]}, headers=H).status_code == 400
    # One deleted in the panel is left out; settings saved before 5.9 name one.
    three.inbounds = [row for row in three.inbounds if row["id"] != 3]
    assert servers(load(client, path, "phone-0001")) == ["VLESS REALITY"]
    db.set_setting("xray", json.dumps({"enabled": True, "inbound_id": 1}))
    assert xray.get_settings(db) == {"enabled": True, "inbound_ids": [1]}


def test_protocols_are_made_from_the_page(client, panel, monkeypatch, tmp_path):
    from app import xray
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_cert_domain", "")
    refused = client.post("/api/xray/protocols", json={"kind": "hysteria2", "port": 8446}, headers=H)
    assert refused.status_code == 400 and "RELAY_CERT_DOMAIN" in refused.json()["detail"] and len(panel.inbounds) == 1
    monkeypatch.setattr(settings, "relay_cert_domain", "relay.example.com")
    refused = client.post("/api/xray/protocols", json={"kind": "hysteria2", "port": 8446}, headers=H)
    assert refused.status_code == 400 and "not there yet" in refused.json()["detail"] and len(panel.inbounds) == 1
    (tmp_path / "fullchain.pem").touch()
    monkeypatch.setattr(xray, "CERT_SEEN", tmp_path / "fullchain.pem")
    for kind, port in (("xhttp", 8447), ("hysteria2", 8446)):
        r = client.post("/api/xray/protocols", json={"kind": kind, "port": port}, headers=H)
        assert r.status_code == 200, r.text
    assert r.json()["inbound_ids"] == [1, 2, 3]
    xhttp, hysteria = panel.inbounds[1:]
    reality = xhttp["stream"]["realitySettings"]
    assert reality["serverNames"] == ["site.example"] and reality["privateKey"] == "private"
    assert hysteria["stream"]["tlsSettings"]["certificates"][0]["keyFile"] == "/etc/xui-tls/privkey.pem"
    rule = next(r for r in panel.template["routing"]["rules"] if r.get("ruleTag"))
    assert rule["outboundTag"] == "blocked" and rule["inboundTag"] == [row["tag"] for row in panel.inbounds]   # no LAN on any of them
    for bad in ({"kind": "trojan", "port": 1}, {"kind": "xhttp", "port": 0}):
        assert client.post("/api/xray/protocols", json=bad, headers=H).status_code == 422
