"""The client's one Xray link (/s/<token>) and the protocols behind it (5.9)."""
import base64
import json
import socket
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
    """3x-ui with the three protocols of a server from before 5.12, all on."""
    from app import xray
    monkeypatch.setattr(xray, "READY_MADE", {kind: made for kind, made in xray.READY_MADE.items() if kind != "tls"})
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_cert_domain", "relay.example.com")
    monkeypatch.setattr(xray, "ensure_rules", lambda db, tags: False)
    (tmp_path / "fullchain.pem").touch()
    monkeypatch.setattr(xray, "CERT_SEEN", tmp_path / "fullchain.pem")
    assert xray.add_missing("relay.example.com") == ["VLESS XHTTP, port 8448", "Hysteria2, port 8446"]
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
    assert servers(third) == ["Все места заняты: 2 из 2. Удалите старое устройство в боте и получите там новую ссылку"]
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
    assert load(client, "/s/nothing", "phone-0001").status_code == load(client, "/s/%00", "phone-0001").status_code == 404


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


def test_keys_follow_the_protocols_that_are_on_in_3x_ui(client, three):
    from app import xray
    path = link_path(client)
    load(client, path, "phone-0001")
    (email,) = three.clients
    three.inbounds[1]["enable"] = False
    three.inbounds.append({"id": 9, "remark": "mine", "port": 1080, "protocol": "mixed", "tag": "in-1080", "enable": True})     # no share links
    assert servers(load(client, path, "phone-0001")) == ["VLESS REALITY", "Hysteria2"] and sorted(three.on[email]) == [1, 3]
    three.inbounds[1]["enable"] = True
    xray.reconcile(db)              # the hourly check does the same for every key
    assert sorted(three.on[email]) == [1, 2, 3]
    info = client.get("/api/xray/settings").json()
    assert [i["title"] for i in info["inbounds"]] == ["VLESS REALITY", "VLESS REALITY XHTTP", "Hysteria2"] and info["missing"] == []
    for row in three.inbounds:
        row["enable"] = False
    refused = client.put("/api/xray/settings", json={"enabled": True}, headers=H)
    assert refused.status_code == 400 and "no protocol for clients that is on" in refused.json()["detail"] and sorted(three.on[email]) == [1, 2, 3]
    db.set_setting("xray", json.dumps({"enabled": True, "inbound_id": 1}))         # saved before 5.9
    assert xray.get_settings(db) == {"enabled": True}


def test_an_empty_3x_ui_gets_ready_made_protocols(client, panel, monkeypatch, tmp_path):
    from app import xray
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_cert_domain", "")
    monkeypatch.setattr(xray, "CERT_SEEN", tmp_path / "fullchain.pem")
    panel.inbounds.clear()
    db.execute("DELETE FROM settings WHERE key = 'xray'")
    with socket.socket() as taken:                          # another service has the port: the next one is used
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("127.0.0.1", 8448))
        taken.listen()
        assert client.put("/api/xray/settings", json={"enabled": True}, headers=H).json() == {"enabled": True}
    assert [(row["remark"], row["port"]) for row in panel.inbounds] == [("REALITY", 8445), ("XHTTP", 8449)]
    info = client.get("/api/xray/settings").json()
    assert "RELAY_CERT_DOMAIN" in info["note"] and info["missing"] == []
    monkeypatch.setattr(settings, "relay_cert_domain", "relay.example.com")
    assert "not there yet" in client.get("/api/xray/settings").json()["note"]
    (tmp_path / "fullchain.pem").touch()
    info = client.get("/api/xray/settings").json()
    assert info["note"] is None and info["missing"] == ["VLESS TLS", "Hysteria2"]
    assert client.post("/api/xray/protocols", json={}, headers=H).json() == {"added": ["VLESS TLS, port 8450", "Hysteria2, port 8446"]}
    _, xhttp, tls, hysteria = panel.inbounds
    reality = xhttp["stream"]["realitySettings"]
    assert reality["serverNames"] == ["site.example"] and reality["privateKey"] == "private"
    assert hysteria["stream"]["tlsSettings"]["certificates"][0]["keyFile"] == "/etc/xui-tls/privkey.pem"
    assert tls["security"] == "tls" and tls["stream"]["tlsSettings"]["serverName"] == "relay.example.com"
    assert [xray.title(t) for t in xray.targets()] == ["VLESS TLS", "VLESS REALITY", "VLESS REALITY XHTTP", "Hysteria2"]       # the first in the apps
    rule = next(r for r in panel.template["routing"]["rules"] if r.get("ruleTag"))
    assert rule["outboundTag"] == "blocked" and rule["inboundTag"] == [row["tag"] for row in panel.inbounds]   # no LAN on any of them
    # Off and on again, or one deleted in the panel: nothing is added by itself.
    del panel.inbounds[0]
    for on in (False, True):
        assert client.put("/api/xray/settings", json={"enabled": on}, headers=H).status_code == 200
    assert len(panel.inbounds) == 3 and client.get("/api/xray/settings").json()["missing"] == ["VLESS REALITY"]


@pytest.mark.parametrize("moment", ["before the lock", "after it"])
def test_a_device_removed_while_it_loads_the_link_stays_out(client, three, monkeypatch, moment):
    """The removal lands inside the request: before the key is looked up again, or after."""
    from app import xray, xray_link
    path = link_path(client)
    load(client, path, "phone-0001")
    (email,) = three.clients
    row = xray_link.find(db, path.removeprefix("/s/"))
    real, done = xray.key_links, []

    def removing(*args):
        if not done:
            done.append(xray_link.remove(db, "alice", email))
        return real(*args)
    if moment == "after it":
        monkeypatch.setattr(xray, "key_links", removing)
    else:                           # the row was read before the removal, the lock was waited for
        xray_link.remove(db, "alice", email)
    text, _ = xray_link.content(db, row, {"x-hwid": "phone-0001"})
    assert unquote(text).endswith(xray_link.NOTES["closed"]) and not three.clients


def test_a_known_device_gets_a_new_key_through_its_closed_link(client, three):
    """The certificate expired and was renewed: the keys were deleted meanwhile."""
    from app import xray
    path = link_path(client)
    load(client, path, "phone-0001")
    link_path(client, renew=True)
    three.clients.clear()
    xray.sync(db)
    assert not devices(client)
    assert len(servers(load(client, path, "phone-0001"))) == 3 and len(three.clients) == 1
    assert servers(load(client, path, "laptop-0002"))[0].startswith("Эта ссылка закрыта")
    # Removed in the UI it is known no more.
    (key,) = devices(client)
    client.delete(f"/api/clients/alice/xray-keys/{key['id']}", headers=H)
    assert servers(load(client, path, "phone-0001"))[0].startswith("Эта ссылка закрыта") and not three.clients


def test_a_key_made_half_way_takes_no_place(client, three, monkeypatch):
    from app import xray
    real = xray.call

    def failing(method, path, **kwargs):
        answer = real(method, path, **kwargs)
        if path == "panel/api/clients/add":
            raise xray.PkiError("3x-ui: one inbound failed")
        return answer
    path = link_path(client)
    with monkeypatch.context() as m:
        m.setattr(xray, "call", failing)
        assert load(client, path, "phone-0001").status_code == 503 and len(three.clients) == 1
    assert len(servers(load(client, path, "phone-0001"))) == 3
    assert len(three.clients) == len(devices(client)) == 1 and len(xray.keys(db, "alice")) == 1


def test_the_access_of_a_client_counts_in_xray_too(client, three, monkeypatch):
    from app import relay, xray
    monkeypatch.undo()                              # the real ensure_rules, against the fake panel
    monkeypatch.setattr(xray, "call", three)
    rules = lambda: {r["ruleTag"]: r.get("user") for r in three.template["routing"]["rules"] if r.get("ruleTag")}
    access = lambda guest: client.put("/api/clients/alice/access", json={"guest": guest}, headers=H).json()
    assert not relay.is_guest("alice")
    load(client, link_path(client), "phone-0001")
    assert rules()[xray.FULL_TAG] == list(three.clients) and len(three.clients) == 1 and three.restarts == 0      # the rule comes with the first key
    try:
        assert "Xray" in access(True)["note"] and list(rules()) == [xray.RULE_TAG] and three.restarts == 1    # open connections end
        access(True)
        assert three.restarts == 1
        access(False)
        assert xray.FULL_TAG in rules() and three.restarts == 1
        # A guest whose first key cannot get its rules gets no key.
        def down(method, path, *args, **kwargs):
            if path.startswith("panel/api/xray/"):
                raise pki.PkiError("3x-ui is not reachable")
            return three(method, path, *args, **kwargs)
        monkeypatch.setattr(xray, "call", down)
        assert "3x-ui did not answer" in access(True)["note"]
        assert load(client, link_path(client), "laptop-0002").status_code == 503 and len(devices(client)) == 1
        monkeypatch.setattr(xray, "call", three)
        xray.reconcile(db)                          # nobody was given it, and it is gone
        assert len(three.clients) == 1
    finally:
        pki.set_guest("alice", False)


def test_a_new_guest_loses_the_lan_also_while_xray_is_off_or_does_not_answer(client, three, monkeypatch):
    from app import xray
    monkeypatch.undo()
    monkeypatch.setattr(xray, "call", three)
    monkeypatch.setattr(xray, "lan_dns", lambda db: [])
    rules = lambda: [r.get("ruleTag") for r in three.template["routing"]["rules"]]
    access = lambda guest: client.put("/api/clients/alice/access", json={"guest": guest}, headers=H).json()
    load(client, link_path(client), "phone-0001")
    try:
        db.set_setting("xray", json.dumps({"enabled": False}))          # not offered any more: the key still works
        assert access(True)["xray_pending"] is False and xray.FULL_TAG not in rules() and three.restarts == 1
        access(False)
        def down(*args, **kwargs):
            raise pki.PkiError("3x-ui is not reachable")
        monkeypatch.setattr(xray, "call", down)
        assert access(True)["xray_pending"] is True
        xray.reconcile(db)
        monkeypatch.setattr(xray, "call", three)
        assert xray.FULL_TAG in rules() and three.restarts == 1
        for _ in range(2):                                              # the next check does it, with the restart, once
            xray.reconcile(db)
            assert xray.FULL_TAG not in rules() and three.restarts == 2
    finally:
        pki.set_guest("alice", False)


def test_only_keys_of_this_ui_open_the_lan(client, three, monkeypatch):
    from app import xray
    load(client, link_path(client), "phone-0001")
    (email,) = three.clients
    three.clients["alice"] = {**three.clients[email], "email": "alice", "comment": ""}      # made by hand in 3x-ui
    assert xray.full_users(db) == [email]


def test_a_link_with_another_public_port_is_kept(client, three, monkeypatch):
    """An inbound with a Host in 3x-ui: its link has the Host's port."""
    from app import xray
    real = xray.call
    monkeypatch.setattr(xray, "call", lambda method, path, **kwargs: [l.replace(":8445?", ":443?") for l in real(method, path, **kwargs)]
                        if "/clients/links/" in path else real(method, path, **kwargs))
    r = load(client, link_path(client), "phone-0001")
    assert servers(r) == ["VLESS REALITY", "VLESS REALITY XHTTP", "Hysteria2"]
    assert ":443?" in base64.b64decode(r.text).decode().splitlines()[0]


def test_ipv6_networks_of_the_host(monkeypatch):
    import io
    from app import xray
    zero, lan = "0" * 32, "2a00000100020003" + "0" * 16
    rows = [(lan, "40", zero, "00000001", "eth0"),                                      # the LAN
            ("2a000001000200030000000000000010", "80", zero, "80200001", "eth0"),       # this host's address
            (lan, "80", zero, "80100001", "eth0"),                                      # anycast
            ("fe80" + "0" * 28, "40", zero, "00000001", "eth0"), ("ff" + "0" * 30, "08", zero, "00000001", "eth0"),
            (zero, "00", "fe80" + "0" * 27 + "1", "00000003", "eth0"), (zero[:-1] + "1", "80", zero, "00000001", "lo")]
    text = "".join(f"{d} {n} {zero} 00 {hop} 00000100 00000001 00000000 {flags} {dev}\n" for d, n, hop, flags, dev in rows)
    monkeypatch.setattr(xray, "open", lambda path: io.StringIO(text), raising=False)
    assert xray._host_networks6() == {"2a00:1:2:3::/64"}


def test_one_ready_made_protocol_that_fails_does_not_stop_the_others(client, panel, monkeypatch, tmp_path):
    from app import xray
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_cert_domain", "relay.example.com")
    monkeypatch.setattr(xray, "CERT_SEEN", tmp_path / "fullchain.pem")

    def no_website():
        raise pki.PkiError("3x-ui found no website for REALITY")
    monkeypatch.setattr(xray, "_reality", no_website)
    panel.inbounds.clear()
    refused = client.post("/api/xray/protocols", json={}, headers=H)            # nothing could be added: the reason
    assert refused.status_code == 400 and "no website" in refused.json()["detail"]
    (tmp_path / "fullchain.pem").touch()
    assert client.post("/api/xray/protocols", json={}, headers=H).json() == {"added": ["VLESS TLS, port 8449", "Hysteria2, port 8446"]}
    assert client.get("/api/xray/settings").json()["missing"] == ["VLESS REALITY", "VLESS XHTTP"]


def test_a_client_is_suspended_while_all_protocols_are_off(client, three, monkeypatch):
    from app import xray
    load(client, link_path(client), "phone-0001")
    (email,) = three.clients
    for row in three.inbounds:
        row["enable"] = False
    monkeypatch.setattr(pki, "is_suspended", lambda name: True)
    xray.apply_suspension(db, "alice")
    assert three.clients[email]["enable"] is False and three.clients[email]["flow"] == "xtls-rprx-vision"
