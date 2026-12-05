"""Races on links and places, device expiry, keys by email, first use (2.13-3.0)."""
import json
import re
import threading
import time
import types

import pytest
from app import pki, relay
from app.core import db

from .env import ACME_BASE, H, Phone, _b64u, bound_download, fingerprint

DAY = 86400


class Peer:
    """The part of a request share_content reads."""
    client = types.SimpleNamespace(host="198.51.100.7")


class Later:
    """main's clock, some seconds ahead; sleeping is instant."""
    def __init__(self, seconds):
        self.seconds = seconds

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        return time.time() + self.seconds

    def sleep(self, seconds):
        pass


def run_threads(*targets):
    """Run the callables at once: [(result, None) or (None, exception)] in their order."""
    out = [None] * len(targets)

    def runner(i, target):
        try:
            out[i] = (target(), None)
        except BaseException as exc:
            out[i] = (None, exc)
    threads = [threading.Thread(target=runner, args=(i, t)) for i, t in enumerate(targets)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(15)
    return out


def no_removals():
    try:
        db.execute("DELETE FROM xray_removals")
    except psycopg_errors():
        pass        # before 2.13 there is no such table


def psycopg_errors():
    import psycopg
    return psycopg.Error


def share_token(client, kind):
    return client.post("/api/clients/alice/share", json={"kind": kind}, headers=H).json()["url"].rsplit("/p/", 1)[1]


@pytest.mark.parametrize("when", ["off", "down", "down, then a key", "off and down"])
def test_a_revoked_clients_xray_key_never_passes_to_a_reused_name(client, panel, monkeypatch, when):
    from app import xray
    monkeypatch.setattr(xray, "ensure_rule", lambda tag: False)
    xray.link(db, "alice")
    (old,) = panel.clients

    def down(*args, **kwargs):
        raise pki.PkiError("3x-ui is not reachable: connection refused")
    try:
        if "off" in when:
            db.set_setting("xray", json.dumps({"enabled": False, "inbound_id": 1}))
        if "down" in when:
            monkeypatch.setattr(xray, "call", down)
        xray.forget(db, "alice")        # revoked,
        xray.forget(db, "alice")        # and the name given to a new certificate
        monkeypatch.setattr(xray, "call", panel)
        if when == "off and down":
            xray.reconcile(db)          # 3x-ui answers again, Xray still off: the key goes all the same
            assert old not in panel.clients
        db.set_setting("xray", json.dumps({"enabled": True, "inbound_id": 1}))
        if when != "down, then a key":
            xray.reconcile(db)
            assert old not in panel.clients and xray.keys(db, "alice") == []
        xray.link(db, "alice")          # the new alice's first key
        assert old not in panel.clients and [k["id"] for k in xray.keys(db, "alice")] == list(panel.clients)
    finally:
        no_removals()


def slow_add(panel):
    def call(method, path, body=None, form=None, host=None):
        if path == "panel/api/clients/add":
            time.sleep(0.3)
        return panel(method, path, body, form, host)
    return call


def test_two_xray_keys_at_once_take_one_place(client, panel, monkeypatch):
    from app import configs, xray
    configs.set_override(db, "alice", 1)
    monkeypatch.setattr(xray, "call", slow_add(panel))
    results = run_threads(lambda: xray.link(db, "alice"), lambda: xray.link(db, "alice"))
    assert sorted(type(e).__name__ for _, e in results) == ["ConfigLimit", "NoneType"], results
    assert len(panel.clients) == 1 and configs.used(db, "alice") == 1


def test_an_xray_key_and_a_relay_profile_at_once_take_one_place(client, panel, monkeypatch):
    from app import configs, xray
    configs.set_override(db, "alice", 1)
    monkeypatch.setattr(xray, "call", slow_add(panel))

    def relay_a_moment_later():
        time.sleep(0.1)
        return relay.profile(db, "alice")
    results = run_threads(lambda: xray.link(db, "alice"), relay_a_moment_later)
    assert [e is None for _, e in results].count(True) == 1, results
    assert configs.used(db, "alice") == 1


def test_two_relay_downloads_at_once_take_one_place(client, bound):
    from app import configs
    configs.set_override(db, "alice", 1)
    results = run_threads(lambda: relay.profile(db, "alice"), lambda: relay.profile(db, "alice"))
    assert sorted(type(e).__name__ for _, e in results) == ["ConfigLimit", "NoneType"], results
    assert configs.used(db, "alice") == 1


def test_a_key_issued_while_the_key_list_is_read_is_kept(client, panel, monkeypatch):
    from app import xray
    listing, release = threading.Event(), threading.Event()

    def call(method, path, body=None, form=None, host=None):
        answer = panel(method, path, body, form, host)
        if path == "panel/api/clients/list" and threading.current_thread().name == "sync":
            listing.set()
            release.wait(5)             # the list as it was, answered late
        return answer
    monkeypatch.setattr(xray, "call", call)
    syncing = threading.Thread(target=xray.sync, args=(db,), name="sync")
    syncing.start()
    assert listing.wait(5)
    issued = []
    issuing = threading.Thread(target=lambda: issued.append(xray.link(db, "alice")))
    issuing.start()
    issuing.join(1)
    release.set()
    syncing.join(5)
    issuing.join(5)
    assert issued and [k["id"] for k in xray.keys(db, "alice")] == list(panel.clients)


def test_a_profile_that_cannot_be_signed_holds_no_place(client, bound, monkeypatch):
    from app import configs
    monkeypatch.setattr(relay, "sign_profile", lambda *a, **k: (_ for _ in ()).throw(pki.PkiError("signer down")))
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).status_code == 400
    assert client.get("/p/" + share_token(client, "relay") + "/download").status_code == 400
    assert client.get("/api/clients/alice/relay-devices").json()["devices"] == [] and configs.used(db, "alice") == 0


def test_a_waiting_second_fetch_gets_the_file_when_the_first_fails(client, panel, monkeypatch):
    from app import share_links, xray
    token = share_token(client, "xray")
    real, go, calls = xray.link, threading.Event(), []

    def link(db_, name, label=None):
        calls.append(name)
        if len(calls) == 1:
            go.wait(5)
            raise pki.PkiError("3x-ui is not reachable")
        return real(db_, name)
    monkeypatch.setattr(xray, "link", link)

    def second():
        time.sleep(0.3)
        return share_links.share_content(token, "alice", "xray", Peer)

    def fail_first():
        time.sleep(0.8)
        go.set()
    (_, first), (content, error), _ = run_threads(lambda: share_links.share_content(token, "alice", "xray", Peer), second, fail_first)
    assert isinstance(first, pki.PkiError) and error is None, error
    assert content.startswith(b"vless://") and len(panel.clients) == 1


def test_a_link_whose_first_fetch_died_works_again_later(client, panel, monkeypatch):
    from app import share_links, xray
    token = share_token(client, "xray")
    real, stuck, calls = xray.link, threading.Event(), []

    def link(db_, name, label=None):
        calls.append(name)
        if len(calls) == 1:
            stuck.wait(10)              # the request that spent the link never comes back (the UI stopped)
            raise pki.PkiError("gone")
        return real(db_, name)
    monkeypatch.setattr(xray, "link", link)
    first = threading.Thread(target=run_threads, args=(lambda: share_links.share_content(token, "alice", "xray", Peer),))
    first.start()
    time.sleep(0.3)
    try:
        monkeypatch.setattr(share_links, "time", Later(300))
        again = client.get(f"/p/{token}/download")
        assert again.status_code == 200 and "vless://" in again.text
    finally:
        stuck.set()
        first.join(5)
    # The dead request ending late does not make the link unused again.
    assert client.get(f"/p/{token}/download").text == again.text and len(panel.clients) == 1


def test_a_served_link_stays_spent_after_its_grace(client, panel, monkeypatch):
    from app import share_links
    token = share_token(client, "xray")
    assert client.get(f"/p/{token}/download").status_code == 200
    db.execute("UPDATE share_tokens SET served_until = ? WHERE served_until IS NOT NULL", (int(time.time()) - 1,))
    db.rollup()
    monkeypatch.setattr(share_links, "time", Later(300))
    assert client.get(f"/p/{token}/download").status_code == 404 and len(panel.clients) == 1


def test_a_reused_name_starts_with_the_default_number_and_no_devices(client, monkeypatch):
    from app import configs, pki
    for stub in ("create_client", "set_guest", "set_static_ip"):
        monkeypatch.setattr(pki, stub, lambda *args, **kwargs: None)
    monkeypatch.setattr(pki, "list_clients", lambda *args, **kwargs: {})
    configs.set_override(db, "carol", 5)
    # The earlier carol was revoked outside the UI (bin/revoke.sh): her phone was never removed here.
    db.execute("INSERT INTO relay_devices (id, client_name, code_hash, created_at, expires_at, enrolled_at, fingerprint) "
               "VALUES ('carol-phone-1', 'carol', 'carol-code', 1, 2, 1, ?)", ("cd" * 32,))
    try:
        assert client.post("/api/clients", json={"name": "carol"}, headers=H).status_code in (201, 404)
        assert configs.override(db, "carol") is None
        assert db.query("SELECT id FROM relay_devices WHERE client_name = 'carol'") == []
    finally:
        db.execute("DELETE FROM relay_devices WHERE client_name = 'carol'")
        db.execute("DELETE FROM clients WHERE name = 'carol'")
        no_removals()


def test_acme_slows_down_a_flood_but_never_a_phone(client, bound, tmp_path):
    from app import configs
    from app.api import acme as acme_api
    configs.set_override(db, "alice", 10)
    try:
        for i in range(4):          # four phones behind one address, one after another
            _, code, device = bound_download(client)
            assert Phone(client, tmp_path / f"p{i}").enrol(code, "relay-device-" + device)[0].status_code == 200
        answers = [client.post("/acme/new-account", content=b"{}") for _ in range(60)]
        limited = [a for a in answers if a.status_code == 429]
        assert limited and limited[0].json()["type"] == "urn:ietf:params:acme:error:rateLimited"
        assert int(limited[0].headers["retry-after"]) > 0 and limited[0].headers["replay-nonce"]
    finally:
        limiter = getattr(acme_api, "acme_limiter", None)
        if limiter:
            limiter._state.clear()


def test_two_phones_finishing_at_once_get_one_place(client, bound, tmp_path, monkeypatch):
    from app import configs, relay_devices
    from app.api import acme as acme_api
    finals = []
    for i in range(2):
        _, code, device = bound_download(client)
        phone = Phone(client, tmp_path / f"p{i}")
        phone.kid = phone.post("/acme/new-account", {}).headers["location"]
        order = phone.post("/acme/new-order", {"identifiers": [{"type": "permanent-identifier", "value": code}]}).json()
        challenge = phone.post(order["authorizations"][0].removeprefix(ACME_BASE), None).json()["challenges"][0]
        assert phone.post(challenge["url"].removeprefix(ACME_BASE), {}).json()["status"] == "valid"
        path = order["finalize"].removeprefix(ACME_BASE)
        finals.append((path.removeprefix("/acme/"), phone.jws(path, {"csr": _b64u(phone.csr("x"))}).encode()))
    configs.set_override(db, "alice", 1)        # one place left for the two phones
    issue = relay_devices.issue
    monkeypatch.setattr(relay_devices, "issue", lambda *args: (time.sleep(0.3), issue(*args))[1])
    results = run_threads(*[lambda r=r, b=b: acme_api.acme_handle(r, b) for r, b in finals])
    assert sorted(e is None for _, e in results) == [False, True], results
    assert relay_devices.active_count(db, "alice") == 1


def test_lowering_the_number_keeps_installed_devices_and_refuses_new_ones(client, bound, tmp_path):
    devices = []
    for i in range(2):
        _, code, device = bound_download(client)
        response, chain = Phone(client, tmp_path / f"p{i}").enrol(code, "relay-device-" + device)
        assert response.status_code == 200
        devices.append(("Bearer device:" + device, fingerprint(chain)))
    assert client.put("/api/clients/alice/config-limit", json={"limit": 1}, headers=H).status_code == 200
    assert all(relay.authorize(db, token, device=fp) for token, fp in devices)
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).status_code == 409


def test_devices_not_seen_for_the_set_days_are_removed(client):
    from app import relay_devices
    now = int(time.time())
    rows = {"seen-recently": (now - 90 * DAY, None, now - DAY), "seen-long-ago": (now - 90 * DAY, None, now - 40 * DAY),
            "never-seen-old": (now - 40 * DAY, None, None), "never-seen-new": (now - 2 * DAY, None, None),
            "removed-before": (now - 90 * DAY, now - 50 * DAY, None)}
    with db.tx() as conn:
        for device, (enrolled, revoked, seen) in rows.items():
            conn.execute("INSERT INTO relay_devices (id, client_name, code_hash, created_at, expires_at, enrolled_at, revoked_at) "
                         "VALUES (?, 'ina', ?, ?, ?, ?, ?)", (device, "code-" + device, enrolled, enrolled + 7 * DAY, enrolled, revoked))
            if seen:
                conn.execute("INSERT INTO relay_sessions (id, grp, client_name, credential_id, transport, started_at, last_seen, "
                             "sampled_at, active, accepted, denied, failed, bytes_up, bytes_down, uncounted) "
                             "VALUES (?, ?, 'ina', ?, 'http2', ?, ?, ?, 0, 1, 0, 0, 0, 0, 0)",
                             ("s:" + device, "s:" + device, "device:" + device, seen - 60, seen, seen))
        conn.execute("INSERT INTO relay_devices (id, client_name, code_hash, created_at, expires_at) "
                     "VALUES ('waiting-old', 'ina', 'code-waiting', ?, ?)", (now - 40 * DAY, now + DAY))
    try:
        assert relay_devices.expire_inactive(db, 0, now) == []          # 0 = off
        removed = relay_devices.expire_inactive(db, 30, now)
        assert sorted(removed) == [("ina", "never-seen-old", now - 40 * DAY), ("ina", "seen-long-ago", now - 40 * DAY)]
        assert {d["id"]: d["state"] for d in relay_devices.listing(db, "ina")} == {
            "seen-recently": "active", "seen-long-ago": "revoked", "never-seen-old": "revoked",
            "never-seen-new": "active", "removed-before": "revoked", "waiting-old": "waiting"}
        assert relay_devices.expire_inactive(db, 30, now) == []         # once
    finally:
        db.execute("DELETE FROM relay_devices WHERE client_name = 'ina'")
        db.execute("DELETE FROM relay_sessions WHERE client_name = 'ina'")


def test_a_phone_unused_for_the_set_days_loses_its_profile(client, bound, tmp_path, monkeypatch):
    from app import core
    from app.api import devices as devices_api
    notes = []
    monkeypatch.setattr(core.bot, "notify_admin", notes.append)
    monkeypatch.setattr(type(core.bot), "configured", property(lambda self: True))
    assert client.get("/api/relay/settings").json()["inactive_days"] == 30
    for wrong in (-1, 366):
        assert client.put("/api/relay/settings", json={"inactive_days": wrong}, headers=H).status_code == 422
    _, code, device = bound_download(client)
    response, chain = Phone(client, tmp_path / "phone").enrol(code, "relay-device-" + device)
    token, fp = "Bearer device:" + device, fingerprint(chain)
    db.execute("UPDATE relay_devices SET enrolled_at = enrolled_at - 31 * 86400 WHERE id = ?", (device,))
    assert client.put("/api/relay/settings", json={"inactive_days": 0}, headers=H).json()["inactive_days"] == 0
    devices_api.expire_relay_devices()
    assert relay.authorize(db, token, device=fp) and notes == []        # 0 = off
    assert client.put("/api/relay/settings", json={"inactive_days": 30}, headers=H).status_code == 200
    told = []
    monkeypatch.setattr(core.bot, "notify_client", lambda name, text: told.append((name, text)) or True)
    db.execute("DELETE FROM relay_sessions WHERE client_name = 'quiet-check'")
    if (db.one("SELECT MAX(last_seen) AS t FROM relay_sessions")["t"] or 0) < time.time() - 86400:
        devices_api.expire_relay_devices()                                     # the relay reported nothing for a day
        assert relay.authorize(db, token, device=fp) and notes == [] and told == []
    now = int(time.time())
    db.execute("INSERT INTO relay_sessions (id, grp, client_name, credential_id, transport, started_at, last_seen, "
               "sampled_at, active, accepted, denied, failed, bytes_up, bytes_down, uncounted) "
               "VALUES ('quiet-check', 'quiet-check', 'quiet-check', 'x', 'http2', ?, ?, ?, 0, 1, 0, 0, 0, 0, 0)", (now, now, now))
    try:
        devices_api.expire_relay_devices()
    finally:
        db.execute("DELETE FROM relay_sessions WHERE client_name = 'quiet-check'")
    assert relay.authorize(db, token, device=fp) is None
    assert client.get("/api/clients/alice/relay-devices").json()["devices"][0]["state"] == "revoked"
    assert configs_used(client) == 0 and len(notes) == 1 and "alice" in notes[0]
    assert len(told) == 1 and told[0][0] == "alice" and "30 дн." in told[0][1]
    events = client.get("/api/events").json()["events"]
    assert any(e["kind"] == "relay_device_revoked" and e["client_name"] == "alice" and device in e["detail"] for e in events)


def configs_used(client):
    return client.get("/api/clients/alice/relay-devices").json()["used"]


def test_client_actions_read_one_client_not_all(client, monkeypatch):
    listed = next(c for c in client.get("/api/clients").json()["clients"] if c["name"] == "alice")
    calls, real = [], db.session_stats_by_client
    monkeypatch.setattr(db, "session_stats_by_client", lambda *args, **kwargs: calls.append(args + tuple(kwargs.values())) or real(*args, **kwargs))
    detail = client.get("/api/clients/alice").json()
    assert calls == [("alice",)]
    assert {k: detail[k] for k in listed if k not in ("spark", "top_section")} == \
        {k: v for k, v in listed.items() if k not in ("spark", "top_section")}
    assert client.get("/api/clients/nobody").status_code == 404


class FakeSmtp:
    """A plain SMTP server on loopback that keeps what it was sent (no TLS, no login)."""
    def __init__(self):
        import socketserver
        outer = self
        self.messages = []

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                say = lambda line: self.wfile.write(line.encode() + b"\r\n")
                say("220 fake")
                mail = {"to": [], "data": b""}
                while line := self.rfile.readline():
                    verb = line[:4].upper()
                    if verb in (b"EHLO", b"HELO"):
                        say("250 fake")
                    elif verb == b"MAIL":
                        say("250 ok")
                    elif verb == b"RCPT":
                        mail["to"].append(line.decode().split(":", 1)[1].strip().strip("<>"))
                        say("250 ok")
                    elif verb == b"DATA":
                        say("354 go")
                        while (chunk := self.rfile.readline()) != b".\r\n":
                            mail["data"] += chunk
                        outer.messages.append(mail)
                        mail = {"to": [], "data": b""}
                        say("250 queued")
                    elif verb == b"QUIT":
                        say("221 bye")
                        return
                    else:
                        say("250 ok")

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_mail_settings_keep_the_password_write_only(client):
    body = {"host": "smtp.example.test", "port": 587, "security": "starttls", "username": "vpn", "password": "secret-1",
            "sender": "VPN@Example.TEST", "sender_name": "VPN"}
    r = client.put("/api/mail/settings", json=body, headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["password_set"] and "password" not in r.json() and r.json()["sender"] == "VPN@example.test"
    assert client.put("/api/mail/settings", json={**body, "password": None}, headers=H).json()["password_set"]
    assert json.loads(db.get_setting("mail"))["password"] == "secret-1"          # None kept it
    assert "secret-1" not in client.get("/api/mail/settings").text
    assert client.put("/api/mail/settings", json={**body, "sender": "not an address"}, headers=H).status_code == 400
    assert client.put("/api/mail/settings", json={**body, "host": "smtp://x"}, headers=H).status_code == 400
    db.execute("DELETE FROM settings WHERE key = 'mail'")


def test_keys_go_by_email_with_one_time_links(client, monkeypatch):
    from app import bot_service, telegram_bot
    from app.settings import settings
    smtp = FakeSmtp()
    try:
        assert client.post("/api/clients/alice/email", json={"to": "a@example.test", "kinds": ["openvpn"]}, headers=H).status_code == 400   # not set up
        client.put("/api/mail/settings", json={"host": "127.0.0.1", "port": smtp.port, "security": "none",
                                               "sender": "vpn@example.test"}, headers=H)
        monkeypatch.setattr(settings, "profile_base_url", "https://get.example.test")
        assert client.post("/api/clients/alice/email", json={"to": "not-an-address", "kinds": ["openvpn"]}, headers=H).status_code == 400
        assert client.post("/api/clients/old/email", json={"to": "a@example.test", "kinds": ["openvpn"]}, headers=H).status_code == 400   # expired
        r = client.post("/api/clients/alice/email", json={"to": "Alice@Example.TEST", "kinds": ["openvpn"], "hours": 24}, headers=H)
        assert r.status_code == 200, r.text
        assert r.json()["to"] == "Alice@example.test" and r.json()["sent"] == ["openvpn"]
        assert len(smtp.messages) == 1 and smtp.messages[0]["to"] == ["Alice@example.test"]
        text = smtp.messages[0]["data"].decode()
        import email as email_lib
        message = email_lib.message_from_string(text)
        content = message.get_payload(decode=True).decode()
        url = re.search(r"https://get\.example\.test/p/\S+", content).group(0)
        assert "OpenVPN:" in content and "alice" in content
        path = url.removeprefix("https://get.example.test")
        cookies = dict(client.cookies)
        client.cookies.clear()
        try:
            assert client.get(path).status_code == 200 and client.get(path + "/download").status_code == 200   # a working link
        finally:
            client.cookies.update(cookies)
        events = db.query("SELECT detail FROM events WHERE kind = 'keys_emailed' AND client_name = 'alice'")
        assert events and "Alice@example.test" in events[-1]["detail"]
        # From the bot: every kind the client may use, through the same path.
        sent = bot_service.BotAdmin().email("alice", "b@example.test", {"username": "telegram:@owner"})
        assert sent["sent"][0] == "openvpn" and smtp.messages[-1]["to"] == ["b@example.test"]
        with pytest.raises(telegram_bot.Refused):
            bot_service.BotAdmin().email("alice", "nope", {"username": "telegram:@owner"})
    finally:
        smtp.close()
        db.execute("DELETE FROM settings WHERE key = 'mail'")


def test_first_use_of_each_key_is_reported_once(client):
    from app import key_usage
    now = int(time.time())
    db.execute("DELETE FROM key_usage")
    db.execute("DELETE FROM settings WHERE key = ?", (key_usage.SEEDED,))
    db.execute("INSERT INTO vpn_sessions (client_name, connected_at, last_seen) VALUES ('alice', ?, ?)", (now - 60, now))
    sent = []
    # The first look records what was used before the upgrade, without a message.
    assert key_usage.check(db, sent.append) == [] and sent == []
    assert db.one("SELECT 1 FROM key_usage WHERE kind = 'openvpn' AND client_name = 'alice'")

    def relay_session(credential):
        db.execute("INSERT INTO relay_sessions (id, grp, client_name, credential_id, transport, started_at, last_seen, sampled_at, "
                   "active, accepted, denied, failed, bytes_up, bytes_down, uncounted) VALUES (?, 'g', 'alice', ?, 'http3', ?, ?, ?, "
                   "0, 1, 0, 0, 0, 0, 0)", (credential + str(now), credential, now - 5, now, now))

    relay_session("device:test-1")
    new = key_usage.check(db, sent.append)
    assert [(i["kind"], i["key"], i["client"]) for i in new] == [("relay", "device:test-1", "alice")] and len(sent) == 1
    assert key_usage.message(sent[0]) == "Ключ начал работать: alice, Apple Relay."
    assert key_usage.check(db, sent.append) == [] and len(sent) == 1          # once
    event = db.query("SELECT detail FROM events WHERE kind = 'key_first_used' AND client_name = 'alice'")[-1]
    assert event["detail"] == "Apple Relay"
    # A renewed certificate is a new OpenVPN profile: its first connection is reported again.
    db.execute("DELETE FROM key_usage WHERE kind = 'openvpn'")
    assert [i["kind"] for i in key_usage.check(db, sent.append)] == ["openvpn"]
    # A message that cannot be sent does not stop the look, and the key stays recorded.
    relay_session("device:test-2")
    assert len(key_usage.check(db, lambda item: 1 / 0)) == 1
    db.execute("DELETE FROM relay_sessions WHERE credential_id LIKE 'device:test-%'")
    db.execute("DELETE FROM vpn_sessions WHERE client_name = 'alice' AND cid IS NULL")
