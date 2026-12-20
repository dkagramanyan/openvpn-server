"""A revoked or deleted client frees its Telegram account, email address and name (5.8)."""
import shutil
import subprocess

import pytest

from app import pki
from app.core import db

from .env import TMP, H, issue, ossl, tg

PKI = TMP / "pki"


def revoke_cert(name, reason=None):
    """What bin/revoke.sh does, with openssl (the tests have no easy-rsa)."""
    cert = PKI / "issued" / f"{name}.crt"
    ossl("ca", "-batch", "-config", str(PKI / "ca.cnf"), "-revoke", str(cert))
    serial = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-serial"], check=True,
                            capture_output=True, text=True).stdout.strip().split("=")[1]
    shutil.move(cert, PKI / "revoked" / "certs_by_serial" / f"{serial}.crt")


@pytest.fixture
def people(client, monkeypatch):
    """dave and erin with valid certificates; gone has an expired one."""
    monkeypatch.setattr(pki, "revoke_client", revoke_cert)
    monkeypatch.setattr(pki, "remove_client", lambda name: None)
    names = ("dave", "erin", "gone")
    for name in names:
        issue(PKI, name, "client", "20200101000000Z" if name == "gone" else "20260101000000Z",
              "20210101000000Z" if name == "gone" else "20360101000000Z")
    yield names
    for name in names:
        (PKI / "issued" / f"{name}.crt").unlink(missing_ok=True)
        db.execute("DELETE FROM clients WHERE name = ?", (name,))
        db.execute("DELETE FROM events WHERE client_name = ?", (name,))
    for path in (PKI / "revoked" / "certs_by_serial").glob("*.crt"):
        if (pki.cert_info(path) or {}).get("cn") in names:
            path.unlink()


def put_telegram(client, name, username):
    return client.put(f"/api/clients/{name}/telegram", json={"username": username}, headers=H)


def row(client, name):
    return next(r for r in client.get("/api/clients").json()["clients"] if r["name"] == name)


def test_a_revoked_clients_telegram_goes_to_the_next_client(client, telegram, people):
    bot, _ = telegram
    assert put_telegram(client, "dave", "@shared_tg").status_code == 200
    bot.handle(tg("/start", sender=5005, username="Shared_TG"))
    assert row(client, "dave")["telegram"] == {"username": "shared_tg", "linked": True, "name": "Alice"}
    assert put_telegram(client, "erin", "shared_tg").status_code == 400         # dave still has access
    assert client.post("/api/clients/dave/revoke", json={}, headers=H).status_code == 200
    assert row(client, "dave")["telegram"] == {"username": "", "linked": False, "name": ""}
    assert put_telegram(client, "dave", "shared_tg").status_code == 400         # it cannot take it back
    assert put_telegram(client, "erin", "shared_tg").status_code == 200
    bot.handle(tg("/start", sender=5005, username="Shared_TG"))
    assert bot.bound_client(5005) == "erin"
    assert db.one("SELECT detail FROM events WHERE kind = 'telegram_released' AND client_name = 'dave'")["detail"] == "@shared_tg"


def test_an_invitation_of_a_revoked_client_is_void(client, telegram, people):
    bot, _ = telegram
    put_telegram(client, "dave", "")                                            # makes its row
    token = bot.start_link("dave").split("start=")[1]
    client.post("/api/clients/dave/revoke", json={}, headers=H)
    bot.handle(tg("/start " + token, sender=5006, username="invited_tg"))
    assert bot.bound_client(5006) is None


@pytest.mark.parametrize("way", ["startup", "web", "bot"])
def test_a_client_revoked_outside_the_ui_frees_its_telegram(client, telegram, people, monkeypatch, way):
    """Also clients revoked before 5.8, which kept their account."""
    from app import bot_service
    from app.clients_view import release_telegram
    put_telegram(client, "dave", "shared_tg")
    db.execute("UPDATE clients SET telegram_id = 5005 WHERE name = 'dave'")
    revoke_cert("dave")
    if way == "startup":
        release_telegram()
    elif way == "web":
        assert put_telegram(client, "erin", "shared_tg").status_code == 200
    else:
        monkeypatch.setattr(bot_service, "_create_client", lambda body, user: None)
        db.execute("INSERT INTO clients (name, created_at) VALUES ('erin', 1) ON CONFLICT DO NOTHING")
        assert bot_service.bot_add_client("erin", "shared_tg") == "erin"
    assert db.one("SELECT telegram, telegram_id FROM clients WHERE name = 'dave'") == {"telegram": None, "telegram_id": None}


def test_expired_clients_and_an_unreadable_pki_keep_the_telegram(client, telegram, people, monkeypatch):
    from app.clients_view import release_telegram
    put_telegram(client, "gone", "gone_tg")                                     # expired: it can be renewed
    put_telegram(client, "dave", "dave_tg")
    release_telegram()
    monkeypatch.setattr(pki, "list_clients", lambda hidden: {})
    release_telegram()
    assert {r["telegram"] for r in db.query("SELECT telegram FROM clients WHERE name IN ('gone', 'dave')")} == {"gone_tg", "dave_tg"}


@pytest.mark.parametrize("name", ["dave", "gone"])
def test_delete_revokes_first_and_frees_the_telegram(client, telegram, people, name):
    put_telegram(client, name, "shared_tg")
    assert client.delete(f"/api/clients/{name}").status_code == 403             # no CSRF header
    assert client.delete(f"/api/clients/{name}", headers=H).status_code == 200
    assert not (PKI / "issued" / f"{name}.crt").exists()                        # revoked, not only hidden
    assert client.get(f"/api/clients/{name}").status_code == 404
    assert name not in {r["name"] for r in client.get("/api/clients").json()["clients"]}
    assert put_telegram(client, "erin", "shared_tg").status_code == 200
    kinds = [e["kind"] for e in db.query("SELECT kind FROM events WHERE client_name = ? ORDER BY id", (name,))]
    assert kinds[-3:] == ["telegram_released", "client_revoked", "client_deleted"]


def test_a_failed_revocation_deletes_nothing(client, telegram, people, monkeypatch):
    def broken(name, reason=None):
        raise pki.PkiError("easy-rsa failed")
    put_telegram(client, "dave", "shared_tg")
    monkeypatch.setattr(pki, "revoke_client", broken)
    assert client.delete("/api/clients/dave", headers=H).status_code == 400
    assert row(client, "dave")["state"] == "valid" and row(client, "dave")["telegram"]["username"] == "shared_tg"


def test_the_list_shows_the_last_address_links_went_to(client, telegram, people):
    put_telegram(client, "dave", "")
    created = db.one("SELECT created_at FROM clients WHERE name = 'dave'")["created_at"]
    for ts, to in ((created - 5, "earlier@example.test"), (created, "first@example.test"), (created, "last@example.test")):
        db.execute("INSERT INTO events (ts, kind, client_name, detail) VALUES (?, 'keys_emailed', 'dave', ?)", (ts, f"{to}: openvpn, valid 72 h"))
    assert row(client, "dave")["email"] == "last@example.test" and row(client, "erin")["email"] == ""
    assert client.get("/api/clients/dave").json()["email"] == "last@example.test"
    db.execute("UPDATE clients SET created_at = ? WHERE name = 'dave'", (created + 10,))     # made again: someone else
    assert row(client, "dave")["email"] == ""
