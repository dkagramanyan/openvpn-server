"""End-to-end API tests against a throwaway PKI built with openssl (no easy-rsa needed)."""
import copy
import hashlib
import json
import plistlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ui"))

# settings is a module-level singleton: the environment must be in place before app.main is imported.
TMP = Path(tempfile.mkdtemp(prefix="ovpn-ui-test-"))
os.environ.update({
    "OPENVPN_DIR": str(TMP), "OVPN_BIN_DIR": str(ROOT / "bin"), "OVPN_LOG_DIR": str(TMP / "log"),
    "EASYRSA_DIR": "/nonexistent", "MGMT_PORT": "1", "OPENVPN_ADMIN_PASSWORD": "test-password",
    "OVPN_UI_POLL_INTERVAL": "60", "HOME_SUB": "192.0.2.0/24",
})

CA_CNF = """
[ca]
default_ca = easyrsa
[easyrsa]
dir = {pki}
database = $dir/index.txt
new_certs_dir = $dir/certs_by_serial
serial = $dir/serial
certificate = $dir/ca.crt
private_key = $dir/private/ca.key
default_md = sha256
unique_subject = no
policy = pol
x509_extensions = client
[pol]
commonName = supplied
[client]
basicConstraints = CA:FALSE
extendedKeyUsage = clientAuth
[server]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
"""


def ossl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def issue(pki, name, ext, start, end):
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pki / "private" / f"{name}.key"))
    ossl("req", "-new", "-key", str(pki / "private" / f"{name}.key"), "-subj", f"/CN={name}",
         "-out", str(pki / "reqs" / f"{name}.req"))
    ossl("ca", "-batch", "-config", str(pki / "ca.cnf"), "-extensions", ext, "-startdate", start, "-enddate", end,
         "-in", str(pki / "reqs" / f"{name}.req"), "-out", str(pki / "issued" / f"{name}.crt"), "-notext")


def build_env():
    pki = TMP / "pki"
    for d in ("private", "reqs", "issued", "certs_by_serial", "revoked/certs_by_serial"):
        (pki / d).mkdir(parents=True)
    for d in ("config", "clients", "staticclients", "db", "log"):
        (TMP / d).mkdir()
    (pki / "ca.cnf").write_text(CA_CNF.format(pki=pki))
    (pki / "index.txt").write_text("")
    (pki / "serial").write_text("1000\n")
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(pki / "private" / "ca.key"))
    ossl("req", "-x509", "-new", "-key", str(pki / "private" / "ca.key"), "-subj", "/CN=Test CA", "-days", "3650",
         "-out", str(pki / "ca.crt"))
    issue(pki, "server", "server", "20260101000000Z", "20360101000000Z")
    issue(pki, "alice", "client", "20260101000000Z", "20360101000000Z")
    issue(pki, "old", "client", "20200101000000Z", "20210101000000Z")
    issue(pki, "bob", "client", "20260101000000Z", "20360101000000Z")
    # revoke bob the way easy-rsa does: index entry -> R, certificate moved under revoked/
    ossl("ca", "-batch", "-config", str(pki / "ca.cnf"), "-revoke", str(pki / "issued" / "bob.crt"),
         "-crl_reason", "keyCompromise")
    serial = subprocess.run(["openssl", "x509", "-in", str(pki / "issued" / "bob.crt"), "-noout", "-serial"],
                            check=True, capture_output=True, text=True).stdout.strip().split("=")[1]
    shutil.move(pki / "issued" / "bob.crt", pki / "revoked" / "certs_by_serial" / f"{serial}.crt")
    ossl("ca", "-batch", "-config", str(pki / "ca.cnf"), "-gencrl", "-crldays", "180", "-out", str(pki / "crl.pem"))
    (pki / "ta.key").write_text("#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n"
                                "00\n-----END OpenVPN Static key V1-----\n")
    # Pin the listening sockets so the tests do not depend on the
    # deployment-specific values in the repository's server.conf.
    conf = re.sub(r"(?m)^\s*local\s+.*\n", "", (ROOT / "server.conf.example").read_text())
    conf = conf.replace("proto udp\n", "proto udp\nlocal * 1197 udp\nlocal * 1196 tcp\n", 1)
    conf += 'push "route 203.0.113.0 255.255.255.0"\npush "route 10.9.0.0 255.255.255.0"\n'
    (TMP / "server.conf").write_text(conf)
    shutil.copy(ROOT / "config" / "client.conf.example", TMP / "config" / "client.conf")
    (TMP / "clients" / "oath.secrets").write_text("alice:3132333435363738393031323334353637383930\n")


build_env()

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app, db  # noqa: E402
from app import pki, relay  # noqa: E402

H = {"X-Requested-With": "fetch"}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        r = c.post("/api/login", json={"username": "admin", "password": "test-password"}, headers=H)
        assert r.status_code == 200, r.text
        yield c
    shutil.rmtree(TMP, ignore_errors=True)


def test_login_requires_csrf_header_and_password(client):
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        assert client.get("/api/me").status_code == 401
        assert client.post("/api/login", json={"username": "admin", "password": "test-password"}).status_code == 403
        assert client.post("/api/login", json={"username": "admin", "password": "wrong"}, headers=H).status_code == 401
        assert client.get("/api/clients").status_code == 401
    finally:
        client.cookies.update(cookies)
    assert client.get("/api/me").json()["username"] == "admin"


def test_login_is_throttled_per_user_and_per_address(client, monkeypatch):
    from app import auth
    from app.main import limiter
    cookies = dict(client.cookies)
    client.cookies.clear()
    post = lambda user, pw: client.post("/api/login", json={"username": user, "password": pw}, headers=H).status_code
    try:
        # one user name: the sixth attempt has to wait, even with the right password
        limiter._state.clear()
        assert [post("admin", "wrong") for _ in range(5)] == [401] * 5
        assert post("admin", "test-password") == 429
        # one address trying many names: stopped as well, so it cannot fill the table of counters;
        # an unknown name costs the server a password check like a known one
        limiter._state.clear()
        checked = []
        monkeypatch.setattr(auth, "verify_unknown_user", checked.append)
        codes = [post(f"user{i}", "x") for i in range(25)]
        assert codes == [401] * 20 + [429] * 5 and len(checked) == 20
        assert post("admin", "test-password") == 429
        # a successful login clears the counters of its address
        limiter._state.clear()
        assert [post("admin", "wrong") for _ in range(3)] == [401] * 3
        assert post("admin", "test-password") == 200 and not limiter._state
    finally:
        limiter._state.clear()
        client.cookies.clear()
        client.cookies.update(cookies)
    assert client.get("/api/me").json()["username"] == "admin"
    rows = [e for e in client.get("/api/events?limit=1000").json()["events"] if e["kind"] == "login_failed"]
    assert len(rows) == 1 + 5 + 20 + 3      # attempts that had to wait are not logged


def test_every_route_needs_a_session_and_every_change_the_csrf_header(client):
    from fastapi.routing import APIRoute
    from app.main import app, limiter
    public = {"/healthz", "/", "/portal", "/p/{token}", "/p/{token}/download"}
    # ACME for device-bound relay profiles: phones authenticate with signed requests (JWS), not sessions.
    acme = {"/acme/directory", "/acme/new-nonce", "/acme/{resource:path}"}
    cookies = dict(client.cookies)
    seen = 0
    try:
        for route in app.routes:
            if not isinstance(route, APIRoute):
                continue
            path = route.path.replace("{name}", "alice").replace("{which}", "server").replace("{token}", "x")
            for method in route.methods:
                seen += 1
                client.cookies.update(cookies)
                if method != "GET" and route.path not in acme:     # no header: refused whoever asks
                    assert client.request(method, path, json={}).status_code == 403, (method, path)
                client.cookies.clear()
                r = client.request(method, path, json={}, headers=H)
                if route.path == "/api/relay/authorize":
                    assert r.status_code == 403  # machine endpoint requires a relay bearer credential
                elif route.path in public or route.path in acme or route.path in ("/api/logout", "/api/portal/logout"):
                    assert r.status_code != 401, (method, path)
                elif route.path in ("/api/login", "/api/portal/login"):
                    assert r.status_code == 422, (method, path)      # an empty body
                else:
                    assert r.status_code == 401, (method, path)
    finally:
        limiter._state.clear()
        client.cookies.clear()
        client.cookies.update(cookies)
    assert seen > 35


def test_clients_listing(client):
    rows = {r["name"]: r for r in client.get("/api/clients").json()["clients"]}
    assert rows["alice"]["state"] == "valid" and rows["alice"]["tfa"] is True
    assert rows["old"]["state"] == "expired" and rows["old"]["days_left"] < 0
    assert rows["bob"]["state"] == "revoked" and rows["bob"]["cert"]["reason"] == "keyCompromise"
    assert "server" not in rows
    d = client.get("/api/clients/alice?tz=3600").json()
    assert d["tfa_uri"].startswith("otpauth://totp/OpenVPN:alice?") and d["sessions"] == []
    assert len(d["daily"]) in (30, 31)
    assert client.get("/api/clients/alice/tfa/qr.svg").headers["content-type"].startswith("image/svg+xml")
    assert client.get("/api/clients/nobody").status_code == 404
    assert client.get("/api/clients/bad%20name").status_code == 400


def test_overview_all_range_is_short(client):
    r = client.get("/api/overview?range=all&tz=0")
    assert r.status_code == 200, r.text
    data = r.json()
    assert len(data["series"]) <= 3
    assert data["counts"] == {"valid": 1, "expiring": 0, "expired": 1, "revoked": 1}
    assert any("unreachable" in w for w in data["warnings"])
    assert client.get("/api/overview?range=bogus").status_code == 400


UDP, TCP = {"port": "1197", "proto": "udp"}, {"port": "1196", "proto": "tcp"}


def test_profile_download_and_remote(client):
    r = client.get("/api/clients/alice/ovpn")
    assert r.status_code == 200
    assert "<cert>" in r.text and "verify-x509-name server name" in r.text and "auth-user-pass" in r.text
    assert client.get("/api/clients/old/ovpn").status_code == 200   # expired but still issued
    assert client.get("/api/clients/bob/ovpn").status_code == 404
    # one remote per listening socket, UDP first; ports default to the listening ones
    r = client.put("/api/settings", json={"host": "vpn.example.org"}, headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["remote"] == {"host": "vpn.example.org", "remotes": [UDP, TCP]}
    assert r.json()["listen"] == [UDP, TCP]
    profile = client.get("/api/clients/alice/ovpn").text
    assert "remote vpn.example.org 1197 udp\nremote vpn.example.org 1196 tcp\n" in profile
    assert "\nproto " not in profile and "server-poll-timeout 10" in profile
    # a forwarded public port per protocol; protocols can not be added from here
    r = client.put("/api/settings", json={"host": "vpn.example.org", "ports": {"tcp": 443, "sctp": 9}}, headers=H)
    assert r.json()["remote"]["remotes"] == [UDP, {"port": "443", "proto": "tcp"}]
    assert client.put("/api/settings", json={"host": "bad host"}, headers=H).status_code == 400
    assert client.put("/api/settings", json={"host": "h", "ports": {"udp": 70000}}, headers=H).status_code == 400


def test_port_mismatch_warns_and_protocols_follow_server_conf(client):
    # profiles dial 443/tcp while OpenVPN listens on 1196/tcp
    warns = client.get("/api/overview?range=today").json()["warnings"]
    assert any("443/tcp" in w and "1196/tcp" in w for w in warns), warns

    # dropping the TCP socket from server.conf drops the TCP remote from every profile
    conf = client.get("/api/server/config/server").json()["content"]
    r = client.put("/api/server/config/server", json={"content": conf.replace("local * 1196 tcp\n", "")}, headers=H)
    assert r.status_code == 200 and r.json()["restart_required"] is True
    assert client.get("/api/settings").json()["remote"]["remotes"] == [UDP]
    assert "1196 tcp" not in client.get("/api/clients/alice/ovpn").text and "443" not in client.get("/api/clients/alice/ovpn").text
    assert any(e["kind"] == "remote_changed" and "udp" in (e["detail"] or "")
               for e in client.get("/api/events").json()["events"])

    # and back: the TCP remote returns with the listening port
    client.put("/api/server/config/server", json={"content": conf}, headers=H)
    assert client.get("/api/settings").json()["remote"]["remotes"] == [UDP, TCP]
    assert "remote vpn.example.org 1196 tcp" in client.get("/api/clients/alice/ovpn").text


def test_delete_requires_revocation(client):
    assert client.delete("/api/clients/alice", headers=H).status_code == 400
    assert client.delete("/api/clients/old", headers=H).status_code == 400
    r = client.delete("/api/clients/bob", headers=H)
    assert r.status_code == 200, r.text
    assert "bob" not in {r["name"] for r in client.get("/api/clients").json()["clients"]}
    assert client.get("/api/clients/bob").status_code == 404


def test_notes_static_ip_and_config(client):
    assert client.put("/api/clients/alice/note", json={"note": " laptop "}, headers=H).json() == {"note": "laptop"}
    assert client.put("/api/clients/alice/static-ip", json={"ip": "10.8.0.100"}, headers=H).status_code == 200
    assert (TMP / "staticclients" / "alice").read_text() == "ifconfig-push 10.8.0.100 255.255.255.0\n"
    # invalid, outside the subnet, the server itself, the dynamic pool, the guest range, taken by alice
    for ip in ("300.1.1.1", "10.8.0.07", "10.8.1.9", "10.8.0.1", "10.8.0.50", "10.8.0.140", "10.8.0.100"):
        r = client.put("/api/clients/old/static-ip", json={"ip": ip}, headers=H)
        assert r.status_code == 400, ip
    assert "alice" in r.json()["detail"]
    row = client.get("/api/clients/alice").json()
    assert row["note"] == "laptop" and row["static_ip"] == "10.8.0.100" and row["guest"] is False
    # a static IP left over from 1.1 (separate guest subnet) is flagged on the dashboard
    (TMP / "staticclients" / "alice").write_text("ifconfig-push 10.8.1.9 255.255.255.0\n")
    assert any("alice (10.8.1.9)" in w for w in client.get("/api/overview").json()["warnings"])
    (TMP / "staticclients" / "alice").unlink()
    r = client.post("/api/clients", json={"name": "old"}, headers=H)
    assert r.status_code == 409 and "renew" in r.json()["detail"]
    conf = client.get("/api/server/config/server").json()["content"]
    r = client.put("/api/server/config/server", json={"content": conf.replace("management ", "#management ")}, headers=H)
    assert r.status_code == 400
    assert client.get("/api/server/config/nope").status_code == 400
    # a mistyped network in server.conf is reported by OpenVPN, not by a broken dashboard
    (TMP / "server.conf").write_text(conf.replace("server 10.8.0.0 255.255.255.0", "server 10.8.0.0 255.255.300.0"))
    assert client.get("/api/overview").status_code == 200
    assert client.put("/api/clients/alice/static-ip", json={"ip": "10.8.0.100"}, headers=H).status_code == 200
    (TMP / "staticclients" / "alice").unlink()
    (TMP / "server.conf").write_text(conf)
    s = client.get("/api/server").json()
    assert s["pki"]["ca"]["cn"] == "Test CA" and s["pki"]["crl"]["revoked"] == 1 and s["listen"] == [UDP, TCP]
    assert client.post("/api/server/restart", headers=H).status_code == 503   # no OpenVPN here
    events = client.get("/api/events").json()["events"]
    assert {"login", "client_deleted", "profile_downloaded", "remote_changed", "static_ip_set"} <= {e["kind"] for e in events}


def test_config_editor_refuses_lines_that_run_programs(client):
    def save(which, content):
        return client.put(f"/api/server/config/{which}", json={"content": content}, headers=H)

    conf = client.get("/api/server/config/server").json()["content"]
    assert "client-connect /opt/app/bin/client-access.sh" in conf and save("server", conf).status_code == 200
    for line in ("up /tmp/x.sh", "--up /tmp/x.sh", '"up" /tmp/x.sh', "u\\p /tmp/x.sh", "plugin /tmp/x.so",
                 "script-security 3", "log-append /etc/openvpn/fw-rules.sh", "setenv PATH /tmp",
                 "setenv opt up /tmp/x.sh", "client-connect /tmp/x.sh", "config /tmp/other.conf",
                 "dns-updown /tmp/x.sh", "tls-crypt-v2-verify /tmp/x.sh", "providers /tmp/x", "engine /tmp/x.so",
                 # the ways OpenVPN's parser reads an option name that a naive split does not
                 '"up"/tmp/x.sh', "'log'/tmp/x", '"plugin""/tmp/x.so"', "\\ up /tmp/x.sh", "\\\tscript-security 3",
                 "\tup\t/tmp/x.sh", "<up>"):
        r = save("server", conf + line + "\n")
        assert r.status_code == 400 and "cannot be added" in r.json()["detail"], line
    # a byte order mark before the first line, a line long enough for OpenVPN to read its end as a
    # line of its own, control characters
    assert save("server", "\ufeffup /tmp/x.sh\n" + conf).status_code == 400
    assert "longer than" in save("server", conf + "# " + "x" * 254 + "up /tmp/x.sh\n").json()["detail"]
    for text in ("verb 3\x00up /tmp/x.sh", "\x1fup /tmp/x.sh", "verb 3\rup /tmp/x.sh"):
        assert save("server", conf + text + "\n").status_code == 400, text
    assert save("server", conf.replace("\n", "\r\n")).status_code == 200      # a Windows clipboard
    # changing such a line counts as adding one; so does bringing one in as a comment first
    assert save("server", conf.replace("client-connect /opt/app/bin/client-access.sh", "client-connect /tmp/x.sh")).status_code == 400
    assert save("server", conf.replace("status /var/log/openvpn/openvpn-status.log 5", "status /etc/passwd 5")).status_code == 400
    assert save("server", conf + "#up /tmp/x.sh\n").status_code == 200
    assert save("server", conf + "up /tmp/x.sh\n").status_code == 400
    # ordinary options, and the 2FA switch the file documents, are saved
    r = save("server", conf.replace("#auth-user-pass-verify", "auth-user-pass-verify") + "push \"route 10.9.0.0 255.255.255.0\"\n")
    assert r.status_code == 200, r.text
    assert save("server", conf).status_code == 200
    assert (TMP / "server.conf").read_text() == conf

    # client profiles run on other people's devices
    profile = client.get("/api/server/config/client").json()["content"]
    assert save("client", profile + "script-security 2\nup /tmp/x.sh\n").status_code == 400
    assert save("client", profile + "mssfix 1300\n").status_code == 200
    assert save("client", profile).status_code == 200

    # easy-rsa runs its vars file as a shell script
    vars_file = client.get("/api/server/config/vars").json()["content"]
    for line in ("touch /tmp/x", 'set_var EASYRSA_REQ_CN "$(id)"', "set_var EASYRSA_REQ_CN `id`", "set_var PATH /tmp",
                 "set_var EASYRSA_CERT_EXPIRE 1; id", 'set_var EASYRSA_REQ_OU "a"#;touch /tmp/x',
                 "set_var EASYRSA_REQ_OU a#;touch /tmp/x", 'set_var EASYRSA_OPENSSL "/bin/sh"',
                 "set_var EASYRSA_PKI /tmp/pki"):
        assert save("vars", vars_file + line + "\n").status_code == 400, line
    assert save("vars", vars_file + 'set_var EASYRSA_CERT_EXPIRE 400\nset_var EASYRSA_REQ_ORG "My Org"  # ; a comment\n'
                '# note\n').status_code == 200
    (TMP / "config" / "easy-rsa.vars").unlink()      # no pki/vars here: the editor wrote the template


def test_guests_get_addresses_per_device(client, monkeypatch):
    from app import pki
    # guests are a marker, not a static IP
    r = client.post("/api/clients", json={"name": "carol", "guest": True, "static_ip": "10.8.0.140"}, headers=H)
    assert r.status_code == 400 and "guest range" in r.json()["detail"]
    killed = []
    from app import main as main_module
    monkeypatch.setattr(main_module.mgmt, "kill", lambda name: killed.append(name) or "SUCCESS: killed")
    r = client.put("/api/clients/alice/access", json={"guest": True}, headers=H)
    assert r.status_code == 200 and (TMP / "guests" / "alice").exists()
    # the same rule for OpenVPN and the relay: connected devices reconnect into the guest range now
    assert killed == ["alice"] and r.json()["reconnected"] is True
    assert client.put("/api/clients/alice/access", json={"guest": True}, headers=H).json()["reconnected"] is False
    assert killed == ["alice"]          # nothing changed: nobody is disconnected
    assert client.get("/api/clients/alice").json()["guest"] is True
    assert client.put("/api/clients/alice/static-ip", json={"ip": "10.8.0.101"}, headers=H).status_code == 400
    assert client.put("/api/clients/alice/access", json={"guest": False}, headers=H).status_code == 200
    assert not (TMP / "guests" / "alice").exists()
    # 1.3 guests (a static IP in the guest range) become guests with per-device addresses
    (TMP / "staticclients" / "alice").write_text("ifconfig-push 10.8.0.129 255.255.255.0\n")
    assert pki.migrate_guest_static_ips() == ["alice"]
    assert (TMP / "guests" / "alice").exists() and not (TMP / "staticclients" / "alice").exists()
    pki.set_guest("alice", False)


def test_share_link_is_single_use(client):
    r = client.post("/api/clients/alice/share", json={"hours": 2}, headers=H)
    assert r.status_code == 200, r.text
    link = r.json()
    assert link["import_url"] == "openvpn://import-profile/" + link["url"] + "/download" and "<svg" in link["qr_svg"]
    path = "/p/" + link["url"].rsplit("/p/", 1)[1]
    cookies = dict(client.cookies)
    client.cookies.clear()                       # the link works without a session
    try:
        # the link itself is a page offering the profile: a messenger's preview does not use it up
        for _ in range(3):
            r = client.get(path)
            assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
            assert "<cert>" not in r.text and "alice" not in r.text
            assert f'href="{link["url"]}/download"' in r.text and f'href="{link["import_url"]}"' in r.text
            assert "script-src" not in r.headers["content-security-policy"] and r.headers["cache-control"] == "no-store"
        # a guest connected through the portal listener can open the link too
        assert client.get(path, headers={"X-OpenVPN-Portal-Only": "1"}).status_code == 200
        # a profile that cannot be built leaves the link usable
        from app import pki
        build = pki.build_profile
        pki.build_profile = lambda name: (_ for _ in ()).throw(pki.PkiError("no disk space"))
        try:
            assert client.get(path + "/download").status_code == 400
        finally:
            pki.build_profile = build
        r = client.get(path + "/download")
        assert r.status_code == 200 and "<cert>" in r.text and r.headers["cache-control"] == "no-store"
        assert 'filename="alice.ovpn"' in r.headers["content-disposition"]
        assert client.get(path + "/download").text == r.text            # the same file for a few minutes
        db.execute("UPDATE share_tokens SET served_until = 1")
        assert client.get(path + "/download").status_code == 404        # used
        assert client.get(path).status_code == 404
        assert client.get("/p/not-a-token").status_code == 404
    finally:
        from app.main import limiter
        limiter._state.clear()
        client.cookies.update(cookies)
    assert client.post("/api/clients/old/share", json={}, headers=H).status_code == 400   # expired cert
    assert any(e["kind"] == "profile_link_used" for e in client.get("/api/events").json()["events"])


def test_rejected_attempts_from_the_logs(client):
    from app.main import collector
    from datetime import datetime, timedelta
    # Keep log records inside the endpoint's rolling 30-day window.
    day = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%d")
    (TMP / "log" / "openvpn.log").write_text(
        "2026-09-26 17:04:27 udp4:194.55.141.10:54333 VERIFY ERROR: depth=0, error=certificate revoked: C=UA, "
        "CN=Ian_pile_experimental, emailAddress=sweet@home.net, serial=1656\n"
        "2026-09-26 17:05:02 udp4:194.55.141.10:49920 VERIFY ERROR: depth=0, error=certificate revoked: C=UA, "
        "CN=Ian_pile_experimental, emailAddress=sweet@home.net, serial=1656\n"
        "2026-09-26 17:06:00 TLS Error: tls-crypt unwrapping failed from [AF_INET]45.1.2.3:1234\n"
        "2026-09-26 17:06:30 TLS Error: could not determine wrapping from [AF_INET]45.1.2.3:1235\n"
        "2026-09-26 17:06:40 client-access: refused cn='alice' from='5.6.7.9' reason=too-many-devices\n"
        "2026-09-26 17:07:00 MANAGEMENT: CMD 'version'\npartial line without newline".replace("2026-09-26", day))
    (TMP / "log" / "oath.log").write_text(
        "2026-09-26 17:08:00 2FA FAIL user='alice' cn='alice' from='5.6.7.8' reason=wrong-code\n".replace("2026-09-26", day))
    collector.read_logs()
    collector.read_logs()                        # nothing new: nothing counted twice
    rows = {(r["client"], r["reason"]): r for r in collector.db.rejections(0)}
    assert rows[("Ian_pile_experimental", "certificate revoked")]["count"] == 2
    assert rows[("Ian_pile_experimental", "certificate revoked")]["address"] == "194.55.141.10"
    assert rows[("", "unknown control channel key")]["address"] == "45.1.2.3"
    assert rows[("", "unknown control channel key")]["count"] == 2      # shared key and tls-crypt-v2 wording
    assert rows[("alice", "2FA: wrong code")]["address"] == "5.6.7.8"
    assert rows[("alice", "too many devices")]["address"] == "5.6.7.9"
    assert [r["reason"] for r in client.get("/api/clients/alice").json()["rejections"]] == ["2FA: wrong code", "too many devices"]


def test_new_certificate_under_an_old_name_starts_a_new_history(client):
    from app.main import db
    with db.tx() as conn:
        conn.execute("INSERT INTO vpn_sessions (client_name, cid, connected_at, last_seen, bytes_in, bytes_out) "
                     "VALUES ('dora', 1, 100, 200, 5, 6)")
        db.add_traffic(conn, 120, "dora", 5, 6)
    key = db.archive_client_history("dora")
    assert key and key.startswith("dora#")
    assert db.totals(0, 10**10, "dora") == (0, 0) and db.totals(0, 10**10, key) == (5, 6)
    assert db.one("SELECT client_name FROM vpn_sessions WHERE cid = 1")["client_name"] == key
    assert db.archive_client_history("dora") is None       # nothing left to archive
    # only history before a given time, used to split data merged by earlier releases
    with db.tx() as conn:
        db.add_traffic(conn, 1000, "erin", 1, 1)
        db.add_traffic(conn, 5000, "erin", 2, 2)
    db.archive_client_history("erin", before=3000)
    assert db.totals(0, 10**10, "erin") == (2, 2)


def test_identity_start_tells_renewals_from_new_certificates(client):
    from app import pki
    p = TMP / "pki"
    # frank: renewed, so the same key signed twice -> history goes back to the first certificate
    issue(p, "frank", "client", "20260101000000Z", "20360101000000Z")
    (p / "renewed" / "issued").mkdir(parents=True, exist_ok=True)
    shutil.move(p / "issued" / "frank.crt", p / "renewed" / "issued" / "frank.crt")
    ossl("ca", "-batch", "-config", str(p / "ca.cnf"), "-extensions", "client", "-startdate", "20260601000000Z",
         "-enddate", "20360101000000Z", "-in", str(p / "reqs" / "frank.req"), "-out", str(p / "issued" / "frank.crt"),
         "-notext")
    assert pki.identity_start("frank") == pki.parse_asn1_time("20260101000000Z")
    # bob: revoked earlier, then created again with a new key -> a new client from the new certificate on
    issue(p, "bob", "client", "20260701000000Z", "20360101000000Z")
    assert pki.identity_start("bob") == pki.parse_asn1_time("20260701000000Z")


def test_visits_and_connection_quality(client):
    from app.main import db
    now = int(__import__("time").time())
    with db.tx() as conn:
        for i, (start, reason) in enumerate([(now - 300, "left"), (now - 200, "left"), (now - 100, "timed out")]):
            db.insert_session(conn, "alice", f"udp4:203.0.113.5:{5000 + i}", start, last_seen=start + 30,
                              disconnected_at=start + 30, end_reason=reason, platform="ios", client_ver="3.11.1")
    raw = client.get("/api/sessions?name=alice").json()
    assert raw["total"] == 3 and raw["sessions"][0]["end_reason"] == "timed out"
    merged = client.get("/api/sessions?name=alice&merge=true").json()
    assert merged["total"] == 1 and merged["sessions"][0]["connections"] == 3
    assert merged["sessions"][0]["online_seconds"] == 90 and merged["sessions"][0]["platform"] == "ios"
    assert client.get("/api/sessions?name=alice&merge=true&active=true").json()["total"] == 0
    assert client.get("/api/clients/alice").json()["sessions"][0]["connections"] == 3
    stats = {c["name"]: c for c in client.get("/api/connections?range=24h").json()["clients"]}
    assert (stats["alice"]["sessions"], stats["alice"]["left"], stats["alice"]["timed_out"]) == (3, 2, 1)
    assert stats["alice"]["median_seconds"] == 30 and stats["alice"]["short"] == 3
    assert client.get("/api/connections?range=bogus").status_code == 400


def test_backup_archive(client):
    import subprocess
    import tarfile
    from app import backup
    from app.settings import settings
    assert client.get("/api/server").json()["backup"]["last"] is None
    r = client.post("/api/server/backup", headers=H)
    assert r.status_code == 200, r.text
    st = r.json()["backup"]
    assert st["count"] == 1 and st["last"] and st["size"] > 1000 and st["enabled"] is True
    archive = backup.archives()[0]
    assert archive.stat().st_mode & 0o777 == 0o600 and archive.parent.stat().st_mode & 0o777 == 0o700
    with tarfile.open(archive) as tar:
        names = set(tar.getnames())
        assert {"server.conf", "pki/ca.crt", "pki/private/ca.key", "clients/oath.secrets", "config/client.conf",
                "db/openvpn-ui.pgdump"} <= names
        assert not any(n.startswith(("backups", "log")) or "-wal" in n for n in names)
        tar.extract("db/openvpn-ui.pgdump", TMP / "restored", filter="data")
    listing = subprocess.run(["pg_restore", "--list", str(TMP / "restored/db/openvpn-ui.pgdump")], check=True, capture_output=True, text=True).stdout
    assert "TABLE DATA" in listing and "users" in listing and "vpn_sessions" in listing
    assert backup.ensure_recent() is None                    # one a day is enough
    assert list(archive.parent.glob(".*")) == []             # no snapshot or partial file left behind
    # only the newest archives are kept
    for stamp in ("20200101-000000", "20200102-000000", "20200103-000000"):
        (archive.parent / f"openvpn-backup-{stamp}.tar.gz").write_bytes(b"old")
    settings.backup_keep = 2
    try:
        archive.unlink()
        new = backup.create()
        assert [a.name for a in backup.archives()] == ["openvpn-backup-20200103-000000.tar.gz", new.name]
    finally:
        settings.backup_keep = 14
    assert any(e["kind"] == "backup_created" for e in client.get("/api/events").json()["events"])


def test_backup_archive_encrypted(client, monkeypatch, tmp_path):
    from app import backup
    from app.settings import settings
    # A stand-in for age (the real one runs in the end-to-end test): marks its output, fails on request.
    fake = tmp_path / "age"
    fake.write_text('#!/bin/sh\n[ "$1" = -r ] || exit 2\n[ -e "$FAIL" ] && { echo "age: no" >&2; exit 1; }\n'
                    'printf "sealed for %s\\n" "$2"; cat\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("FAIL", str(tmp_path / "fail"))
    key = "age1" + "q" * 58
    before = {a.name for a in backup.archives()}
    monkeypatch.setattr(settings, "backup_recipient", key)
    new = backup.create()
    assert new.name.endswith(".tar.gz.age") and new.stat().st_mode & 0o777 == 0o600
    head, _, rest = new.read_bytes().partition(b"\n")
    assert head == f"sealed for {key}".encode() and rest[:2] == b"\x1f\x8b"       # the gzip stream went through age
    assert client.get("/api/server").json()["backup"]["encrypted"] is True
    # a failing age or a recipient that is not a key: an error, never an unencrypted archive
    (tmp_path / "fail").touch()
    r = client.post("/api/server/backup", headers=H)
    assert r.status_code == 500 and "age: no" in r.json()["detail"]
    monkeypatch.setattr(settings, "backup_recipient", "not-a-key")
    assert client.post("/api/server/backup", headers=H).status_code == 500
    assert {a.name for a in backup.archives()} == before | {new.name}
    assert list(new.parent.glob(".*")) == []
    new.unlink()


def test_health_reports_a_dead_collector(client, monkeypatch):
    from app.main import collector
    assert client.get("/healthz").status_code == 200
    monkeypatch.setattr(collector, "alive", lambda: False)
    assert client.get("/healthz").status_code == 503


def test_page_asks_for_assets_by_content_hash(client):
    import hashlib
    from app.main import STATIC_DIR
    page = client.get("/")
    assert page.headers["cache-control"] == "no-cache"
    for asset in ("app.css", "core.js", "admin.js", "relay.js", "settings.js", "portal.js", "app.js"):
        digest = hashlib.sha256((STATIC_DIR / asset).read_bytes()).hexdigest()[:16]
        url = f'/static/{asset}?v={digest}'
        assert f'"{url}"' in page.text
        response = client.get(url)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-cache"


def test_asset_change_invalidates_url_without_a_version_bump(client, monkeypatch, tmp_path):
    from app import main
    for asset in main.STATIC_DIR.iterdir():
        shutil.copy(asset, tmp_path / asset.name)
    monkeypatch.setattr(main, "STATIC_DIR", tmp_path)
    before = client.get("/").text
    script = tmp_path / "app.js"
    script.write_text(script.read_text() + "\n// new deployment\n")
    after = client.get("/").text
    pattern = r'/static/app\.js\?v=[0-9a-f]+'
    assert re.search(pattern, before).group() != re.search(pattern, after).group()
    assert re.search(r'/static/app\.css\?v=[0-9a-f]+', before).group() in after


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


def download(client):
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-type"] == "application/x-apple-aspen-config"
    assert 'alice-relay.mobileconfig' in response.headers["content-disposition"]
    profile = plistlib.loads(response.content)
    auth = profile["PayloadContent"][0]["Relays"][0]["AdditionalHTTPHeaderFields"]["Authorization"]
    return profile, auth


def test_profile_and_revoke(client, configured):
    profile, token = download(client)
    payload = profile["PayloadContent"][0]
    assert payload["PayloadType"] == "com.apple.relay.managed"
    assert payload["MatchDomains"] == []
    assert payload["Relays"][0]["HTTP2RelayURL"].endswith("/{target_host}/{target_port}/")
    assert "HTTP3RelayURL" not in payload["Relays"][0]
    assert download(client) == (profile, token)  # repeat downloads don't break installed profiles
    auth = {"Authorization": token}
    assert client.post("/api/relay/authorize", headers=auth).json()["allowed_cidrs"] == ["0.0.0.0/0", "::/0"]
    assert client.delete("/api/clients/alice/relay", headers=H).status_code == 200
    assert client.post("/api/relay/authorize", headers=auth).status_code == 403
    assert download(client)[1] != token
    updated = {**configured, "url": "https://new-relay.example.com:8443"}
    assert client.put("/api/relay/settings", json=updated, headers=H).status_code == 200
    assert download(client)[0]["PayloadIdentifier"] == profile["PayloadIdentifier"]


def test_full_access_relay_routes_internet_and_lan(client, configured):
    profile, token = download(client)
    assert profile["PayloadContent"][0]["MatchDomains"] == []
    assert "Internet and LAN" in profile["PayloadDescription"]
    policy = client.post("/api/relay/authorize", headers={"Authorization": token}).json()
    assert policy == {"client": "alice", "guest": False, "allowed_cidrs": ["0.0.0.0/0", "::/0"],
                      "blocked_cidrs": [], "url": configured["url"], "portal": None,
                      "credential_id": hashlib.sha256(token.removeprefix("Bearer ").partition(":")[2].encode()).hexdigest()}


def test_relay_settings_from_earlier_builds_keep_working(client, configured):
    legacy = {**configured, "route_all": False, "match_domains": ["home.arpa"], "allowed_cidrs": ["192.168.1.0/24"]}
    db.set_setting("apple_relay", json.dumps(legacy))
    assert client.get("/api/relay/settings").json() == configured
    assert download(client)[0]["PayloadContent"][0]["MatchDomains"] == []


def test_profile_transport_follows_service_mode(client, configured, monkeypatch):
    from app.settings import settings
    original, token = download(client)
    # UI requests cannot change the protocol independently of the service.
    response = client.put("/api/relay/settings", json={**configured, "transport": "http3"}, headers=H)
    assert response.json()["transport"] == "http2"
    monkeypatch.setattr(settings, "relay_transport", "http3")
    profile, new_token = download(client)
    assert new_token == token and profile["PayloadIdentifier"] == original["PayloadIdentifier"]
    endpoint = profile["PayloadContent"][0]["Relays"][0]
    assert "HTTP3RelayURL" in endpoint and "HTTP2RelayURL" not in endpoint


def test_dns_settings_in_the_profile_only_when_switched_on(client, configured, monkeypatch):
    from urllib.parse import quote
    from app.settings import settings
    profile, token = download(client)
    assert len(profile["PayloadContent"]) == 1 and "ExcludedDomains" not in profile["PayloadContent"][0]
    monkeypatch.setattr(settings, "relay_dns", True)
    profile, new_token = download(client)
    relay_payload, dns = profile["PayloadContent"]
    assert new_token == token and relay_payload["PayloadType"] == "com.apple.relay.managed"
    assert dns["PayloadType"] == "com.apple.dnsSettings.managed" and dns["PayloadIdentifier"] == profile["PayloadIdentifier"] + ".dns"
    assert dns["DNSSettings"] == {"DNSProtocol": "HTTPS", "AllowFailover": True, "ServerURL":
                                  configured["url"] + "/dns-query/" + quote(token.removeprefix("Bearer "), safe="")}
    assert ":" not in dns["DNSSettings"]["ServerURL"].rpartition("/")[2]
    from urllib.parse import urlsplit
    assert relay_payload["ExcludedDomains"] == [urlsplit(configured["url"]).hostname]


def test_auth_and_csrf(client, configured):
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        assert client.get("/api/relay/settings").status_code == 401
        assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).status_code == 401
        assert client.put("/api/relay/settings", json=configured, headers=H).status_code == 401
    finally:
        client.cookies.update(cookies)
    assert client.post("/api/clients/alice/relay.mobileconfig").status_code == 403
    assert client.put("/api/relay/settings", json=configured).status_code == 403
    assert client.delete("/api/clients/alice/relay").status_code == 403
    assert client.post("/api/relay/authorize").status_code == 403  # admin cookie is insufficient
    _, token = download(client)
    assert client.post("/api/relay/authorize", headers={"Authorization": token + "x"}).status_code == 403


@pytest.mark.parametrize("change", ["expired", "revoked", "renewed", "missing", "disabled"])
def test_lifecycle_denies_existing_credentials(client, configured, monkeypatch, change):
    _, token = download(client)
    from app.settings import settings
    cert = copy.deepcopy(pki.cert_info(settings.pki_dir / "issued" / "alice.crt"))
    if change == "expired":
        cert["not_after"] = 1
    elif change == "revoked":
        monkeypatch.setattr(relay, "_index", lambda *args: {cert["serial"]: {"status": "R"}})
    elif change == "renewed":
        cert["serial"] = "NEW-SERIAL"
    elif change == "missing":
        cert = None
    elif change == "guest":
        monkeypatch.setattr(relay, "is_guest", lambda name: True)
    elif change == "disabled":
        client.put("/api/relay/settings", json={**configured, "enabled": False}, headers=H)
    monkeypatch.setattr(pki, "cert_info", lambda _: cert)
    assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 403
    if change not in ("renewed", "missing", "guest"):
        with pytest.raises(pki.PkiError):
            relay.profile(db, "alice")



@pytest.mark.parametrize("updates", [
    {"url": "http://relay.example.com"}, {"url": "https://u:p@relay.example.com"},
    {"url": "https://relay.example.com/path"}, {"url": "https://relay.example.com:70000"},
    {"url": "https://relay.example.com?token=secret"}, {"url": ""},
])
def test_settings_validation(client, configured, updates):
    response = client.put("/api/relay/settings", json={**configured, **updates}, headers=H)
    assert response.status_code == 400
    assert client.get("/api/relay/settings").json() == configured


def test_no_credentials_in_client_list_or_audit(client, configured):
    _, token = download(client)
    assert token not in client.get("/api/clients").text
    assert token not in client.get("/api/events").text
    assert client.get("/api/clients/alice").json()["relay_available"]
    assert client.post("/api/clients/old/relay.mobileconfig", headers=H).status_code == 400


def test_relay_fails_closed_without_pki_index(client, configured, monkeypatch):
    _, token = download(client)
    monkeypatch.setattr(relay, "_index", lambda *args: {})
    assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 403
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).status_code == 400


@pytest.fixture
def guest_portal(monkeypatch):
    portal = {"host": "openvpn.example.com", "target": "192.0.2.10:9443", "hosts": ["files.example.com"]}
    monkeypatch.setattr(relay.network, "guest_portal", lambda: portal)
    return portal


def test_guest_and_non_guest_relay_profiles(client, configured, guest_portal):
    _, full_token = download(client)
    try:
        assert client.put("/api/clients/alice/access", json={"guest": True}, headers=H).status_code == 200
        assert client.post("/api/relay/authorize", headers={"Authorization": full_token}).json()["guest"] is True
        profile, guest_token = download(client)
        assert guest_token == full_token
        # Everything goes through the relay, which keeps guests off the LAN.
        assert profile["PayloadContent"][0]["MatchDomains"] == []
        assert "Guest" in profile["PayloadDisplayName"] and "without your local network" in profile["PayloadDescription"]
        policy = client.post("/api/relay/authorize", headers={"Authorization": guest_token}).json()
        assert policy["guest"] is True and policy["allowed_cidrs"] == ["0.0.0.0/0"] and policy["portal"] == guest_portal
        assert client.get("/api/clients/alice").json()["relay_available"]
        # Saving the unchanged role must not invalidate a working profile.
        client.put("/api/clients/alice/access", json={"guest": True}, headers=H)
        assert client.post("/api/relay/authorize", headers={"Authorization": guest_token}).status_code == 200
        client.put("/api/clients/alice/access", json={"guest": False}, headers=H)
        policy = client.post("/api/relay/authorize", headers={"Authorization": guest_token}).json()
        assert policy["guest"] is False and policy["portal"] is None
        assert download(client)[1] == full_token
        assert download(client)[0]["PayloadContent"][0]["MatchDomains"] == []
    finally:
        pki.set_guest("alice", False)


def test_guest_relay_profile_works_without_the_portal_listener(client, configured, monkeypatch):
    monkeypatch.setattr(relay.network, "guest_portal", lambda: None)
    monkeypatch.setattr(relay, "is_guest", lambda name: True)
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).status_code == 200


def test_ui_certificate_renewal_preserves_relay_profile(client, configured, monkeypatch):
    original, token = download(client)
    previous = relay.eligible("alice")
    updated = {**previous, "serial": "RENEWED-SERIAL"}
    monkeypatch.setattr(pki, "renew_client", lambda name, days: None)
    monkeypatch.setattr(relay, "eligible", lambda name: updated)
    response = client.post("/api/clients/alice/renew", json={"days": 365}, headers=H)
    assert response.status_code == 200, response.text
    assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 200
    assert download(client)[1] == token
    assert download(client)[0]["PayloadIdentifier"] == original["PayloadIdentifier"]


PORTAL = {}     # the portal login the fixture got: {"username", "password"}


@pytest.fixture
def portal(client):
    from fastapi.testclient import TestClient
    r = client.post("/api/clients/alice/portal/password", headers=H)
    assert r.status_code == 200, r.text
    PORTAL.update(username=r.json()["username"], password=r.json()["password"])
    browser = TestClient(app)
    assert browser.post("/api/portal/login", json=PORTAL, headers=H).status_code == 200
    yield browser
    browser.close()
    client.delete("/api/clients/alice/portal", headers=H)


def test_portal_downloads_only_own_profiles(client, configured, portal):
    assert portal.get("/api/portal").json()["name"] == "alice"
    me = portal.get("/api/portal/me").json()
    assert me["role"] == "client" and me["client_name"] == "alice"
    ovpn = portal.get("/api/portal/ovpn")
    assert ovpn.status_code == 200 and "alice.ovpn" in ovpn.headers["content-disposition"]
    response = portal.post("/api/portal/relay.mobileconfig", headers=H)
    assert response.status_code == 200
    assert "alice" in plistlib.loads(response.content)["PayloadDisplayName"]
    assert portal.post("/api/portal/relay.mobileconfig").status_code == 403
    assert portal.get("/api/portal?name=bob").json()["name"] == "alice"
    assert portal.get("/api/portal/bob/ovpn").status_code == 404


def test_portal_cannot_access_any_administrative_api(portal):
    from fastapi.routing import APIRoute
    personal = {"/api/login", "/api/logout", "/api/me", "/api/me/password", "/api/relay/authorize"}
    checked = 0
    for route in app.routes:
        if not isinstance(route, APIRoute) or not route.path.startswith("/api/") or route.path in personal or route.path.startswith("/api/portal"):
            continue
        path = route.path.replace("{name}", "alice").replace("{which}", "server")
        for method in route.methods - {"HEAD", "OPTIONS"}:
            response = portal.request(method, path, json={}, headers=H)
            assert response.status_code == 403, (method, path, response.status_code)
            checked += 1
    assert checked >= 30
    assert portal.post("/api/relay/authorize").status_code == 403


def test_portal_password_is_generated_reset_and_disabled(client, portal):
    old = dict(PORTAL)
    assert old["username"] == "alice" and re.fullmatch(r"[a-z2-9]{4}(-[a-z2-9]{4}){3}", old["password"])
    # Clients do not choose their password: the Telegram bot (or the admin) issues a new one.
    assert portal.post("/api/portal/password", json={"current": old["password"], "new": "my-new-test-password"}, headers=H).status_code != 200
    assert portal.post("/api/me/password", json={"current": old["password"], "new": "my-new-test-password"}, headers=H).status_code == 403
    r = client.post("/api/clients/alice/portal/password", headers=H)
    assert r.status_code == 200 and r.json()["username"] == "alice" and r.json()["password"] != old["password"]
    new = {"username": "alice", "password": r.json()["password"]}
    assert portal.get("/api/portal").status_code == 401                  # earlier sign-ins ended
    assert portal.post("/api/portal/login", json=old, headers=H).status_code == 401
    assert portal.post("/api/portal/login", json=new, headers=H).status_code == 200
    PORTAL.update(new)
    assert client.delete("/api/clients/alice/portal", headers=H).status_code == 200
    assert portal.get("/api/portal").status_code == 401
    assert portal.post("/api/portal/login", json=new, headers=H).status_code == 401
    assert client.post("/api/clients/old/portal/password", headers=H).status_code == 400   # expired cert


def test_portal_rejects_revoked_or_replaced_client(client, portal, monkeypatch):
    cert = relay.eligible("alice")
    monkeypatch.setattr(relay, "eligible", lambda name: {**cert, "serial": "UNEXPECTED-REPLACEMENT"})
    assert portal.get("/api/portal").status_code == 401
    assert portal.post("/api/portal/login", json=PORTAL, headers=H).status_code == 401


def test_portal_survives_normal_ui_renewal(client, portal, monkeypatch):
    cert = relay.eligible("alice")
    monkeypatch.setattr(pki, "renew_client", lambda name, days: None)
    monkeypatch.setattr(relay, "eligible", lambda name: {**cert, "serial": "NORMAL-RENEWAL"})
    assert client.post("/api/clients/alice/renew", json={"days": 365}, headers=H).status_code == 200
    assert portal.get("/api/portal").status_code == 200


def test_portal_signer_failure_never_returns_unsigned_profile(client, configured, portal, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_signer_url", "https://signer.example.com/internal/relay-sign")
    def failed(*args, **kwargs):
        raise pki.PkiError("Signing service is offline")
    monkeypatch.setattr(relay, "sign_profile", failed)
    response = portal.post("/api/portal/relay.mobileconfig", headers=H)
    assert response.status_code == 503
    assert "contact the administrator" in response.json()["detail"]
    assert not response.content.startswith(b"<?xml")
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 400 and "Signing service is offline" in response.json()["detail"]


def test_one_sign_in_for_admins_and_clients(client, portal):
    from fastapi.testclient import TestClient
    restricted = {**H, "X-OpenVPN-Portal-Only": "1"}
    for path in ("/api/login", "/api/portal/login"):
        browser = TestClient(app)
        try:
            admin = browser.post(path, json={"username": "admin", "password": "test-password"}, headers=H)
            assert admin.status_code == 200 and admin.json()["role"] == "admin"
            user = TestClient(app)
            answer = user.post(path, json=PORTAL, headers=H)
            assert answer.status_code == 200 and answer.json()["role"] == "client"
            assert user.get("/api/clients").status_code == 403
            user.close()
            # The guest portal listener neither accepts nor honours an administrator.
            assert browser.get("/api/portal/me", headers=restricted).status_code == 401
        finally:
            browser.close()
    guest_side = TestClient(app)
    try:
        assert guest_side.post("/api/portal/login", json={"username": "admin", "password": "test-password"}, headers=restricted).status_code == 401
        assert not guest_side.cookies
        assert guest_side.post("/api/portal/login", json=PORTAL, headers=restricted).status_code == 200
    finally:
        guest_side.close()


def test_relay_diagnostics_require_admin_session(client, monkeypatch):
    from app import relay_services
    monkeypatch.setattr(relay_services, "runtime_status", lambda: {"ready": True, "active": [], "events": []})
    monkeypatch.setattr(relay_services, "signing_status", lambda db=None: {"ready": True, "configured": True})
    assert client.get("/api/relay/status").json()["ready"] is True
    assert client.get("/api/relay/signing").json()["ready"] is True
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        assert client.get("/api/relay/status").status_code == 401
        assert client.get("/api/relay/signing").status_code == 401
    finally:
        client.cookies.update(cookies)


def test_guest_relay_denies_when_network_configuration_unreadable(client, configured, guest_portal, monkeypatch):
    monkeypatch.setattr(relay, "is_guest", lambda name: True)
    _, token = download(client)
    def unreadable():
        raise ValueError("Network settings are incomplete")
    monkeypatch.setattr(relay.network, "guest_portal", unreadable)
    assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 403


def test_relay_authorization_does_not_scan_client_certificates(client, configured, monkeypatch):
    _, token = download(client)
    monkeypatch.setattr(pki, "list_clients", lambda _: pytest.fail("full client scan"))
    monkeypatch.setattr(pki, "guests", lambda: pytest.fail("full guest scan"))
    assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 200


def test_relay_index_cache_observes_revocation_on_disk(client, configured):
    from app.settings import settings
    path = settings.pki_dir / "index.txt"
    original = path.read_text()
    _, token = download(client)
    try:
        rows = original.splitlines()
        path.write_text("\n".join("R" + row[1:] if row.endswith("/CN=alice") else row for row in rows) + "\n")
        assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 403
    finally:
        path.write_text(original)


def test_admin_can_configure_signing_without_exposing_shared_token(client, monkeypatch):
    from app import relay_services
    key = 'relay_signing'
    previous = db.get_setting(key)
    secret = 'private-signing-token-sentinel-' * 3
    monkeypatch.setattr(relay_services, 'signing_request', lambda **kwargs: json.dumps({
        'ready':True, 'subject':'CN=relay.example.com', 'expires_at':2000000000, 'fingerprint':'public-fingerprint'}).encode())
    try:
        response = client.put('/api/relay/signing', headers=H, json={
            'url':'https://relay.example.com/internal/relay-sign', 'token':secret, 'required':True})
        assert response.status_code == 200 and response.json()['ready']
        assert response.json()['required'] and response.json()['token_configured']
        assert secret not in response.text
        invalid = client.put('/api/relay/signing', headers=H, json={'url':'https://relay.example.com/internal/relay-sign', 'token':secret * 30})
        assert invalid.status_code == 422 and secret not in invalid.text
        assert secret not in client.get('/api/relay/signing').text
        assert secret not in client.get('/api/events').text
        assert json.loads(db.get_setting(key))['token'] == secret
        assert db.one("SELECT 1 FROM relay_policy_settings WHERE key='relay_signing'") is None
        # Blank input in the browser keeps the existing token.
        assert client.put('/api/relay/signing', headers=H, json={
            'url':'https://relay.example.com/internal/relay-sign', 'token':None, 'required':True}).status_code == 200
        assert json.loads(db.get_setting(key))['token'] == secret
        for bad in ('http://example.com/internal/relay-sign', 'https://user:pass@example.com/internal/relay-sign',
                    'https://example.com/internal/relay-sign?secret=value', 'https://[bad/internal/relay-sign'):
            assert client.put('/api/relay/signing', headers=H, json={'url':bad, 'token':secret}).status_code == 400
        reset = client.put('/api/relay/signing', headers=H, json={'use_environment':True})
        assert reset.status_code == 200 and reset.json()['source'] == 'environment'
        assert db.get_setting(key) is None and secret not in reset.text
    finally:
        if previous is None: db.execute('DELETE FROM settings WHERE key=?', (key,))
        else: db.set_setting(key, previous)


def test_required_signing_blocks_unsigned_admin_and_portal_downloads(client, configured, portal, monkeypatch):
    from app import relay_services
    monkeypatch.setattr(relay_services.settings,'relay_signer_url','')
    monkeypatch.setattr(relay_services.settings,'relay_signing_required',True)
    for browser,path in ((client,'/api/clients/alice/relay.mobileconfig'),(portal,'/api/portal/relay.mobileconfig')):
        response = browser.post(path, headers=H)
        assert response.status_code == 503
        assert not response.content.startswith(b'<?xml')
        assert 'private' not in response.text


def test_portal_relay_activity_never_exposes_another_client(client, portal, monkeypatch):
    from app import relay_services
    def status(client=None):
        assert client == 'alice'
        return {'ready':True,'policy_ready':True,
                'clients':[{'client':'alice','active':2},{'client':'bob','active':3}],
                'active':[{'client':'alice','target':'own.example:443'}, {'client':'bob','target':'private-bob.example:443'}],
                'events':[{'client':'alice','kind':'closed'}, {'client':'bob','kind':'denied'}],
                'metrics':{'sensitive':'not for portal'}}
    monkeypatch.setattr(relay_services,'runtime_status',status)
    response = portal.get('/api/portal/relay/status')
    assert response.status_code == 200
    assert response.json()['clients'] == [{'client':'alice','active':2}]
    assert 'bob' not in response.text and 'metrics' not in response.text
    assert portal.get('/api/relay/status').status_code == 403
    assert portal.put('/api/relay/signing', headers=H, json={'url':'','required':False}).status_code == 403


def test_network_api_is_admin_only_and_private(client):
    response = client.get("/api/network/settings")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert "gateway" in response.json()
    assert client.put("/api/network/settings", json=response.json()).status_code == 403
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        assert client.get("/api/network/settings").status_code == 401
        assert client.get("/api/network/traefik.json").status_code == 401
    finally:
        client.cookies.update(cookies)


def test_combined_network_and_relay_save_validates_before_writing(client, monkeypatch, tmp_path):
    from app.settings import settings
    monkeypatch.setattr(settings, "network_file", tmp_path / "network/settings.conf")
    server_conf = tmp_path / "server.conf"
    server_conf.write_text(settings.server_conf.read_text())
    monkeypatch.setattr(settings, "server_conf", server_conf)
    body = client.get("/api/network/settings").json()
    previous_relay = db.get_setting("apple_relay")
    client_conf = pki.config_path("client")
    previous_client = client_conf.read_bytes()
    regenerated = []
    monkeypatch.setattr(pki, "regenerate_profiles", lambda: regenerated.append(True))
    try:
        body["relay"] = {"enabled": True, "url": "http://invalid.example.test"}
        before = server_conf.read_bytes()
        response = client.put("/api/network/settings", json=body, headers=H)
        assert response.status_code == 400
        assert server_conf.read_bytes() == before
        assert not settings.network_file.exists()
        assert db.get_setting("apple_relay") == previous_relay
        body["relay"]["url"] = "https://relay.example.test:8443"
        body["remote"] = {"host": "invalid host", "ports": {}}
        assert client.put("/api/network/settings", json=body, headers=H).status_code == 400
        assert not settings.network_file.exists()
        remote = pki.get_remote()
        body["remote"] = {"host": remote["host"], "ports": {r["proto"]: int(r["port"]) for r in remote["remotes"]}}
        response = client.put("/api/network/settings", json=body, headers=H)
        assert response.status_code == 200, response.text
        assert response.json()["relay"]["enabled"]
        assert client.get("/api/relay/settings").json()["url"] == body["relay"]["url"]
        assert "\"relay\":" not in settings.network_file.read_text()
        assert regenerated == []
        body["remote"]["host"] = "vpn.shared.example.test"
        assert client.put("/api/network/settings", json=body, headers=H).status_code == 200
        assert pki.get_remote()["host"] == "vpn.shared.example.test"
        assert len(regenerated) == 1
        assert client.put("/api/network/settings", json=body, headers=H).status_code == 200
        assert len(regenerated) == 1
    finally:
        client_conf.write_bytes(previous_client)
        if previous_relay is None:
            db.execute("DELETE FROM settings WHERE key = ?", ("apple_relay",))
        else:
            db.set_setting("apple_relay", previous_relay)


def test_native_portal_relay_download_is_session_bound_and_csrf_protected(client, configured, portal):
    download = portal.get('/api/portal').json()['relay_download']
    response = portal.post(download['url'], data={'csrf': download['csrf']})
    assert response.status_code == 200
    assert response.headers['content-type'].startswith('application/x-apple-aspen-config')
    assert 'alice-relay.mobileconfig' in response.headers['content-disposition']
    assert plistlib.loads(response.content)['PayloadContent'][0]['Relays']
    for token in ['', 'bad-token', 'неверный-токен']:
        assert portal.post(download['url'], data={'csrf': token}).status_code == 403
    assert portal.post(download['url'], data={'csrf': download['csrf']}, headers={'Origin': 'https://untrusted.example'}).status_code == 403
    # The administrator's distinct session cannot use this client's form token.
    assert client.post(download['url'], data={'csrf': download['csrf']}).status_code == 403
    assert portal.get('/api/clients/alice/relay-download').status_code == 403
    assert client.post('/api/clients/alice/relay.mobileconfig', data={'csrf': download['csrf']}).status_code == 403
    administrator = client.get('/api/clients/alice/relay-download').json()
    assert client.post(administrator['url'], data={'csrf': administrator['csrf']}).status_code == 200
    cookies = dict(portal.cookies)
    portal.cookies.clear()
    try:
        expired = portal.post(download['url'], data={'csrf': download['csrf']})
        assert expired.status_code == 403 and expired.headers['content-type'].startswith('text/html')
        assert 'Refresh the page' in expired.text
    finally:
        portal.cookies.update(cookies)


def test_native_download_failure_is_readable_and_does_not_return_unsigned_profile(client, configured, portal, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, 'relay_signing_required', True)
    def offline(*args, **kwargs):
        raise pki.PkiError('signer unavailable')
    monkeypatch.setattr(relay, 'sign_profile', offline)
    download = portal.get('/api/portal').json()['relay_download']
    response = portal.post(download['url'], data={'csrf': download['csrf']})
    assert response.status_code == 503
    assert response.headers['content-type'].startswith('text/html')
    assert 'Your profile could not be downloaded' in response.text
    assert 'Back to my profiles' in response.text
    assert 'signer unavailable' not in response.text
    assert response.headers['cache-control'] == 'no-store'


def test_network_discovery_is_read_only_admin_only_and_uses_original_peer(client, portal, monkeypatch):
    from app import network_discovery
    from app.settings import settings
    seen = {}
    def inspect(data, **context):
        seen.update(context)
        return {'suggestions': {}, 'server_ipv4': None, 'gateway_ipv4': None}
    monkeypatch.setattr(network_discovery, 'discover', inspect)
    body = client.get('/api/network/settings').json()
    before = settings.server_conf.read_bytes()
    assert client.post('/api/network/discovery', json=body).status_code == 403
    assert portal.post('/api/network/discovery', json=body, headers=H).status_code == 403
    response = client.post('/api/network/discovery', json=body, headers={**H, 'X-Forwarded-For': '203.0.113.99', 'X-Forwarded-Proto': 'https'})
    assert response.status_code == 200
    assert seen['peer'] == 'testclient'
    assert seen['proxied'] is True
    assert settings.server_conf.read_bytes() == before
    assert response.headers['cache-control'] == 'no-store'


def test_guest_check_is_admin_only(client, portal, monkeypatch):
    from app import guest_check
    monkeypatch.setattr(guest_check, 'check', lambda db=None: {'listener': '192.0.2.10:9443', 'targets': []})
    assert client.post('/api/network/guest-check').status_code == 403
    assert portal.post('/api/network/guest-check', headers=H).status_code == 403
    response = client.post('/api/network/guest-check', headers=H)
    assert response.status_code == 200 and response.json()['targets'] == []
    assert response.headers['cache-control'] == 'no-store'


def test_restricted_gateway_route_enforces_portal_boundary_even_for_admin(client, portal):
    restricted = {'X-OpenVPN-Portal-Only': '1'}
    assert client.get('/', headers=restricted, follow_redirects=False).headers['location'] == '/portal'
    for path in ('/api/clients', '/api/settings', '/api/relay/status', '/internal/relay-sign', '/portal-admin', '/api/portal-admin'):
        assert client.get(path, headers=restricted).status_code == 404
    assert client.get('/api/clients').status_code == 200
    assert portal.get('/api/portal', headers=restricted).status_code == 200
    assert portal.get('/api/portal/relay/status', headers=restricted).status_code == 200
    assert portal.get('/portal', headers=restricted).status_code == 200
    assert portal.get('/static/app.js', headers=restricted).status_code == 200


def test_portal_relay_sessions_are_bound_to_current_credential(client, configured, portal, monkeypatch):
    from app import relay, relay_history, relay_services
    from app.main import db
    download(client)
    identity = relay.credential_id(db, 'alice')
    def row(identifier, name, credential):
        return dict(id=identifier, client=name, credential_id=credential, transport='http2', started_at=100,
                    last_seen=110, active=0, accepted=4, denied=0, failed=0, bytes_up=10, bytes_down=20, uncounted_flows=0)
    relay_history.record(db, dict(ready=True, sessions=[row('test:1','alice', identity),
        row('test:2','alice','previous-profile'), row('test:3','bob','bob-profile')]), now=110)
    monkeypatch.setattr(relay_services, 'runtime_status', lambda **kwargs: dict(ready=False))
    try:
        result = portal.get('/api/portal/relay/status').json()
        assert [entry['id'] for entry in result['sessions']] == ['test:1']
        assert 'credential_id' not in json.dumps(result)
        assert 'bob' not in json.dumps(result)
    finally:
        db.execute("DELETE FROM relay_sessions WHERE id LIKE 'test:%'")


# -- united clients: OpenVPN and the Apple relay together -------------------------
def relay_session(identifier, name, now, **changes):
    row = dict(id=identifier, client=name, credential_id="cred-" + name, transport="http3", started_at=now - 120,
               last_seen=now, active=2, accepted=5, denied=1, failed=0, bytes_up=1000, bytes_down=5000, uncounted_flows=0)
    return {**row, **changes}


def relay_event(identifier, name, session, now, **changes):
    row = dict(id=identifier, seq=identifier, session_id=session, ts=now - 30, kind="closed", client=name, protocol="TCP",
               transport="http3", target=f"site{identifier}.example:443", reason="connection_closed", status=200,
               duration_ms=900, bytes_up=10, bytes_down=20)
    return {**row, **changes}


def test_relay_only_client_is_online_active_and_listed_with_its_sessions(client, monkeypatch):
    import time
    from app.main import collector
    from app import relay_history, relay_services
    issue(TMP / "pki", "carol", "client", "20260101000000Z", "20360101000000Z")
    now = int(time.time())
    relay_history.record(db, dict(ready=True, instance="u1", sessions=[relay_session("u1:1", "carol", now)]), now=now)
    assert relay_history.record_flows(db, "u1", [relay_event(1, "carol", "u1:1", now),
                                                 relay_event(2, "carol", "u1:1", now, kind="denied", reason="destination_denied",
                                                             target="printer.lan:631")], now=now) == 2
    live = dict(client="carol", guest=False, active=2, tcp=1, udp=1, destinations=2, bytes_up=1000, bytes_down=5000,
                rate_up=10.0, rate_down=50.0)
    collector.set_relay([live], True)
    monkeypatch.setattr(relay_services, "runtime_status", lambda client=None, since=None: {
        "ready": True, "active": [{"client": "carol", "target": "open.example:443", "ts": now},
                                  {"client": "alice", "target": "other.example:443", "ts": now}]})
    try:
        rows = {r["name"]: r for r in client.get("/api/clients?range=today").json()["clients"]}
        carol = rows["carol"]
        assert carol["online"] and carol["online_via"] == ["relay"] and carol["relay_live"]["active"] == 2
        assert carol["traffic"] == {"bytes_in": 1000, "bytes_out": 5000, "vpn": {"bytes_in": 0, "bytes_out": 0},
                                    "relay": {"bytes_in": 1000, "bytes_out": 5000}}      # relay up = in, down = out
        assert carol["total"]["sessions"] == 1 and carol["total"]["relay_sessions"] == 1 and carol["total"]["vpn_visits"] == 0
        assert carol["total"]["last_seen"] == now and carol["total"]["bytes_out"] == 5000
        assert not rows["alice"]["online"] and rows["alice"]["online_via"] == []

        data = client.get("/api/overview?range=today").json()
        assert data["live"]["relay"] == [live] and data["live"]["relay_ready"] is True and data["live"]["clients"] == []
        totals = data["totals"]
        assert totals["relay"] == {"bytes_in": 1000, "bytes_out": 5000} and totals["relay_clients"] == 1
        assert totals["clients"] >= 1 and totals["relay_sessions"] == 1
        assert totals["bytes_out"] == totals["vpn"]["bytes_out"] + 5000
        assert {"name": "carol", "bytes_in": 1000, "bytes_out": 5000, "vpn": {"bytes_in": 0, "bytes_out": 0},
                "relay": {"bytes_in": 1000, "bytes_out": 5000}} in data["top"]
        assert sum(p["relay_out"] for p in data["series"]) == 5000 and sum(p["relay_in"] for p in data["hour"]) == 1000
        assert data["start"] < now < data["end"] and data["bucket"] == 600
        series = client.get("/api/traffic?range=today&name=carol").json()
        assert series["totals"]["relay"]["bytes_out"] == 5000 and series["totals"]["vpn"]["bytes_out"] == 0

        only = client.get("/api/sessions?via=relay&name=carol").json()
        assert only["total"] == 1
        session = only["sessions"][0]
        assert (session["via"], session["client_name"], session["transport"], session["state"]) == ("relay", "carol", "http3", "active")
        assert (session["bytes_in"], session["bytes_out"], session["connections"], session["open"], session["denied"]) == (1000, 5000, 5, 2, 1)
        assert client.get("/api/sessions?via=relay&name=alice").json()["total"] == 0
        assert client.get("/api/sessions?via=relay&active=true").json()["total"] == 1
        both = client.get("/api/sessions?via=all&merge=true").json()
        assert both["total"] == client.get("/api/sessions?merge=true").json()["total"] + client.get("/api/sessions?via=relay").json()["total"]
        assert {s["via"] for s in both["sessions"]} == {"vpn", "relay"}
        starts = [s["connected_at"] for s in both["sessions"]]
        assert starts == sorted(starts, reverse=True)
        page = client.get("/api/sessions?via=all&merge=true&limit=1&offset=1").json()["sessions"]
        assert page == both["sessions"][1:2]
        assert client.get("/api/sessions?via=bogus").status_code == 400

        detail = client.get("/api/clients/carol").json()
        assert [s["via"] for s in detail["sessions"]] == ["relay"] and sum(p["relay_out"] for p in detail["daily"]) == 5000
        log = client.get("/api/clients/carol/relay-flows").json()
        assert log["total"] == 2 and log["retention_days"] == 7 and log["ready"] is True
        assert {f["target"] for f in log["flows"]} == {"site1.example:443", "printer.lan:631"}
        assert [f["target"] for f in log["active"]] == ["open.example:443"]          # never another client's
        assert client.get("/api/clients/carol/relay-flows?q=printer").json()["total"] == 1
        assert len(client.get("/api/clients/carol/relay-flows?limit=1&offset=1").json()["flows"]) == 1
        assert client.get("/api/clients/alice/relay-flows").json()["total"] == 0
        assert client.get("/api/clients/bad%20name/relay-flows").status_code == 400
    finally:
        collector.set_relay([], False)


def test_calendar_periods_reach_every_period_endpoint(client):
    for name in ("today", "yesterday", "week", "month", "last_month", "all", "24h", "7d", "30d", "90d"):
        for path in ("/api/overview", "/api/clients", "/api/connections", "/api/traffic"):
            response = client.get(f"{path}?range={name}&tz=10800")
            assert response.status_code == 200, (path, name, response.text)
            data = response.json()
            assert data["range"] == name and data["start"] < data["end"] and data["bucket"] in (600, 3600, 86400)
    custom = client.get("/api/overview?range=custom&from=2026-11-01&to=2026-11-03&tz=10800").json()
    assert custom["end"] - custom["start"] == 3 * 86400 and custom["start"] % 86400 == 86400 - 10800
    assert custom["bucket"] in (3600, 86400) and len(custom["series"]) * custom["bucket"] == 3 * 86400
    assert client.get("/api/overview?range=custom&from=2026-11-03&to=2026-11-01").status_code == 400
    assert client.get("/api/clients?range=custom").status_code == 400
    assert client.get("/api/traffic?range=bogus").status_code == 400


def test_http3_is_in_every_profile_when_the_relay_serves_it_and_installed_profiles_keep_working(client, configured, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_transport", "http2")
    before = client.post("/api/clients/alice/relay.mobileconfig", headers=H).content
    profile, token = download(client)
    endpoint = profile["PayloadContent"][0]["Relays"][0]
    assert list(endpoint) == ["HTTP2RelayURL", "AdditionalHTTPHeaderFields"]      # an HTTP/2-only relay: 2.2's profile
    assert client.get("/api/relay/settings").json()["http3"] is False
    # The relay serves both (the default): every profile carries HTTP/3 first, HTTP/2 as the fallback.
    monkeypatch.setattr(settings, "relay_transport", "http2+http3")
    assert client.get("/api/relay/settings").json()["http3"] is True
    dual, dual_token = download(client)
    both = dual["PayloadContent"][0]["Relays"][0]
    assert list(both) == ["HTTP3RelayURL", "HTTP2RelayURL", "AdditionalHTTPHeaderFields"]
    assert both["HTTP3RelayURL"] == both["HTTP2RelayURL"] == endpoint["HTTP2RelayURL"]
    assert dual_token == token                                                     # the installed credential
    for key in ("PayloadIdentifier", "PayloadUUID"):
        assert dual[key] == profile[key] and dual["PayloadContent"][0][key] == profile["PayloadContent"][0][key]
    # The old switch, saved off by 2.3, no longer takes HTTP/3 out.
    db.set_setting("apple_relay", json.dumps({"enabled": True, "url": configured["url"], "http3": False}))
    assert list(download(client)[0]["PayloadContent"][0]["Relays"][0])[0] == "HTTP3RelayURL"
    # The profile installed before still authorizes, and the policy is what it was.
    policy = client.post("/api/relay/authorize", headers={"Authorization": token}).json()
    assert policy["client"] == "alice" and policy["url"] == configured["url"]
    monkeypatch.setattr(settings, "relay_transport", "http2")
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).content == before


def test_portal_sees_only_its_own_saved_relay_connections(client, configured, portal, monkeypatch):
    import time
    from app import relay_history, relay_services
    download(client)                                    # alice now has a relay credential
    credential, now = relay.credential_id(db, "alice"), int(time.time())
    relay_history.record(db, dict(ready=True, instance="p1", sessions=[
        relay_session("p1:1", "alice", now, credential_id=credential),
        relay_session("p1:2", "alice", now, credential_id="an-earlier-credential"),
        relay_session("p1:3", "dave", now)]), now=now)
    relay_history.record_flows(db, "p1", [relay_event(1, "alice", "p1:1", now, target="mine.example:443"),
                                          relay_event(2, "alice", "p1:2", now, target="earlier.example:443"),
                                          relay_event(3, "dave", "p1:3", now, target="private-dave.example:443")], now=now)
    monkeypatch.setattr(relay_services, "runtime_status", lambda client=None, since=None: {"ready": True, "policy_ready": True})
    response = portal.get("/api/portal/relay/status")
    assert [f["target"] for f in response.json()["flows"]] == ["mine.example:443"]
    assert "dave" not in response.text and "earlier.example" not in response.text
    assert portal.get("/api/clients/alice/relay-flows").status_code == 403


def test_traffic_by_section_reports_and_router_settings(client, monkeypatch, tmp_path):
    import time
    from app import sections
    now = int(time.time())
    h = now - now % 3600
    with db.tx() as conn:
        for name, source, section, bi, bo in (("alice", "vpn", "youtube", 10, 1000), ("bob", "relay", "youtube", 5, 500),
                                              ("alice", "vpn", "", 1, 100)):
            conn.execute("INSERT INTO section_traffic (ts, client_name, source, section, bytes_in, bytes_out, flows) "
                         "VALUES (?, ?, ?, ?, ?, ?, 1) ON CONFLICT DO NOTHING", (h, name, source, section, bi, bo))
        conn.execute("INSERT INTO section_domains (ts, client_name, source, section, domain, bytes_in, bytes_out, flows) "
                     "VALUES (?, 'alice', 'vpn', 'youtube', 'www.youtube.com', 10, 1000, 1) ON CONFLICT DO NOTHING", (h,))
    every = client.get("/api/sections?range=today&tz=0").json()
    assert {"range", "start", "end", "sections", "unknown_share", "router"} <= set(every)
    youtube = next(s for s in every["sections"] if s["section"] == "youtube")
    assert youtube["bytes_out"] >= 1500 and {c["name"] for c in youtube["clients"]} >= {"alice", "bob"}
    alice = client.get("/api/clients/alice/sections?range=week&tz=0").json()
    yt = next(s for s in alice["sections"] if s["section"] == "youtube")
    assert yt["domains"][0]["domain"] == "www.youtube.com" and "clients" not in yt
    assert all(s["section"] != "" or s["vpn"]["bytes_out"] >= 100 for s in alice["sections"])
    assert client.get("/api/clients/..%2Fx/sections").status_code in (400, 404)

    # Router: an address, a key whose private half never leaves the server, a test call.
    monkeypatch.setattr(sections, "router_dir", lambda: tmp_path / "router")
    assert client.put("/api/router", json={"address": "root@host;reboot"}, headers=H).status_code == 400
    r = client.put("/api/router", json={"address": "171.134.51.1"}, headers=H).json()
    # saving the address makes the key, and the command for the router's terminal is ready
    assert r["address"] == "root@171.134.51.1" and r["key"] is True
    assert r["command"].startswith("sed -i ") and f"echo '{r['line']}' >> /etc/dropbear/authorized_keys" in r["command"]
    r = client.put("/api/router", json={"address": "171.134.51.1"}, headers=H)
    assert r.status_code == 200 and r.json()["line"].startswith('restrict,command="/usr/bin/podkop-agent --sections-only" ssh-ed25519 ')
    assert "PRIVATE" not in r.text
    assert client.post("/api/router/key", json={}, headers=H).status_code == 409
    assert client.post("/api/router/key", json={"replace": True}, headers=H).json()["line"] != r.json()["line"]
    monkeypatch.setattr(sections, "ssh_call", lambda address, request: {"boot_id": "b", "sections": ["youtube", "main"],
                                                                         "subnets": ["1.2.3.0/24"], "domains": {}, "addresses": {}})
    assert client.post("/api/router/test", headers=H).json() == {"ok": True, "agent": None, "sections": ["youtube", "main"], "subnets": 1, "boot_id": True}

    def refuse(address, request):
        raise sections.SectionsUnavailable("router refused the call: Permission denied")
    monkeypatch.setattr(sections, "ssh_call", refuse)
    assert client.post("/api/router/test", headers=H).json() == {"ok": False, "error": "router refused the call: Permission denied"}
    assert client.put("/api/router", json={"address": ""}, headers=H).json()["address"] == ""


def test_portal_sees_only_its_own_sections(client, portal):
    import time
    now = int(time.time())
    h = now - now % 3600
    with db.tx() as conn:
        conn.execute("INSERT INTO section_traffic (ts, client_name, source, section, bytes_in, bytes_out, flows) "
                     "VALUES (?, 'dave', 'vpn', 'secret-section', 1, 1, 1) ON CONFLICT DO NOTHING", (h,))
        conn.execute("INSERT INTO section_domains (ts, client_name, source, section, domain, bytes_in, bytes_out, flows) "
                     "VALUES (?, 'dave', 'vpn', 'secret-section', 'dave-only.example', 1, 1, 1) ON CONFLICT DO NOTHING", (h,))
        conn.execute("INSERT INTO section_traffic (ts, client_name, source, section, bytes_in, bytes_out, flows) "
                     "VALUES (?, 'alice', 'relay', 'main', 2, 20, 1) ON CONFLICT DO NOTHING", (h,))
    response = portal.get("/api/portal/sections?range=today&tz=0")
    assert response.status_code == 200
    assert "dave" not in response.text and "secret-section" not in response.text
    assert any(s["section"] == "main" for s in response.json()["sections"])
    assert portal.get("/api/sections").status_code == 403 and portal.get("/api/router").status_code == 403


def test_relay_share_link_is_single_use(client, configured):
    from app.main import limiter
    assert client.post("/api/clients/alice/share", json={"kind": "other"}, headers=H).status_code == 422
    r = client.post("/api/clients/alice/share", json={"hours": 2, "kind": "relay"}, headers=H)
    assert r.status_code == 200, r.text
    link = r.json()
    assert link["kind"] == "relay" and link["import_url"] == "" and "<svg" in link["qr_svg"]
    path = "/p/" + link["url"].rsplit("/p/", 1)[1]
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        page = client.get(path)
        assert page.status_code == 200 and "openvpn://" not in page.text and f'href="{link["url"]}/download"' in page.text
        r = client.get(path + "/download")
        assert r.status_code == 200 and r.headers["content-type"] == "application/x-apple-aspen-config"
        assert 'filename="alice-relay.mobileconfig"' in r.headers["content-disposition"]
        assert plistlib.loads(r.content)["PayloadContent"][0]["Relays"]
        # iOS fetches a profile twice (Safari, then the installer): the same file for a few minutes...
        again = client.get(path + "/download")
        assert again.status_code == 200 and again.content == r.content
        assert client.get(path).status_code == 200
        # ...then the link is dead.
        db.execute("UPDATE share_tokens SET served_until = 1")
        assert client.get(path + "/download").status_code == 404 and client.get(path).status_code == 404
    finally:
        limiter._state.clear()
        client.cookies.update(cookies)


def test_relay_share_link_needs_the_relay_enabled(client):
    old = relay.get_settings(db)
    db.set_setting("apple_relay", json.dumps({**old, "enabled": False}))
    try:
        r = client.post("/api/clients/alice/share", json={"kind": "relay"}, headers=H)
        assert r.status_code == 400 and "relay" in r.json()["detail"]
    finally:
        db.set_setting("apple_relay", json.dumps(old))


def test_share_links_use_the_public_website_hostname(client, monkeypatch):
    from app import main
    monkeypatch.setattr(main.settings, "profile_base_url", "")
    monkeypatch.setattr(main.network, "get_settings", lambda db=None: {"gateway": {"openvpn_host": "openvpn.example.test"}})
    link = client.post("/api/clients/alice/share", json={}, headers=H).json()
    assert link["url"].startswith("https://openvpn.example.test/p/") and link["public"] is True
    monkeypatch.setattr(main.network, "get_settings", lambda db=None: {"gateway": {"openvpn_host": ""}})
    link = client.post("/api/clients/alice/share", json={}, headers=H).json()
    assert link["url"].startswith("http://testserver/p/") and link["public"] is False
    monkeypatch.setattr(main.settings, "profile_base_url", "https://vpn.example.test")
    assert client.post("/api/clients/alice/share", json={}, headers=H).json()["url"].startswith("https://vpn.example.test/p/")


class FakeTelegram:
    def __init__(self):
        self.sent, self.edits, self.deleted, self.calls = [], [], [], []
        self.answered, self.notes, self.log, self.photos = [], [], [], []

    def call(self, method, http_timeout=15, **params):
        self.calls.append(method)
        self.log.append((method, params))
        for row in (params.get("reply_markup") or {}).get("inline_keyboard", []):
            for button in row:          # Telegram refuses the whole message over a button of more than 64 bytes
                assert len(button.get("callback_data", "").encode()) <= 64, button
        if method == "editMessageReplyMarkup":
            return True
        if method == "answerCallbackQuery":
            self.answered.append(params["callback_query_id"])
            self.notes.append(params.get("text"))
            return True
        if method == "editMessageText":
            self.edits.append(params)
            return True
        if method == "deleteMessage":
            self.deleted.append((params["chat_id"], params["message_id"]))
            return True
        if method == "getMe":
            return {"id": 1, "is_bot": True, "username": "access_bot"}
        if method == "setMyCommands":
            return True
        if method == "sendPhoto":
            self.photos.append(params)
            return {"message_id": 1000 + len(self.photos)}
        assert method == "sendMessage"
        self.sent.append(params)
        return {"message_id": len(self.sent)}

    @property
    def text(self):
        return self.sent[-1]["text"]

    @property
    def screen(self):
        """The menu shown last: a new screen or an edit of one (not the message that drops the old keyboard)."""
        return next(p for m, p in reversed(self.log) if m in ("sendMessage", "editMessageText")
                    and "remove_keyboard" not in (p.get("reply_markup") or {}))

    def screens(self):
        """First lines of the menus sent (not edits), in order."""
        return [p["text"].split("\n")[0] for p in self.sent if "remove_keyboard" not in (p.get("reply_markup") or {})]


def labels(message):
    return [b["text"] for row in (message.get("reply_markup") or {}).get("inline_keyboard", []) for b in row]


def data_of(message, label):
    return next(b["callback_data"] for row in message["reply_markup"]["inline_keyboard"] for b in row if b["text"] == label)


def tg(text, sender=1001, username="Alice_TG", kind="private"):
    return {"chat": {"id": sender, "type": kind}, "text": text,
            "from": {"id": sender, "username": username, "first_name": "Alice"}}


@pytest.fixture
def telegram(client, monkeypatch):
    from app import main, telegram_bot
    from app.main import limiter
    monkeypatch.setattr(main.settings, "profile_base_url", "https://vpn.example.test")
    api = FakeTelegram()
    bot = telegram_bot.Bot(api, db, link=main.bot_link, password=main.portal_password, info=main.bot_info,
                           configs=main.bot_configs, remove=main.bot_remove_config, add_client=main.bot_add_client,
                           admin=main.BotAdmin(), rename=main.bot_rename_config)
    bot.username = "access_bot"
    monkeypatch.setattr(main, "bot", bot)
    yield bot, api
    client.put("/api/clients/alice/telegram", json={"username": ""}, headers=H)
    client.delete("/api/clients/alice/portal", headers=H)
    limiter._state.clear()


def test_telegram_bot_binds_a_username_once_then_trusts_the_id(client, configured, telegram):
    from fastapi.testclient import TestClient
    bot, api = telegram
    bot.handle(tg("/start"))
    assert "нет доступа" in api.text and "@Alice_TG" in api.text
    assert client.put("/api/clients/alice/telegram", json={"username": "not valid"}, headers=H).status_code == 400
    r = client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    assert r.status_code == 200 and r.json()["telegram"] == "alice_tg" and not r.json()["telegram_linked"]
    assert r.json()["bot_username"] == "access_bot"
    db.execute("DELETE FROM telegram_screens WHERE chat_id = 1001")
    bot.handle({**tg("/start"), "message_id": 55})               # usernames match without regard to case
    # The first menu takes the old reply keyboard away, then the person's own message goes.
    assert api.sent[-2]["reply_markup"] == {"remove_keyboard": True} and (1001, len(api.sent) - 1) in api.deleted
    assert (1001, 55) in api.deleted
    # Someone new starts with setting up a device: the first question is what it is.
    screen = api.screen
    assert screen["text"].startswith("Привет, Alice!") and labels(screen)[:2] == ["iPhone / iPad", "Android"]
    assert screen["protect_content"] is True
    bot.handle_button(press("home"))
    screen = api.screen
    assert screen["text"].startswith("alice") and "полный" in screen["text"] and "Действует до: 01.01.2036" in screen["text"]
    assert labels(screen) == ["Мои устройства", "+ Устройство", "Пароль от сайта", "Помощь"]
    info = client.get("/api/clients/alice/portal").json()
    assert info["telegram_linked"] and info["telegram_name"] == "Alice"
    assert any(e["kind"] == "telegram_linked" for e in client.get("/api/events").json()["events"])
    # Someone who takes the username later is not the bound account.
    bot.handle(tg("/start", sender=2002))
    assert "нет доступа" in api.text
    # The bound account keeps working after it changes its username; the labels of the old keyboard still work.
    bot.handle(tg("OpenVPN", username="renamed"))
    url = re.search(r"https://vpn\.example\.test(/p/\S+)", api.screen["text"])
    assert url and "OpenVPN Connect" in api.screen["text"] and "одноразовая" in api.screen["text"]
    assert "<cert>" in client.get(url.group(1) + "/download").text
    bot.handle(tg("🍏 Apple Relay"))                             # a button of 2.9.2 still works
    assert "Safari" in api.screen["text"]
    url = re.search(r"https://vpn\.example\.test(/p/\S+)", api.screen["text"])
    assert plistlib.loads(client.get(url.group(1) + "/download").content)["PayloadContent"][0]["Relays"]
    bot.handle(tg("Portal password"))                             # an old English button still works
    login = dict(re.findall(r"(Логин|Пароль): (\S+)", api.screen["text"]))
    browser = TestClient(app)
    try:
        assert browser.post("/api/portal/login", json={"username": login["Логин"], "password": login["Пароль"]}, headers=H).status_code == 200
        assert browser.get("/api/portal").json()["telegram_bot"] == "access_bot"
    finally:
        browser.close()
    bot.handle(tg("ℹ️ Мой доступ"))
    assert api.screen["text"].startswith("alice") and "Действует до: 01.01.2036" in api.screen["text"]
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
    monkeypatch.setattr(telegram_bot, "ACTIONS_PER_HOUR", 2)
    for _ in range(2):
        bot.handle(tg("OpenVPN"))
        assert "/p/" in api.text
    bot.handle(tg("OpenVPN"))
    assert "Слишком много запросов" in api.text
    monkeypatch.setattr(relay, "eligible", lambda name: None)
    bot.handle(tg("Portal password"))
    assert "закончился или отозван" in api.text


def test_telegram_api_errors_never_carry_the_token():
    from app import telegram_bot
    api = telegram_bot.Api("123:SECRET-TOKEN", base="http://127.0.0.1:9")
    with pytest.raises(telegram_bot.ApiError) as error:
        api.call("getMe", http_timeout=2)
    assert "SECRET" not in str(error.value)


def test_a_reused_client_name_does_not_inherit_a_telegram_binding(client, monkeypatch):
    from app import main
    db.execute("INSERT INTO clients (name, created_at, telegram, telegram_id, telegram_name) VALUES ('dave', 1, 'dave_tg', 777, 'Dave')")
    for stub in ("create_client", "set_guest", "set_static_ip"):
        monkeypatch.setattr(main.pki, stub, lambda *args, **kwargs: None)
    monkeypatch.setattr(main.pki, "list_clients", lambda *args, **kwargs: {})
    try:
        # the stubbed PKI issues no certificate, so the answer's final lookup of the client is a 404
        assert client.post("/api/clients", json={"name": "dave"}, headers=H).status_code in (201, 404)
        assert db.one("SELECT telegram, telegram_id, telegram_name FROM clients WHERE name = 'dave'") == \
            {"telegram": None, "telegram_id": None, "telegram_name": None}
    finally:
        db.execute("DELETE FROM clients WHERE name = 'dave'")


def test_telegram_bot_makes_no_link_without_a_public_address(client, telegram, monkeypatch):
    from app import main
    bot, api = telegram
    monkeypatch.setattr(main.settings, "profile_base_url", "")
    monkeypatch.setattr(main.network, "get_settings", lambda db=None: {"gateway": {"openvpn_host": ""}})
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    before = db.one("SELECT count(*) AS n FROM share_tokens")["n"]
    bot.handle(tg("OpenVPN"))
    assert "адрес сайта" in api.text and db.one("SELECT count(*) AS n FROM share_tokens")["n"] == before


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


def test_xray_share_link_shows_the_key_once(client, xray_on):
    from app.main import limiter
    r = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H)
    assert r.status_code == 200 and r.json()["import_url"] == ""
    path = "/p/" + r.json()["url"].rsplit("/p/", 1)[1]
    try:
        page = client.get(path)
        assert page.status_code == 200 and "Показать мой ключ" in page.text and "vless://" not in page.text
        key = client.get(path + "/download")
        assert key.status_code == 200 and key.headers["content-type"].startswith("text/html")
        assert "vless://uuid@vpn.example.test:8445?pbk=QRkey&amp;sid=1#alice&lt;x&gt;" in key.text   # escaped, and "QR" in a key is kept
        assert "<svg" in key.text and "<?xml" not in key.text and "script-src" not in key.headers["content-security-policy"]
        assert client.get(path + "/download").text == key.text        # the same key for a few minutes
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
    assert client.put("/api/xray/settings", json={"enabled": True, "inbound_id": None}, headers=H).status_code == 400


def test_telegram_bot_offers_xray_when_on(client, telegram, xray_on, monkeypatch):
    """A device in three steps: what it is, the app, the link (with its QR code), then the check."""
    from app import auth, xray
    bot, api = telegram
    assert client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H).status_code == 200
    bot.handle(tg("/start"))
    menu = len(api.sent)
    bot.handle_button(press("pf:android"))                      # Android: OpenVPN first, then its app
    screen = api.screen
    assert screen["message_id"] == menu and screen["text"].startswith("Android · OpenVPN · шаг 1 из 3")
    assert screen["reply_markup"]["inline_keyboard"][0][0]["url"].endswith("id=net.openvpn.openvpn")
    bot.handle_button(press("alt:android"))
    assert labels(api.screen) == ["OpenVPN", "Xray", "Назад"]
    bot.handle_button(press("st:android:xray:1"))
    assert "v2RayTun" in api.screen["text"] and api.screen["reply_markup"]["inline_keyboard"][0][0]["url"].endswith("com.v2raytun.android")
    bot.handle_button(press("st:android:xray:2"))
    screen = api.screen
    url = re.search(r"https://vpn\.example\.test/p/\S+", screen["text"]).group(0)
    assert "шаг 2 из 3" in screen["text"] and "Показать мой ключ" in screen["text"] and len(screen["text"]) < 700
    keyboard = screen["reply_markup"]["inline_keyboard"]
    assert keyboard[0][0] == {"text": "Открыть ссылку", "url": url} and keyboard[1][0]["copy_text"] == {"text": url}
    assert labels(screen)[2:] == ["QR-код", "Дальше", "Другие способы", "Главное меню"]
    assert db.one("SELECT label FROM share_tokens WHERE token_hash = ?", (auth.token_hash(url.rsplit("/", 1)[1]),))["label"] == "Android"
    bot.handle_button(press("qr"))                              # the QR code: a photo of its own, gone in 10 minutes
    photo = api.photos[-1]
    assert photo["protect_content"] is True and photo["files"]["photo"][1].startswith(b"\x89PNG") and api.notes[-1] == "QR-код отправлен"
    assert 1000 + len(api.photos) in [entry[2] for entry in json.loads(db.get_setting("telegram_delete", "[]"))]
    monkeypatch.setattr(xray, "online", lambda: {"alice": 1})
    bot.handle_button(press("st:android:xray:3"))
    assert "Готово! Xray в сети" in api.screen["text"] and api.notes[-1] == "Подключение есть"
    monkeypatch.setattr(xray, "online", lambda: {})
    bot.handle_button(press("st:android:xray:3"))
    assert "Пока не видим подключения" in api.screen["text"] and api.notes[-1] == "Пока не видно"
    bot.handle(tg("🚀 Xray"))                                   # the old keyboard's label opens a link at once
    assert "/p/" in api.screen["text"]
    bot.handle_button(press("get:relay"))                       # a button of 2.14 for a way that is off
    assert "Этот способ сейчас не работает" in api.screen["text"]


def test_xray_rule_sits_after_the_api_rule_and_is_written_once(monkeypatch):
    from app import xray
    template = {"routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                                      {"type": "field", "ip": ["geoip:cn"], "outboundTag": "blocked"}]},
                "outbounds": [{"protocol": "freedom", "tag": "direct"}]}
    calls = []
    def call(method, path, body=None, form=None, host=None):
        calls.append(path)
        if path == "panel/api/xray/":
            return json.dumps({"xraySetting": template})        # 3x-ui sends it JSON-encoded
        if path == "panel/api/xray/update":
            template.clear(); template.update(json.loads(form["xraySetting"]))
    monkeypatch.setattr(xray, "call", call)
    monkeypatch.setattr(xray, "host_networks", lambda: ["192.0.2.0/24"])
    monkeypatch.setattr(xray.network, "pushed_routes", lambda: ["198.51.100.0/24"])
    assert xray.ensure_rule("in-8445-tcp") is True
    rules = template["routing"]["rules"]
    assert rules[0]["inboundTag"] == ["api"] and rules[1]["ruleTag"] == xray.RULE_TAG and rules[2]["ip"] == ["geoip:cn"]
    assert rules[1]["ip"] == ["geoip:private", "192.0.2.0/24", "198.51.100.0/24"] and rules[1]["inboundTag"] == ["in-8445-tcp"]
    assert {"protocol": "blackhole", "tag": "blocked"} in template["outbounds"]
    assert "panel/api/server/restartXrayService" in calls
    calls.clear()
    assert xray.ensure_rule("in-8445-tcp") is False and calls == ["panel/api/xray/"]    # unchanged: no restart


def test_telegram_token_and_admin_chat_are_set_in_the_ui(client, monkeypatch):
    from app import main, telegram_bot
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
    bot = telegram_bot.Bot(None, db, link=main.bot_link, password=main.issue_portal_password, info=main.bot_info)
    monkeypatch.setattr(main, "bot", bot)
    monkeypatch.setattr(main.settings, "telegram_token", "")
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
        monkeypatch.setattr(main.settings, "telegram_token", "456:OTHER")
        r = client.put("/api/telegram/settings", json={"token": "", "admin_chat_id": 77}, headers=H).json()
        assert r["token_from_env"] is True and r["bot_username"] == "other_bot"
        assert main.telegram_config()["token"] == "456:OTHER"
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
    bot.handle(tg("/start", sender=5555, username="stranger"))
    assert any(m["chat_id"] == 4242 and "привязан к клиенту alice" in m["text"] for m in api.sent[-3:])


def test_the_3x_ui_panel_goes_into_the_gateway_file_and_the_sidebar(client, monkeypatch):
    from app import main, xray
    gateway = {"openvpn_host": "openvpn.example.test", "openvpn_backend": "http://192.0.2.20:8080"}
    state = TMP / "xui" / "openvpn-ui.json"
    assert xray.panel(gateway) is None                # 3x-ui has not started: no route, no link
    monkeypatch.setattr(main.network, "export_gateway", lambda db=None: {"version": 2})
    monkeypatch.setattr(main.network, "get_settings", lambda db=None: {"gateway": gateway})
    assert "xui_panel" not in client.get("/api/network/traefik.json").json()
    state.parent.mkdir(exist_ok=True)
    state.write_text(json.dumps({"base_path": "/AbC123xyz/", "token": "t"}))
    try:
        assert client.get("/api/network/traefik.json").json()["xui_panel"] == {"path": "/AbC123xyz/", "backend": "http://192.0.2.20:2053"}
        assert client.get("/api/me").json()["xui_url"] == "https://openvpn.example.test/AbC123xyz/"
        assert client.get("/api/xray/settings").json()["panel_url"] == "https://openvpn.example.test/AbC123xyz/"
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
                           link=None, password=None, info=None)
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


# -- device-bound relay profiles (2.10) -------------------------------------------------------
# An ACME client that does what iOS 18.7 did (tests/iphone): HTTP/1.1, ES256 with kid, one
# permanent-identifier, an empty device-attest-01 answer, a POST-as-GET of the order after
# finalize, a P-256 CSR with key usage and extended key usage. Keys and signatures come from
# the openssl command line; the DER handling here is independent of the server's.
import base64 as _b64  # noqa: E402

ACME_BASE = "https://vpn.example.com"


def _b64u(data):
    return _b64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _der_ints(sig):
    """(r, s) from a DER ECDSA signature."""
    assert sig[0] == 0x30
    i = 2 if sig[1] < 0x80 else 2 + (sig[1] & 0x7F)
    out = []
    for _ in range(2):
        assert sig[i] == 0x02
        n = sig[i + 1]
        out.append(int.from_bytes(sig[i + 2:i + 2 + n], "big"))
        i += 2 + n
    return out


class Phone:
    def __init__(self, client, tmp):
        self.client, self.tmp = client, Path(tmp)
        self.tmp.mkdir(parents=True, exist_ok=True)
        self.key = self.tmp / "account.pem"
        ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.key))
        spki = subprocess.run(["openssl", "ec", "-in", str(self.key), "-pubout", "-outform", "DER"],
                              check=True, capture_output=True).stdout
        point = spki[-64:]
        self.jwk = {"kty": "EC", "crv": "P-256", "x": _b64u(point[:32]), "y": _b64u(point[32:])}
        self.kid = None
        self.device_key = self.tmp / "device.pem"
        ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(self.device_key))

    def nonce(self):
        response = self.client.head("/acme/new-nonce")
        assert response.status_code == 200
        return response.headers["replay-nonce"]

    def post(self, path, payload, *, nonce=None, url=None, sign_with=None):
        return self.client.post(path, content=self.jws(path, payload, nonce=nonce, url=url, sign_with=sign_with),
                                headers={"Content-Type": "application/jose+json"})

    def jws(self, path, payload, *, nonce=None, url=None, sign_with=None):
        protected = {"alg": "ES256", "nonce": nonce or self.nonce(), "url": url or ACME_BASE + path}
        if self.kid:
            protected["kid"] = self.kid
        else:
            protected["jwk"] = self.jwk
        p64 = _b64u(json.dumps(protected).encode())
        body64 = "" if payload is None else _b64u(json.dumps(payload).encode())
        der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(sign_with or self.key)],
                             input=(p64 + "." + body64).encode(), check=True, capture_output=True).stdout
        r, s = _der_ints(der)
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return json.dumps({"protected": p64, "payload": body64, "signature": _b64u(sig)})

    def csr(self, cn):
        return subprocess.run(["openssl", "req", "-new", "-key", str(self.device_key), "-subj", "/CN=" + cn, "-outform", "DER",
                               "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=clientAuth"],
                              check=True, capture_output=True).stdout

    def enrol(self, code, cn):
        """The whole exchange; returns (final response, certificate chain PEM or None)."""
        directory = self.client.get("/acme/directory").json()
        assert directory["newOrder"] == ACME_BASE + "/acme/new-order"
        response = self.post("/acme/new-account", {"termsOfServiceAgreed": True})
        assert response.status_code == 201, response.text
        self.kid = response.headers["location"]
        # RFC 8555: the account object carries its "orders" URL, and the account can be read back.
        assert response.json() == {"status": "valid", "orders": self.kid + "/orders"}
        account = self.post(self.kid.removeprefix(ACME_BASE), None)
        assert account.status_code == 200 and account.json()["orders"] == self.kid + "/orders"
        assert self.post(self.kid.removeprefix(ACME_BASE) + "/orders", None).json() == {"orders": []}
        response = self.post("/acme/new-order", {"identifiers": [{"type": "permanent-identifier", "value": code}]})
        if response.status_code != 201:
            return response, None
        order_url, order = response.headers["location"], response.json()
        authz = self.post(order["authorizations"][0].removeprefix(ACME_BASE), None).json()
        challenge = authz["challenges"][0]
        assert challenge["type"] == "device-attest-01"
        response = self.post(challenge["url"].removeprefix(ACME_BASE), {})
        assert response.json()["status"] == "valid", response.text
        response = self.post(order["finalize"].removeprefix(ACME_BASE), {"csr": _b64u(self.csr(cn))})
        if response.status_code != 200:
            return response, None
        assert self.post(order_url.removeprefix(ACME_BASE), None).json()["status"] == "valid"
        chain = self.post(response.json()["certificate"].removeprefix(ACME_BASE), None)
        assert chain.headers["content-type"].startswith("application/pem-certificate-chain")
        return response, chain.text


def fingerprint(chain):
    leaf = chain.split("-----END CERTIFICATE-----")[0] + "-----END CERTIFICATE-----\n"
    der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=leaf.encode(), check=True, capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()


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


def bound_download(client):
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 200, response.text
    profile = plistlib.loads(response.content)
    identity, payload = profile["PayloadContent"]
    entry = payload["Relays"][0]
    assert identity["PayloadType"] == "com.apple.security.acme" and identity["HardwareBound"] is True
    assert identity["DirectoryURL"] == ACME_BASE + "/acme/directory"
    assert entry["PayloadCertificateUUID"] == identity["PayloadUUID"]
    device = entry["AdditionalHTTPHeaderFields"]["Authorization"].removeprefix("Bearer device:")
    return profile, identity["ClientIdentifier"], device


def test_bound_profile_works_on_one_device_only(client, bound, tmp_path):
    profile, code, device = bound_download(client)
    # The same identifier as an unbound profile: installing it replaces that one on the phone.
    assert profile["PayloadIdentifier"].startswith("org.openvpn.apple-relay.")
    assert client.get("/api/clients/alice/relay-devices").json()["devices"][0]["state"] == "waiting"
    token = "Bearer device:" + device
    # Before the phone has its certificate, the file alone opens nothing.
    assert relay.authorize(db, token, device="ab" * 32) is None
    phone = Phone(client, tmp_path / "phone")
    response, chain = phone.enrol(code, "relay-device-" + device)
    assert response.status_code == 200, response.text
    fp = fingerprint(chain)
    policy = relay.authorize(db, token, device=fp)
    assert policy["client"] == "alice" and policy["credential_id"] == "device:" + device
    # The header lifted from the file, without that phone's certificate, is refused.
    assert relay.authorize(db, token, device="") is None
    assert relay.authorize(db, token, device="ab" * 32) is None
    assert client.post("/api/relay/authorize", headers={"Authorization": token}).status_code == 403
    # A copy of the file on a second phone: refused at the order, so iOS installs nothing.
    other = Phone(client, tmp_path / "other")
    response, chain2 = other.enrol(code, "relay-device-" + device)
    assert response.status_code == 403 and chain2 is None
    assert response.json()["type"] == "urn:ietf:params:acme:error:rejectedIdentifier"
    assert response.headers["replay-nonce"]
    # The same phone again (a dropped connection): the same certificate.
    phone.kid = None
    again, chain3 = phone.enrol(code, "relay-device-" + device)
    assert again.status_code == 200 and fingerprint(chain3) == fp
    listed = client.get("/api/clients/alice/relay-devices").json()
    assert [d["state"] for d in listed["devices"]] == ["active"] and listed["bound"] is True
    # Revoking the device closes it for good.
    assert client.delete(f"/api/clients/alice/relay-devices/{device}", headers=H).status_code == 200
    assert relay.authorize(db, token, device=fp) is None
    assert client.get("/api/clients/alice/relay-devices").json()["devices"][0]["state"] == "revoked"


def test_bound_profile_dns_settings_use_the_device_identity(client, bound, monkeypatch):
    from app.settings import settings
    assert len(bound_download(client)[0]["PayloadContent"]) == 2
    monkeypatch.setattr(settings, "relay_dns", True)
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 200, response.text
    identity, relay_payload, dns = plistlib.loads(response.content)["PayloadContent"]
    device = relay_payload["Relays"][0]["AdditionalHTTPHeaderFields"]["Authorization"].removeprefix("Bearer device:")
    assert dns["PayloadType"] == "com.apple.dnsSettings.managed"
    assert dns["DNSSettings"] == {"DNSProtocol": "HTTPS", "AllowFailover": True, "PayloadCertificateUUID": identity["PayloadUUID"],
                                  "ServerURL": bound["url"] + "/dns-query/device%3A" + device}


def test_bound_profiles_stop_at_the_device_limit(client, bound, tmp_path):
    link = client.post("/api/clients/alice/share", json={"kind": "relay", "hours": 1}, headers=H).json()["url"]
    for i in range(2):
        _, code, device = bound_download(client)
        response, _ = Phone(client, tmp_path / f"p{i}").enrol(code, "relay-device-" + device)
        assert response.status_code == 200
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 409 and "remove one" in response.json()["detail"]
    # No new link for a full client; one made earlier tells the person what to do, in their language.
    assert client.post("/api/clients/alice/share", json={"kind": "relay", "hours": 1}, headers=H).status_code == 409
    page = client.get(urlsplit_path(link) + "/download")
    assert page.status_code == 409 and "Слишком много устройств" in page.text


def urlsplit_path(url):
    from urllib.parse import urlsplit
    return urlsplit(url).path


def test_acme_refuses_what_a_phone_would_not_send(client, bound, tmp_path):
    _, code, device = bound_download(client)
    phone = Phone(client, tmp_path / "phone")
    assert phone.post("/acme/new-account", {}, nonce="made-up").json()["type"].endswith(":badNonce")
    assert phone.post("/acme/new-account", {}, url="https://elsewhere.example/acme/new-account").status_code == 401
    stranger = tmp_path / "stranger.pem"
    ossl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(stranger))
    assert phone.post("/acme/new-account", {}, sign_with=stranger).status_code == 400
    response = phone.post("/acme/new-account", {})
    phone.kid = response.headers["location"]
    unknown = phone.post("/acme/new-order", {"identifiers": [{"type": "permanent-identifier", "value": "guess"}]})
    assert unknown.status_code == 403
    # Finalize before the challenge: not ready.
    order = phone.post("/acme/new-order", {"identifiers": [{"type": "permanent-identifier", "value": code}]}).json()
    early = phone.post(order["finalize"].removeprefix(ACME_BASE), {"csr": _b64u(phone.csr("x"))})
    assert early.status_code == 403
    assert client.get("/acme/new-nonce").status_code == 204


def test_portal_only_requests_reach_acme(client, bound):
    response = client.get("/acme/directory", headers={"X-OpenVPN-Portal-Only": "1"})
    assert response.status_code == 200 and response.json()["newNonce"] == ACME_BASE + "/acme/new-nonce"
    assert client.get("/api/clients", headers={"X-OpenVPN-Portal-Only": "1"}).status_code == 404


def test_turning_binding_on_runs_the_self_test(client, configured, monkeypatch):
    calls = []
    monkeypatch.setattr(relay, "device_self_test", lambda db, config: calls.append(config) or (_ for _ in ()).throw(pki.PkiError("signer says no")))
    response = client.put("/api/relay/settings", json={**configured, "devices": True}, headers=H)
    assert response.status_code == 400 and "signer says no" in response.text and calls
    assert client.get("/api/relay/settings").json()["devices"] is False
    # Saving the other relay fields keeps binding as it was (the network form sends only these).
    assert client.put("/api/relay/settings", json={"enabled": True, "url": configured["url"]}, headers=H).json()["devices"] is False


# -- one number of configs per client: relay devices and Xray keys together (2.11) ------------
class FakePanel:
    """3x-ui's client API as xray.py uses it (shapes verified against 3x-ui 3.11)."""
    def __init__(self):
        self.clients, self.xray_state, self.restarts = {}, "running", 0

    def __call__(self, method, path, body=None, form=None, host=None):
        from urllib.parse import unquote
        if method == "GET" and path == "panel/api/server/status":       # trimmed; 3.11 answers this to GET only
            return {"xray": {"state": self.xray_state, "errorMsg": "", "version": "26.10.21"}, "panelVersion": "3.11.0"}
        if method == "POST" and path == "panel/api/server/restartXrayService":
            self.restarts += 1
            return None
        if path == "panel/api/inbounds/options":
            return [{"id": 1, "remark": "reality", "port": 8445, "protocol": "vless", "tag": "in-8445", "tlsFlowCapable": True}]
        if path == "panel/api/clients/list":
            return [{"client": dict(c), "inboundIds": [1]} for c in self.clients.values()]
        if path == "panel/api/clients/add":
            self.clients[body["client"]["email"]] = dict(body["client"])
            return None
        if path.startswith("panel/api/clients/del/"):
            del self.clients[unquote(path.rsplit("/", 1)[1])]
            return None
        if path.startswith("panel/api/clients/links/"):
            email = unquote(path.rsplit("/", 1)[1])
            return [f"vless://uuid-{email}@{host}:8445?security=reality#{email}"]
        if path.startswith("panel/api/clients/get/"):
            return {"client": dict(self.clients[unquote(path.rsplit("/", 1)[1])])}
        if path.startswith("panel/api/clients/update/"):
            self.clients[unquote(path.rsplit("/", 1)[1])].update(body)
            return None
        raise AssertionError(path)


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
    from app import main, xray
    killed = []
    monkeypatch.setattr(main.mgmt, "kill", lambda name: killed.append(name) or "SUCCESS")
    monkeypatch.setattr(xray, "ensure_rule", lambda tag: False)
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
    bot.handle(tg("/xray"))
    text = api.screen["text"]
    assert "Все места заняты: 2 из 2" in text and "администратор" not in text and "/p/" not in text
    # The way out is one tap: the device unused the longest.
    assert labels(api.screen)[0].startswith("Удалить «Xray от") and api.screen["reply_markup"]["inline_keyboard"][0][0]["style"] == "danger"


def press(data, sender=1001, username="Alice_TG", date=None, message_id=None):
    """A press on a button of the chat's current menu (or of the message given)."""
    if message_id is None:
        row = db.one("SELECT message_id FROM telegram_screens WHERE chat_id = ?", (sender,))
        message_id = row["message_id"] if row else 7
    return {"id": "cb-" + data, "data": data, "from": {"id": sender, "username": username, "first_name": "Alice"},
            "message": {"message_id": message_id, "date": date or int(time.time()), "chat": {"id": sender, "type": "private"}}}


def test_bot_lists_configs_and_removes_one_after_asking(client, panel, telegram, tmp_path, monkeypatch):
    from app import auth
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", ACME_BASE)     # the telegram fixture sets its own
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    bot.handle(tg("/start"))
    bot.handle_button(press("home"))
    assert api.screen["text"].startswith("alice · устройств 0 из 2")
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
    bot.handle(tg("Мои подключения"))                            # the old keyboard's label
    message = api.screen
    assert message["text"].startswith("Мои устройства · 2 из 2") and "○ Apple Relay от" in message["text"] and "○ Xray от" in message["text"]
    assert [label.split(" от ")[0] for label in labels(message)] == ["Apple Relay", "Xray", "OpenVPN", "+ Устройство", "Назад"]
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
    assert panel.clients == {} and "Удалено" in api.edits[-1]["text"] and "· 1 из 2" in api.edits[-1]["text"]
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
    assert "Перевыпустить «iPhone Анны»" in api.edits[-1]["text"]
    bot.handle_button(press(f"re:relay:{device}:y"))
    assert client.get("/api/clients/alice/relay-devices").json()["devices"][0]["state"] == "revoked"
    assert api.edits[-1]["text"].startswith("iPhone Анны · новый профиль") and "/p/" in api.edits[-1]["text"]
    url = re.search(r"/p/(\S+)", api.edits[-1]["text"]).group(1)
    assert db.one("SELECT label FROM share_tokens WHERE token_hash = ?", (auth.token_hash(url),))["label"] == "iPhone Анны"
    # An old button pressed again changes nothing: the message shows what is left.
    edits = len(api.edits)
    bot.handle_button(press(f"rm:relay:{device}"))
    assert api.notes[-1] == "Уже удалено" and len(api.edits) == edits + 1 and "· 1 из 2" in api.edits[-1]["text"]
    assert len(api.sent) == sent and len(api.answered) == len(api.notes)      # no new messages; every press answered


def test_bot_home_shows_each_device_and_help_answers(client, panel, telegram, monkeypatch):
    from app import main, xray
    monkeypatch.setattr(main.settings, "profile_base_url", ACME_BASE)     # the telegram fixture sets its own
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    email = db.one("SELECT email FROM xray_keys WHERE client_name = 'alice'")["email"]
    db.execute("UPDATE xray_keys SET label = 'Pixel' WHERE email = ?", (email,))
    bound_download(client)                                      # a relay profile, not installed yet
    live = main.collector.snapshot()
    live["clients"] = [{"cn": "alice", "proto": "udp"}]
    monkeypatch.setattr(main.collector, "snapshot", lambda: live)
    monkeypatch.setattr(xray, "online", lambda: {"alice": 1})
    monkeypatch.setattr(xray, "online_keys", lambda: {email})
    bot.handle(tg("/start"))
    bot.handle(tg("/start"))
    text = api.screen["text"]
    assert text.startswith("alice · устройств 2 из 2") and "● Pixel · Xray · в сети" in text
    assert "○ Apple Relay от" in text and "скачан, ещё не установлен" in text and "● OpenVPN · подключено устройств: 1" in text
    bot.handle_button(press("help"))
    assert labels(api.screen)[:2] == ["Не подключается", "Не открывается сайт или приложение"]
    bot.handle_button(press("hp:conn"))
    assert api.screen["text"].startswith("Не подключается\n\n1.") and labels(api.screen)[-1] == "Назад"
    bot.handle_button(press("hp:about"))
    assert "всего их у вас до 2" in api.screen["text"]
    bot.handle_button(press("hp:nothing"))
    assert api.notes[-1] == "Кнопка устарела"


def test_bot_hides_configs_when_nothing_is_counted(client, configured, telegram):
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    bot.handle(tg("/start"))
    bot.handle_button(press("home"))
    assert "устройств" not in api.screen["text"].split("\n")[0] and "Apple Relay и Xray" not in api.screen["text"]
    bot.handle(tg("/configs"))
    assert "OpenVPN · один профиль на все устройства" in api.screen["text"] and labels(api.screen) == ["OpenVPN", "+ Устройство", "Назад"]


def test_a_spent_link_gives_the_same_config_without_a_second_slot(client, panel):
    from app import auth, main
    link = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H).json()["url"]
    first = client.get(urlsplit_path(link) + "/download")
    second = client.get(urlsplit_path(link) + "/download")
    assert first.status_code == second.status_code == 200 and first.text == second.text and "vless://" in first.text
    assert len(panel.clients) == 1 and client.get("/api/clients/alice/relay-devices").json()["used"] == 1
    relay_link = client.post("/api/clients/alice/share", json={"kind": "relay"}, headers=H).json()["url"]
    a = client.get(urlsplit_path(relay_link) + "/download")
    b = client.get(urlsplit_path(relay_link) + "/download")
    assert a.status_code == b.status_code == 200 and a.content == b.content
    assert len([d for d in client.get("/api/clients/alice/relay-devices").json()["devices"] if d["state"] == "waiting"]) == 1
    # A link that could not be served stays unused: the next try works.
    full = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H)
    assert full.status_code == 409


def test_a_failed_download_leaves_the_link_usable(client, panel, monkeypatch):
    from app import xray
    link = client.post("/api/clients/alice/share", json={"kind": "xray"}, headers=H).json()["url"]
    real = xray.link
    monkeypatch.setattr(xray, "link", lambda db, name, label=None: (_ for _ in ()).throw(pki.PkiError("3x-ui is not reachable")))
    assert client.get(urlsplit_path(link) + "/download").status_code == 400
    monkeypatch.setattr(xray, "link", real)
    assert client.get(urlsplit_path(link) + "/download").status_code == 200 and len(panel.clients) == 1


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
    from app import main, telegram_bot
    bot = telegram_bot.Bot(api, db, link=main.bot_link, password=main.portal_password, info=main.bot_info,
                           configs=main.bot_configs, remove=main.bot_remove_config, add_client=main.bot_add_client,
                           admin=main.BotAdmin(), rename=main.bot_rename_config)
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
    from app import telegram_bot
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    def urlopen(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 429, "Too Many Requests", {}, io.BytesIO(
            b'{"ok": false, "error_code": 429, "description": "Too Many Requests: retry after 7", "parameters": {"retry_after": 7}}'))
    monkeypatch.setattr(telegram_bot.urllib.request, "urlopen", urlopen)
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


def test_bot_password_once_per_press_and_valid_only_once_delivered(client, telegram, monkeypatch):
    from fastapi.testclient import TestClient
    from app import telegram_bot
    bot, api = telegram
    client.put("/api/clients/alice/telegram", json={"username": "alice_tg"}, headers=H)
    def login(password):
        browser = TestClient(app)
        try:
            return browser.post("/api/portal/login", json={"username": "alice", "password": password}, headers=H).status_code == 200
        finally:
            browser.close()
    bot.handle(tg("Пароль от сайта"))
    message, message_id = api.screen, len(api.sent)
    first = re.search(r"Пароль: (\S+)", message["text"]).group(1)
    assert message["protect_content"] is True and "исчезнет с экрана" in message["text"]
    assert message["reply_markup"]["inline_keyboard"][0][0]["copy_text"] == {"text": first} and labels(message)[-1] == "Назад"
    # A second press, or the same update again, within a minute makes no other password.
    bot.handle(tg("Пароль от сайта"))
    assert "меньше минуты назад" in api.screen["text"] and login(first)
    # A message Telegram does not take leaves the old password working.
    bot._passwords.clear()
    def refuse(method, http_timeout=15, **params):
        if method == "sendMessage" and params.get("protect_content"):
            raise telegram_bot.ApiError("sendMessage: Bad Gateway")
        return FakeTelegram.call(api, method, http_timeout, **params)
    monkeypatch.setattr(api, "call", refuse)
    bot.process(api, tg_update(50, "Пароль от сайта"))
    assert "Не получилось" in api.text and login(first)
    monkeypatch.undo()
    # The password comes off the screen after 10 minutes, also by the bot after a restart, if the
    # screen still shows it.
    assert [1001, message_id] in [p[1:3] for p in json.loads(db.get_setting("telegram_delete"))]
    db.execute("UPDATE telegram_screens SET message_id = ?, view = 'password' WHERE chat_id = 1001", (message_id,))
    later = FakeTelegram()
    new_bot(later).delete_due(now=time.time() + 300)
    assert later.edits == []
    new_bot(later).delete_due(now=time.time() + 601)
    assert later.edits[-1]["message_id"] == message_id and "убран с экрана" in later.edits[-1]["text"]
    assert first not in later.edits[-1]["text"] and json.loads(db.get_setting("telegram_delete")) == []


def test_admin_adds_a_client_from_the_bot_and_its_start_link_binds_once(client, telegram, monkeypatch):
    from app import main
    bot, api = telegram
    bot.admin_chat = 4242
    for stub in ("create_client", "set_guest", "set_static_ip"):
        monkeypatch.setattr(main.pki, stub, lambda *args, **kwargs: None)
    monkeypatch.setattr(main, "find_client", lambda name: {"name": name})     # the stubbed PKI issues no certificate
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
    bot = telegram_bot.Bot(FakeTelegram(), None, link=None, password=None, info=None)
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
    # menu, and that message goes: a link or a password never shows in a message that can be forwarded.
    bot.handle_button(press("password", message_id=5))
    assert api.screen is api.sent[-1] and api.sent[-1]["protect_content"] is True and "Пароль:" in api.sent[-1]["text"]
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
    from app import main, telegram_bot
    bot, api = telegram
    bot.admin_chat = 4242
    made, index = {}, (TMP / "pki" / "index.txt").read_text()
    def create(name, days, passphrase, static_ip):      # easy-rsa is not here: a test certificate instead
        made.update(name=name, days=days)
        issue(TMP / "pki", name, "client", "20260101000000Z", "20360101000000Z")
    monkeypatch.setattr(main.pki, "create_client", create)
    monkeypatch.setattr(main.pki, "set_static_ip", lambda *args, **kwargs: None)
    real_guest = main.pki.set_guest
    monkeypatch.setattr(main.pki, "set_guest", lambda name, guest: (made.update(guest=guest) if name == "newbie_tg" else None, real_guest(name, guest)))
    monkeypatch.setattr(main.mgmt, "kill", lambda name: "SUCCESS")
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
        monkeypatch.setattr(main.pki, "renew_client", lambda name, days=None: renewed.append((name, days)))
        monkeypatch.setattr(main.relay, "renewed", lambda db, name, serial: None)
        # A renewal runs from today: it never shortens the access (alice's runs to 2036).
        assert "дольше года" in tap("ux:" + key)["text"] and tap(f"ux:{key}:90") and api.notes[-1] == "Кнопка устарела" and renewed == []
        card = bot.admin.card
        monkeypatch.setattr(bot.admin, "card", lambda name: {**card(name), "expires_at": int(time.time()) + 10 * 86400})
        assert labels(tap("ux:" + key))[:3] == ["30 дн.", "90 дн.", "1 год"]
        assert "Продлено" in tap(f"ux:{key}:90")["text"] and renewed == [("alice", 90)]
        revoked = []
        monkeypatch.setattr(main.pki, "revoke_client", lambda name, reason=None: revoked.append((name, reason)))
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
    from app import main, telegram_bot, xray
    bot, api = telegram
    bot.admin_chat = 4242
    monkeypatch.setattr(main.mgmt, "kill", lambda name: "SUCCESS")
    monkeypatch.setattr(xray, "ensure_rule", lambda tag: False)
    boss, other = {"id": 3003, "username": "Boss_TG", "first_name": "Boss"}, {"id": 7007, "username": "x_admin"}
    def tap(data, who=boss, message_id=None):
        bot.handle_button(press(data, who["id"], who.get("username"), message_id=message_id) | {"from": who})
        return api.screen
    to = lambda chat, text: [m for m in api.sent if m["chat_id"] == chat and text in m["text"]]
    index = (TMP / "pki" / "index.txt").read_text()
    def create(name, days, passphrase, static_ip):
        issue(TMP / "pki", name, "client", "20260101000000Z", "20360101000000Z")
    monkeypatch.setattr(main.pki, "create_client", create)
    monkeypatch.setattr(main.pki, "set_static_ip", lambda *args, **kwargs: None)
    client.post("/api/telegram/admins", json={"account": "@boss_tg"}, headers=H)
    client.post("/api/telegram/admins", json={"account": "7007"}, headers=H)
    client.put("/api/clients/alice/telegram", json={"username": "@alice_tg"}, headers=H)
    db.execute("INSERT INTO clients (name, created_at, added_by) VALUES ('alice', 1, 3003) "
               "ON CONFLICT (name) DO UPDATE SET added_by = excluded.added_by")
    key = telegram_bot.Bot.key("alice")
    try:
        bot.handle(tg("/start", sender=3003, username="Boss_TG"))
        bot.handle(tg("/start"))                                    # alice binds: the admin who added her hears it
        assert to(3003, "привязан к клиенту alice") and not to(4242, "привязан к клиенту alice")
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
        # A new device of alice's: the admin who added her hears it.
        email = xray.keys(db, "alice")[0]["id"]
        db.set_setting("telegram_enrolled", str(int(time.time()) - 100))
        db.execute("UPDATE xray_keys SET created_at = ?, label = 'Pixel' WHERE email = ?", (int(time.time()) - 10, email))
        bot.notice_enrolments()
        assert to(3003, "У alice новое устройство: Pixel · Xray. Устройств: 1 из 3.")
        # A user without a Telegram name: invite link only.
        tap("add")
        bot.handle({**tg("plain_one", sender=3003, username="Boss_TG"), "message_id": 92})
        assert "Telegram: по ссылке-приглашению" in api.screen["text"] and "Имя клиента: plain_one" in api.screen["text"]
        tap("wa:ok")
        assert db.one("SELECT telegram, added_by FROM clients WHERE name = 'plain_one'") == {"telegram": None, "added_by": 3003}
        invite = to(3003, "Приглашение для plain_one")[-1]
        assert "https://t.me/access_bot?start=" in invite["text"] and "без неё" not in invite["text"]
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
    from app import main
    bot, api = telegram
    bot.admin_chat = 4242
    owner, boss = {"id": 4242, "username": "the_admin", "first_name": "Owner"}, {"id": 3003, "username": "boss_tg"}
    def tap(data, who=owner, message_id=None):
        bot.handle_button(press(data, who["id"], who.get("username"), message_id=message_id) | {"from": who})
        return api.screen
    live = main.collector.snapshot()
    live.update(updated_at=int(time.time()), connected=True, relay_ready=True, clients=[{"cn": "alice", "proto": "udp"}])
    monkeypatch.setattr(main.collector, "snapshot", lambda: live)
    signals = []
    monkeypatch.setattr(main.mgmt, "signal", lambda name: signals.append(name) or "SUCCESS: signal SIGTERM thrown")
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
        assert f"Версия: {main.__version__}" in screen["text"] and labels(screen)[:2] == ["Перезапустить OpenVPN", "Перезапустить Xray"]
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
        monkeypatch.setattr(main.BotAdmin, "health", staticmethod(lambda: dict(state)))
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
        bot.watch_server()
        assert api.sent[-1]["text"].startswith("Xray снова работает (не работал с")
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
            raise main.ManagementError("connection refused")
        monkeypatch.setattr(main.mgmt, "signal", refused)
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
    from app import main, telegram_bot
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
    monkeypatch.setattr(main.pki, "create_client", create)
    monkeypatch.setattr(main.pki, "set_static_ip", lambda *args, **kwargs: None)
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
        assert "Вы уже добавили столько пользователей, сколько разрешено (1)" in tap("wa:ok", boss)["text"]
        bot.handle(tg("/add second_one @second_tg", sender=3003, username="Boss_TG"))
        assert "сколько разрешено (1)" in api.sent[-1]["text"] and db.one("SELECT 1 AS x FROM clients WHERE name = 'second_one'") is None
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
    from app import main, xray
    client.post("/api/clients/alice/xray-keys", json={}, headers=H)
    live = main.collector.snapshot()
    live["clients"] = [{"cn": "alice", "proto": "udp"}, {"cn": "alice", "proto": "tcp"}]
    live["relay"] = [{"client": "alice", "active": 4, "devices": 1}]
    monkeypatch.setattr(main.collector, "snapshot", lambda: live)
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


# -- 2.13: access fixes -------------------------------------------------------------------------
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402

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
    from app import main, xray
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
        return main.share_content(token, "alice", "xray", Peer)

    def fail_first():
        time.sleep(0.8)
        go.set()
    (_, first), (content, error), _ = run_threads(lambda: main.share_content(token, "alice", "xray", Peer), second, fail_first)
    assert isinstance(first, pki.PkiError) and error is None, error
    assert content.startswith(b"vless://") and len(panel.clients) == 1


def test_a_link_whose_first_fetch_died_works_again_later(client, panel, monkeypatch):
    from app import main, xray
    token = share_token(client, "xray")
    real, stuck, calls = xray.link, threading.Event(), []

    def link(db_, name, label=None):
        calls.append(name)
        if len(calls) == 1:
            stuck.wait(10)              # the request that spent the link never comes back (the UI stopped)
            raise pki.PkiError("gone")
        return real(db_, name)
    monkeypatch.setattr(xray, "link", link)
    first = threading.Thread(target=run_threads, args=(lambda: main.share_content(token, "alice", "xray", Peer),))
    first.start()
    time.sleep(0.3)
    try:
        monkeypatch.setattr(main, "time", Later(300))
        again = client.get(f"/p/{token}/download")
        assert again.status_code == 200 and "vless://" in again.text
    finally:
        stuck.set()
        first.join(5)
    # The dead request ending late does not make the link unused again.
    assert client.get(f"/p/{token}/download").text == again.text and len(panel.clients) == 1


def test_a_served_link_stays_spent_after_its_grace(client, panel, monkeypatch):
    from app import main
    token = share_token(client, "xray")
    assert client.get(f"/p/{token}/download").status_code == 200
    db.execute("UPDATE share_tokens SET served_until = ? WHERE served_until IS NOT NULL", (int(time.time()) - 1,))
    db.rollup()
    monkeypatch.setattr(main, "time", Later(300))
    assert client.get(f"/p/{token}/download").status_code == 404 and len(panel.clients) == 1


def test_a_reused_name_starts_with_the_default_number_and_no_devices(client, monkeypatch):
    from app import configs, main
    for stub in ("create_client", "set_guest", "set_static_ip"):
        monkeypatch.setattr(main.pki, stub, lambda *args, **kwargs: None)
    monkeypatch.setattr(main.pki, "list_clients", lambda *args, **kwargs: {})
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
    from app import configs, main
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
        limiter = getattr(main, "acme_limiter", None)
        if limiter:
            limiter._state.clear()


def test_two_phones_finishing_at_once_get_one_place(client, bound, tmp_path, monkeypatch):
    from app import configs, main, relay_devices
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
    results = run_threads(*[lambda r=r, b=b: main.acme_handle(r, b) for r, b in finals])
    assert sorted(e is None for _, e in results) == [False, True], results
    assert relay_devices.active_count(db, "alice") == 1


def test_portal_download_at_the_limit_is_refused(client, bound, portal):
    bound_download(client)
    bound_download(client)
    response = portal.post("/api/portal/relay.mobileconfig", headers=H)
    assert response.status_code == 409 and "remove one" in response.json()["detail"]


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
    from app import main
    notes = []
    monkeypatch.setattr(main.bot, "notify_admin", notes.append)
    monkeypatch.setattr(type(main.bot), "configured", property(lambda self: True))
    assert client.get("/api/relay/settings").json()["inactive_days"] == 30
    for wrong in (-1, 366):
        assert client.put("/api/relay/settings", json={"inactive_days": wrong}, headers=H).status_code == 422
    _, code, device = bound_download(client)
    response, chain = Phone(client, tmp_path / "phone").enrol(code, "relay-device-" + device)
    token, fp = "Bearer device:" + device, fingerprint(chain)
    db.execute("UPDATE relay_devices SET enrolled_at = enrolled_at - 31 * 86400 WHERE id = ?", (device,))
    assert client.put("/api/relay/settings", json={"inactive_days": 0}, headers=H).json()["inactive_days"] == 0
    main.expire_relay_devices()
    assert relay.authorize(db, token, device=fp) and notes == []        # 0 = off
    assert client.put("/api/relay/settings", json={"inactive_days": 30}, headers=H).status_code == 200
    told = []
    monkeypatch.setattr(main.bot, "notify_client", lambda name, text: told.append((name, text)) or True)
    db.execute("DELETE FROM relay_sessions WHERE client_name = 'quiet-check'")
    if (db.one("SELECT MAX(last_seen) AS t FROM relay_sessions")["t"] or 0) < time.time() - 86400:
        main.expire_relay_devices()                                     # the relay reported nothing for a day
        assert relay.authorize(db, token, device=fp) and notes == [] and told == []
    now = int(time.time())
    db.execute("INSERT INTO relay_sessions (id, grp, client_name, credential_id, transport, started_at, last_seen, "
               "sampled_at, active, accepted, denied, failed, bytes_up, bytes_down, uncounted) "
               "VALUES ('quiet-check', 'quiet-check', 'quiet-check', 'x', 'http2', ?, ?, ?, 0, 1, 0, 0, 0, 0, 0)", (now, now, now))
    try:
        main.expire_relay_devices()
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
    from app import main
    smtp = FakeSmtp()
    try:
        assert client.post("/api/clients/alice/email", json={"to": "a@example.test", "kinds": ["openvpn"]}, headers=H).status_code == 400   # not set up
        client.put("/api/mail/settings", json={"host": "127.0.0.1", "port": smtp.port, "security": "none",
                                               "sender": "vpn@example.test"}, headers=H)
        monkeypatch.setattr(main.settings, "profile_base_url", "https://get.example.test")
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
        sent = main.BotAdmin().email("alice", "b@example.test", {"username": "telegram:@owner"})
        assert sent["sent"][0] == "openvpn" and smtp.messages[-1]["to"] == ["b@example.test"]
        with pytest.raises(main.telegram_bot.Refused):
            main.BotAdmin().email("alice", "nope", {"username": "telegram:@owner"})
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
