"""Relay profiles: transport, credentials, signing, the network settings."""
import copy
import hashlib
import json
import plistlib

import pytest
from app import pki, relay
from app.core import db
from app.main import app

from .env import H, download, authorize


def test_profile_and_revoke(client, configured):
    profile, token = download(client)
    payload = profile["PayloadContent"][0]
    assert payload["PayloadType"] == "com.apple.relay.managed"
    assert payload["MatchDomains"] == []
    assert payload["Relays"][0]["HTTP2RelayURL"].endswith("/{target_host}/{target_port}/")
    assert "HTTP3RelayURL" not in payload["Relays"][0]
    assert download(client) == (profile, token)  # repeat downloads don't break installed profiles
    auth = {"Authorization": token}
    assert authorize(auth["Authorization"]).json()["allowed_cidrs"] == ["0.0.0.0/0", "::/0"]
    assert client.delete("/api/clients/alice/relay", headers=H).status_code == 200
    assert authorize(auth["Authorization"]).status_code == 403
    assert download(client)[1] != token
    updated = {**configured, "url": "https://new-relay.example.com:8443"}
    assert client.put("/api/relay/settings", json=updated, headers=H).status_code == 200
    assert download(client)[0]["PayloadIdentifier"] == profile["PayloadIdentifier"]


def test_full_access_relay_routes_internet_and_lan(client, configured):
    profile, token = download(client)
    assert profile["PayloadContent"][0]["MatchDomains"] == []
    assert "Internet and LAN" in profile["PayloadDescription"]
    policy = authorize(token).json()
    assert policy == {"client": "alice", "guest": False, "allowed_cidrs": ["0.0.0.0/0", "::/0"],
                      "blocked_cidrs": [], "url": configured["url"], "dns_servers": relay.vpn_dns_servers(db),
                      "credential_id": hashlib.sha256(token.removeprefix("Bearer ").partition(":")[2].encode()).hexdigest()}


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


def test_dns_settings_in_the_profile_only_when_switched_on(client, configured):
    from urllib.parse import quote

    profile, token = download(client)
    assert len(profile["PayloadContent"]) == 1 and "ExcludedFQDNs" not in profile["PayloadContent"][0]
    assert "PayloadScope" not in profile
    assert client.put("/api/relay/settings", json={"phone_dns": True}, headers=H).status_code == 200
    profile, new_token = download(client)
    relay_payload, dns = profile["PayloadContent"]
    assert profile["PayloadScope"] == "System"      # macOS takes DNS settings in no other profile
    assert new_token == token and relay_payload["PayloadType"] == "com.apple.relay.managed"
    assert dns["PayloadType"] == "com.apple.dnsSettings.managed" and dns["PayloadIdentifier"] == profile["PayloadIdentifier"] + ".dns"
    assert dns["DNSSettings"] == {"DNSProtocol": "HTTPS", "AllowFailover": True, "ServerURL":
                                  configured["url"] + "/dns-query/" + quote(token.removeprefix("Bearer "), safe="")}
    assert ":" not in dns["DNSSettings"]["ServerURL"].rpartition("/")[2]
    from urllib.parse import urlsplit
    # The relay's own name only: ExcludedDomains would also take its subdomains (local websites) off the relay.
    assert relay_payload["ExcludedFQDNs"] == [urlsplit(configured["url"]).hostname]
    assert "ExcludedDomains" not in relay_payload and "MatchDomains" not in relay_payload


def test_phone_dns_switch_on_the_relay_page_wins_over_the_environment(client, configured, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_dns", True)
    saved = json.loads(db.get_setting("apple_relay"))
    saved.pop("phone_dns")                                                    # saved before 5.5
    db.set_setting("apple_relay", json.dumps(saved))
    assert client.get("/api/relay/settings").json()["phone_dns"] is True      # never saved: APPLE_RELAY_DNS
    assert client.put("/api/relay/settings", json={"phone_dns": False}, headers=H).json()["phone_dns"] is False
    assert len(download(client)[0]["PayloadContent"]) == 1
    monkeypatch.setattr(settings, "relay_dns", False)
    assert client.put("/api/relay/settings", json={"phone_dns": True}, headers=H).status_code == 200
    relay_payload, dns = download(client)[0]["PayloadContent"]
    assert dns["PayloadType"] == "com.apple.dnsSettings.managed" and relay_payload["ExcludedFQDNs"]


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
    assert authorize().status_code == 403  # no credential
    _, token = download(client)
    assert authorize(token + "x").status_code == 403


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
    assert authorize(token).status_code == 403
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
    assert authorize(token).status_code == 403
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).status_code == 400


def test_guest_and_non_guest_relay_profiles(client, configured):
    _, full_token = download(client)
    try:
        assert client.put("/api/clients/alice/access", json={"guest": True}, headers=H).status_code == 200
        assert authorize(full_token).json()["guest"] is True
        profile, guest_token = download(client)
        assert guest_token == full_token
        # Everything goes through the relay, which keeps guests off the LAN.
        assert profile["PayloadContent"][0]["MatchDomains"] == []
        assert "Guest" in profile["PayloadDisplayName"] and "without your local network" in profile["PayloadDescription"]
        policy = authorize(guest_token).json()
        assert policy["guest"] is True and policy["allowed_cidrs"] == ["0.0.0.0/0"] and "portal" not in policy
        assert client.get("/api/clients/alice").json()["relay_available"]
        # Saving the unchanged role must not invalidate a working profile.
        client.put("/api/clients/alice/access", json={"guest": True}, headers=H)
        assert authorize(guest_token).status_code == 200
        client.put("/api/clients/alice/access", json={"guest": False}, headers=H)
        policy = authorize(guest_token).json()
        assert policy["guest"] is False
        assert download(client)[1] == full_token
        assert download(client)[0]["PayloadContent"][0]["MatchDomains"] == []
    finally:
        pki.set_guest("alice", False)


def test_ui_certificate_renewal_preserves_relay_profile(client, configured, monkeypatch):
    original, token = download(client)
    previous = relay.eligible("alice")
    updated = {**previous, "serial": "RENEWED-SERIAL"}
    monkeypatch.setattr(pki, "renew_client", lambda name, days: None)
    monkeypatch.setattr(relay, "eligible", lambda name: updated)
    response = client.post("/api/clients/alice/renew", json={"days": 365}, headers=H)
    assert response.status_code == 200, response.text
    assert authorize(token).status_code == 200
    assert download(client)[1] == token
    assert download(client)[0]["PayloadIdentifier"] == original["PayloadIdentifier"]


def test_failed_renewal_with_a_new_certificate_keeps_the_relay_profile(client, configured, monkeypatch):
    _, token = download(client)
    updated = {**relay.eligible("alice"), "serial": "RENEWED-SERIAL"}

    def signed_then_failed(name, days):
        monkeypatch.setattr(relay, "eligible", lambda name: updated)
        raise pki.PkiError("no space left on the device")
    monkeypatch.setattr(pki, "renew_client", signed_then_failed)
    assert client.post("/api/clients/alice/renew", json={"days": 365}, headers=H).status_code >= 400
    assert authorize(token).status_code == 200


def test_only_administrators_sign_in(client):
    from app import core
    from fastapi.testclient import TestClient
    browser = TestClient(app)
    try:
        assert browser.post("/api/portal/login", json={"username": "admin", "password": "test-password"}, headers=H).status_code in (404, 405)
        # The public address of the links accepts no sign-in at all.
        restricted = {**H, "X-OpenVPN-Portal-Only": "1"}
        assert browser.post("/api/login", json={"username": "admin", "password": "test-password"}, headers=restricted).status_code == 404
        assert not browser.cookies
        assert browser.post("/api/login", json={"username": "admin", "password": "test-password"}, headers=H).json()["role"] == "admin"
    finally:
        browser.close()
    core.limiter._state.clear()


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


def test_guest_relay_denies_when_network_configuration_unreadable(client, configured, monkeypatch):
    monkeypatch.setattr(relay, "is_guest", lambda name: True)
    _, token = download(client)
    def unreadable(db):
        raise ValueError("Network settings are incomplete")
    monkeypatch.setattr(relay, "guest_routes", unreadable)
    assert authorize(token).status_code == 403


def test_relay_authorization_does_not_scan_client_certificates(client, configured, monkeypatch):
    _, token = download(client)
    monkeypatch.setattr(pki, "list_clients", lambda _: pytest.fail("full client scan"))
    monkeypatch.setattr(pki, "guests", lambda: pytest.fail("full guest scan"))
    assert authorize(token).status_code == 200


def test_relay_index_cache_observes_revocation_on_disk(client, configured):
    from app.settings import settings
    path = settings.pki_dir / "index.txt"
    original = path.read_text()
    _, token = download(client)
    try:
        rows = original.splitlines()
        path.write_text("\n".join("R" + row[1:] if row.endswith("/CN=alice") else row for row in rows) + "\n")
        assert authorize(token).status_code == 403
    finally:
        path.write_text(original)
        # Same inode and size, and the kernel's coarse clock can give the same times: a
        # real revocation also changes the size, this restore may not.
        relay._index.cache_clear()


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


def test_required_signing_blocks_unsigned_admin_downloads(client, configured, monkeypatch):
    from app import relay_services
    monkeypatch.setattr(relay_services.settings,'relay_signer_url','')
    monkeypatch.setattr(relay_services.settings,'relay_signing_required',True)
    for browser,path in ((client,'/api/clients/alice/relay.mobileconfig'),):
        response = browser.post(path, headers=H)
        assert response.status_code == 503
        assert not response.content.startswith(b'<?xml')
        assert 'private' not in response.text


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


def test_native_relay_download_is_session_bound_and_csrf_protected(client, configured):
    from fastapi.testclient import TestClient
    download = client.get('/api/clients/alice/relay-download').json()
    response = client.post(download['url'], data={'csrf': download['csrf']})
    assert response.status_code == 200
    assert response.headers['content-type'].startswith('application/x-apple-aspen-config')
    assert 'alice-relay.mobileconfig' in response.headers['content-disposition']
    assert plistlib.loads(response.content)['PayloadContent'][0]['Relays']
    for token in ['', 'bad-token', 'неверный-токен']:
        assert client.post(download['url'], data={'csrf': token}).status_code == 403
    assert client.post(download['url'], data={'csrf': download['csrf']}, headers={'Origin': 'https://untrusted.example'}).status_code == 403
    # Another session of the administrator cannot use this form token.
    other = TestClient(app)
    try:
        assert other.post("/api/login", json={"username": "admin", "password": "test-password"}, headers=H).status_code == 200
        assert other.post(download['url'], data={'csrf': download['csrf']}).status_code == 403
    finally:
        other.close()
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        expired = client.post(download['url'], data={'csrf': download['csrf']})
        assert expired.status_code == 403 and expired.headers['content-type'].startswith('text/html')
        assert 'Refresh the page' in expired.text
    finally:
        client.cookies.update(cookies)



def test_native_download_failure_is_readable_and_does_not_return_unsigned_profile(client, configured, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, 'relay_signing_required', True)
    def offline(*args, **kwargs):
        raise pki.PkiError('signer unavailable')
    monkeypatch.setattr(relay, 'sign_profile', offline)
    download = client.get('/api/clients/alice/relay-download').json()
    response = client.post(download['url'], data={'csrf': download['csrf']})
    assert response.status_code in (400, 503)
    assert response.headers['content-type'].startswith('text/html')
    assert 'Your profile could not be downloaded' in response.text
    assert 'Back to clients' in response.text
    assert response.headers['cache-control'] == 'no-store'


def test_network_discovery_is_read_only_admin_only_and_uses_original_peer(client, monkeypatch):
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
    # Through a proxy that is not a gateway address: the admin pages do not answer at all.
    assert client.post('/api/network/discovery', json=body, headers={**H, 'X-Forwarded-For': '203.0.113.99'}).status_code == 404
    response = client.post('/api/network/discovery', json=body, headers={**H, 'X-Forwarded-Proto': 'https'})
    assert response.status_code == 200
    assert seen['peer'] == 'testclient'
    assert seen['proxied'] is True
    assert settings.server_conf.read_bytes() == before
    assert response.headers['cache-control'] == 'no-store'


def test_complete_relay_log_is_switched_from_the_ui(client, monkeypatch):
    from app import relay_services
    sent = []
    monkeypatch.setattr(relay_services, "runtime_status", lambda: {"ready": True, "debug": False, "active": [], "events": []})
    monkeypatch.setattr(relay_services, "set_runtime_debug", lambda on: sent.append(on) or True)
    try:
        assert client.get("/api/relay/status").json()["debug"] is False
        assert client.put("/api/relay/debug", json={"debug": True}, headers=H).json() == {"debug": True, "applied": True}
        assert sent == [True] and db.get_setting("relay_debug") == "1"
        # The page shows the switch, not what the relay had before the poller applies it.
        assert client.get("/api/relay/status").json()["debug"] is True
        assert client.put("/api/relay/debug", json={"debug": "maybe"}, headers=H).status_code == 422
        assert client.put("/api/relay/debug", json={"debug": True}).status_code in (401, 403)   # no CSRF header
        assert client.put("/api/relay/debug", json={"debug": False}, headers=H).json()["debug"] is False
        assert sent == [True, False] and db.get_setting("relay_debug") == "0"
    finally:
        db.set_setting("relay_debug", "0")


def test_relay_settings_that_would_cut_phones_off_are_refused(client, configured, relay_dns, monkeypatch):
    from app import relay_services
    saved = db.get_setting("apple_relay")
    put = lambda body: client.put("/api/relay/settings", json=body, headers=H)
    try:
        # Phone DNS: the relay's DNS servers must answer the relay's own name with a public address.
        for answer, words in (((0, ["192.168.1.10"]), "192.168.1.10"), ((0, ["198.18.0.5"]), "198.18.0.5"),
                              ((3, []), "does not know relay.example.com")):
            relay_dns["192.0.2.53"] = answer
            response = put({"phone_dns": True, "dns_servers": ["192.0.2.53"]})
            assert response.status_code == 400 and words in response.json()["detail"], response.text
            assert db.get_setting("apple_relay") == saved
        relay_dns["192.0.2.53"] = None                       # silent: the next one answers
        assert put({"phone_dns": True, "dns_servers": ["192.0.2.53", "192.0.2.54"]}).status_code == 200
        # A DNS server that stops answering later does not block an unrelated save.
        relay_dns["192.0.2.54"] = None
        assert put({"inactive_days": 20}).status_code == 200
        response = put({"dns_servers": ["192.0.2.54"]})
        assert response.status_code == 400 and "No DNS server answers" in response.json()["detail"]
        # Phone DNS off: only whether a server answers counts.
        relay_dns["192.0.2.55"] = (0, ["10.0.0.1"])
        assert put({"phone_dns": False, "dns_servers": ["192.0.2.55"]}).status_code == 200
        response = put({"phone_dns": True})
        assert response.status_code == 400 and "10.0.0.1" in response.json()["detail"]
        # No DNS servers: this server's resolver.
        relay_dns["system"] = (0, ["172.16.0.9"])
        monkeypatch.setattr(relay, "vpn_dns_servers", lambda db: [])
        response = put({"phone_dns": True, "dns_servers": None})
        assert response.status_code == 400 and "This server's resolver" in response.json()["detail"]
        # The relay certificate must name the profile address, once the relay runs with one.
        assert put({"phone_dns": False, "dns_servers": None}).status_code == 200
        monkeypatch.setattr(relay_services, "runtime_status", lambda: {"ready": True, "tls": {"names": ["relay.example.com", "*.example.net"]}})
        response = put({"url": "https://other.example.com:8443"})
        assert response.status_code == 400 and "certificate is for relay.example.com" in response.json()["detail"]
        assert put({"url": "https://relay.example.net:8443"}).status_code == 200
        assert put({"url": "https://a.b.example.net:8443"}).status_code == 400
    finally:
        db.set_setting("apple_relay", saved)


def test_network_save_checks_the_relay_with_openvpn_dns(client, configured, relay_dns, monkeypatch, tmp_path):
    from app.settings import settings
    monkeypatch.setattr(settings, "network_file", tmp_path / "network/settings.conf")
    server_conf = tmp_path / "server.conf"
    server_conf.write_text(settings.server_conf.read_text())
    monkeypatch.setattr(settings, "server_conf", server_conf)
    saved = db.get_setting("apple_relay")
    try:
        body = client.get("/api/network/settings").json()
        body["relay"] = {**configured, "phone_dns": True, "dns_servers": None}
        body["dns_servers"] = ["192.0.2.60"]                 # the relay follows OpenVPN's DNS
        relay_dns["192.0.2.60"] = (0, ["192.168.0.2"])
        before = server_conf.read_bytes()
        response = client.put("/api/network/settings", json=body, headers=H)
        assert response.status_code == 400 and "192.0.2.60 answers" in response.json()["detail"], response.text
        assert server_conf.read_bytes() == before and db.get_setting("apple_relay") == saved
    finally:
        db.set_setting("apple_relay", saved)
