"""Device-bound relay profiles (2.10): ACME enrolment, one device per profile."""
import plistlib

from app import pki, relay
from app.core import db

from .env import ACME_BASE, H, Phone, _b64u, bound_download, fingerprint, ossl, urlsplit_path, authorize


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
    assert relay.check(db, token, device="") == (None, "no_device_certificate", "alice")
    assert relay.check(db, token, device="ab" * 32) == (None, "device_certificate_mismatch", "alice")
    assert authorize(token).status_code == 403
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
    assert relay.check(db, token, device=fp) == (None, "device_removed", "alice")
    assert relay.check(db, "Bearer device:" + "0" * len(device), device=fp)[1:] == ("unknown_device", "")
    assert client.get("/api/clients/alice/relay-devices").json()["devices"][0]["state"] == "revoked"


def test_bound_profile_dns_settings_use_the_device_identity(client, bound):
    assert len(bound_download(client)[0]["PayloadContent"]) == 2
    assert client.put("/api/relay/settings", json={"phone_dns": True}, headers=H).status_code == 200
    response = client.post("/api/clients/alice/relay.mobileconfig", headers=H)
    assert response.status_code == 200, response.text
    profile = plistlib.loads(response.content)
    identity, relay_payload, dns = profile["PayloadContent"]
    assert profile["PayloadScope"] == "System"
    device = relay_payload["Relays"][0]["AdditionalHTTPHeaderFields"]["Authorization"].removeprefix("Bearer device:")
    assert dns["PayloadType"] == "com.apple.dnsSettings.managed"
    assert dns["DNSSettings"] == {"DNSProtocol": "HTTPS", "AllowFailover": True, "PayloadCertificateUUID": identity["PayloadUUID"],
                                  "ServerURL": bound["url"] + "/dns-query/device%3A" + device}
    # Only the relay's own name goes past the relay; its subdomains (local websites) do not.
    assert relay_payload["ExcludedFQDNs"] == [bound["url"].removeprefix("https://").partition(":")[0]]
    assert "ExcludedDomains" not in relay_payload and "MatchDomains" not in relay_payload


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
