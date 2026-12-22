"""Apple Network Relay profiles and credentials, scoped to current VPN identities."""
from __future__ import annotations

import hashlib
import ipaddress
import hmac
import json
import plistlib
import re
import secrets
import time
import uuid
from functools import lru_cache
from pathlib import Path
import ssl
from urllib.error import URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener

from pydantic import BaseModel, Field

from . import network, pki, relay_checks, relay_devices
from .pki import PkiError
from .settings import settings
from .relay_services import sign_profile


class RelaySettings(BaseModel):
    enabled: bool = False
    url: str = Field(default="", max_length=2048)
    # 2.10: each new profile works on one device only (its key never leaves the phone).
    # Installed profiles are unaffected.
    devices: bool = False
    # 2.11: configs per client by default, device-bound relay profiles and Xray keys together
    # (configs.py; a client can have its own number).
    device_limit: int = Field(default=2, ge=1, le=100)
    # 2.13: a device-bound profile not used for this many days is removed (iOS reports nothing when
    # a profile is deleted). 0 = never.
    inactive_days: int = Field(default=30, ge=0, le=365)
    # 5.5: new profiles send the phone's own lookups to the relay (DNS over HTTPS), which answers
    # with the relay's DNS servers. Until saved once, APPLE_RELAY_DNS decides.
    phone_dns: bool = Field(default_factory=lambda: settings.relay_dns)
    # 5.6: the relay's own network settings. None: OpenVPN's (its DNS servers, and its pushed
    # routes as the networks closed to guests), until the Relay page saves its own.
    dns_servers: list[str] | None = Field(default=None, max_length=10)
    guest_blocked: list[str] | None = Field(default=None, max_length=100)


def get_settings(db) -> dict:
    config = RelaySettings(**json.loads(db.get_setting("apple_relay", "{}"))).model_dump()
    return {**config, "transport": settings.relay_transport}


def validate_url(url: str) -> str:
    """The relay's public HTTPS origin, e.g. https://relay.example.com:8443."""
    url = url.strip().rstrip("/")
    try:
        parsed = urlsplit(url)
        port = parsed.port
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None
                or parsed.query or parsed.fragment or parsed.path or port == 0 or re.search(r"[\s{}\\]", url)):
            raise ValueError
    except ValueError:
        raise PkiError("Relay URL must be an HTTPS origin, e.g. https://relay.example.com:8443") from None
    return url


def validate_settings(body: RelaySettings) -> dict:
    config = body.model_dump()
    config["url"] = validate_url(body.url) if body.url.strip() else ""
    if config["dns_servers"] is not None:
        try:
            config["dns_servers"] = list(dict.fromkeys(str(ipaddress.ip_address(v.strip())) for v in config["dns_servers"]))
        except ValueError:
            raise PkiError("Enter DNS servers as IP addresses, such as 192.0.2.1") from None
    if config["guest_blocked"] is not None:
        config["guest_blocked"] = network.cidrs(config["guest_blocked"])
    if body.enabled and not config["url"]:
        raise PkiError("Enabling Apple relay profiles requires the relay's public HTTPS URL")
    return config


def check_settings(db, body: RelaySettings, vpn_dns: list[str] | None = None) -> None:
    """Refuses (PkiError) settings that would stop phones from using the relay (relay_checks).
    vpn_dns: OpenVPN's DNS servers after this save, when the same request changes them."""
    old = get_settings(db)
    new = validate_settings(RelaySettings(**{**old, **body.model_dump(exclude_unset=True)}))
    old_vpn = vpn_dns_servers(db)
    new_vpn = old_vpn
    if vpn_dns is not None:     # unchecked yet: network.save_settings reports a wrong value
        new_vpn = []
        for value in vpn_dns:
            try:
                new_vpn.append(str(ipaddress.ip_address(value.strip())))
            except ValueError:
                pass
    relay_checks.check(old, new, old["dns_servers"] if old["dns_servers"] is not None else old_vpn,
                       new["dns_servers"] if new["dns_servers"] is not None else new_vpn)


def save_settings(db, body: RelaySettings) -> dict:
    # Fields a form does not send keep their saved values (the network form sends only
    # enabled and url).
    saved = RelaySettings(**json.loads(db.get_setting("apple_relay", "{}"))).model_dump()
    config = validate_settings(RelaySettings(**{**saved, **body.model_dump(exclude_unset=True)}))
    db.set_setting("apple_relay", json.dumps(config))
    return {**config, "transport": settings.relay_transport}


@lru_cache(maxsize=8)
def _index(path: str, signature: tuple) -> dict:
    return pki.parse_index(Path(path).read_text())


def eligible(name: str) -> dict | None:
    pki.validate_name(name)
    cert = pki.cert_info(settings.pki_dir / "issued" / f"{name}.crt")
    if not cert or cert.get("cn") != name:
        return None
    try:
        path = settings.pki_dir / "index.txt"
        stat = path.stat()
        entry = _index(str(path), (stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size)).get(cert["serial"], {})
    except OSError:
        return None
    now = time.time()
    if (entry.get("status") != "V" or not cert.get("not_after") or cert["not_after"] <= now
            or (cert.get("not_before") or 0) > now):
        return None
    return cert


def is_guest(name: str) -> bool:
    # A single marker lookup avoids scanning all clients on every request.
    return (settings.guests_dir / name).is_file()


def revoke(db, name: str) -> None:
    """Every relay profile of a client stops working: the shared credential and all devices."""
    revoke_shared(db, name)
    relay_devices.revoke(db, name)


def revoke_shared(db, name: str) -> None:
    """Profiles without device binding (one credential in the file) stop working."""
    db.execute("DELETE FROM settings WHERE key = ?", ("relay_client:" + name,))


def has_shared(db, name: str) -> bool:
    return db.get_setting("relay_client:" + name) is not None


def credential_id(db, name):
    raw = db.get_setting("relay_client:" + name)
    return hashlib.sha256(json.loads(raw)["secret"].encode()).hexdigest() if raw else ""


def credential_ids(db, name) -> list[str]:
    """The relay credentials of a client's current profiles: the shared one and each device's."""
    shared = credential_id(db, name)
    return ([shared] if shared else []) + relay_devices.credential_ids(db, name)


def acme_base(db) -> str:
    """The public origin the phones enrol at: where one-time links open (/p/ and /acme/ are
    the website's public paths)."""
    if settings.profile_base_url:
        return settings.profile_base_url.rstrip("/")
    host = network.get_settings(db)["gateway"]["openvpn_host"]
    return "https://" + host if host else ""


def dns_settings(config, credential: str) -> dict:
    """The phone's own lookups go to the relay as DNS over HTTPS (APPLE_RELAY_DNS), with the
    profile's credential in the path; the relay answers with this server's resolver."""
    return {"DNSProtocol": "HTTPS", "AllowFailover": True,
            "ServerURL": config["url"] + "/dns-query/" + quote(credential, safe="")}


def profile(db, name: str, label: str | None = None) -> bytes:
    config = get_settings(db)
    cert = eligible(name)
    if not config["enabled"]:
        raise PkiError("Configure and enable Apple Network Relay in Settings first")
    if not cert:
        raise PkiError("Relay profiles require a valid client certificate")
    if config["devices"]:
        device, code = relay_devices.create(db, name, label)
        try:
            return sign_profile(bound_profile(db, name, config, device=device, code=code), urlsplit(config["url"]).hostname, db=db)
        except BaseException:
            relay_devices.revoke(db, name, device)     # a profile nobody received holds no slot
            raise
    guest = is_guest(name)
    # Unexpected certificate replacement cannot inherit an earlier credential.
    # An explicit UI renewal updates this binding without changing the secret.
    with db.tx() as conn:
        instance_key = "relay_instance"
        instance = conn.execute("SELECT value FROM settings WHERE key = ?", (instance_key,)).fetchone()
        instance_id = instance["value"] if instance else str(uuid.uuid4())
        if not instance:
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?)", (instance_key, instance_id))
        key = "relay_client:" + name
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        grant = json.loads(row["value"]) if row else None
        if not grant or grant["serial"] != cert["serial"]:
            grant = {"serial": cert["serial"], "secret": secrets.token_urlsafe(32)}
            conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (key, json.dumps(grant)))
    token = name + ":" + grant["secret"]
    # Stable identifiers replace a previous installation of the same profile, if the same
    # certificate signed both. After a renewal the old profile must be deleted first.
    identity = hashlib.sha256((instance_id + "/" + name).encode()).hexdigest()
    identifier = "org.openvpn.apple-relay." + identity

    def payload(kind, suffix, title):
        return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": identifier + suffix,
                "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_URL, identifier + suffix)).upper(),
                "PayloadDisplayName": title}

    title = ("Guest Relay · " if guest else "Full Access Relay · ") + name
    relay = payload("com.apple.relay.managed", ".relay", title)
    template = config["url"] + "/.well-known/masque/udp/{target_host}/{target_port}/"
    # HTTP/3 (UDP, straight to this server) whenever the relay serves it, with HTTP/2 (through the
    # gateway) as the fallback; one origin, one credential, so installed profiles keep working.
    if config["transport"] == "http3":
        urls = {"HTTP3RelayURL": template}
    elif "http3" in config["transport"]:
        urls = {"HTTP3RelayURL": template, "HTTP2RelayURL": template}
    else:
        urls = {"HTTP2RelayURL": template}
    relay.update({"Relays": [{**urls, "AdditionalHTTPHeaderFields": {"Authorization": "Bearer " + token}}],
                  "MatchDomains": []})   # everything goes through the relay
    content = [relay]
    if config["phone_dns"]:
        # The DNS server is this relay's own address: reached directly, never through the relay.
        # That exact name only (iOS 18.4, macOS 15.4): ExcludedDomains also takes its subdomains off the relay,
        # which are the local websites when the relay is at the bare domain.
        relay["ExcludedFQDNs"] = [urlsplit(config["url"]).hostname]
        # Without MatchDomains everything is relayed too; next to a list, Apple says an excluded
        # name must be under one of its domains to have any effect.
        del relay["MatchDomains"]
        dns = payload("com.apple.dnsSettings.managed", ".dns", title)
        dns["DNSSettings"] = dns_settings(config, token)
        content.append(dns)
    result = payload("Configuration", "", title)
    result.update({"PayloadContent": content, "PayloadDescription":
                   ("Internet access through your server, without your local network. " if guest
                    else "Internet and LAN access through your server. ")
                   + "This profile contains a personal access credential."})
    if config["phone_dns"]:
        # macOS takes DNS settings only from a profile for the whole Mac (iOS ignores this key).
        result["PayloadScope"] = "System"
    return sign_profile(plistlib.dumps(result, sort_keys=False), urlsplit(config["url"]).hostname, db=db)


def device_self_test(db, config: dict) -> None:
    """Before device binding is switched on: the signer signs a bound profile and the reverse proxy
    routes /acme/ here. Raises PkiError with what to fix."""
    base = acme_base(db)
    if not base:
        raise PkiError("Device binding needs the website hostname (Settings → Network → Public addresses)")
    sample = bound_profile(db, "selftest", {**config, "transport": settings.relay_transport},
                           device="selftest-device", code="selftest")
    try:
        sign_profile(sample, urlsplit(config["url"]).hostname, db=db)
    except PkiError as exc:
        raise PkiError("The profile signer does not sign device-bound profiles: " + str(exc)) from exc
    try:
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=ssl.create_default_context()))
        with opener.open(base + "/acme/directory", timeout=6) as response:
            directory = json.loads(response.read(65536))
        if directory.get("newOrder") != base + "/acme/new-order":
            raise ValueError
    except (OSError, ValueError, URLError):
        raise PkiError(f"Phones cannot reach {base}/acme/directory: the reverse proxy must route /acme/ to "
                       "this server from anywhere") from None


def instance_id(db) -> str:
    with db.tx() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = 'relay_instance'").fetchone()
        if row:
            return row["value"]
        value = str(uuid.uuid4())
        conn.execute("INSERT INTO settings (key, value) VALUES ('relay_instance', ?) ON CONFLICT (key) DO NOTHING", (value,))
    return db.get_setting("relay_instance")


def relay_urls(config) -> dict:
    template = config["url"] + "/.well-known/masque/udp/{target_host}/{target_port}/"
    if config["transport"] == "http3":
        return {"HTTP3RelayURL": template}
    if "http3" in config["transport"]:
        return {"HTTP3RelayURL": template, "HTTP2RelayURL": template}
    return {"HTTP2RelayURL": template}


def bound_profile(db, name: str, config: dict, *, device: str, code: str) -> bytes:
    """A profile for one device: the phone makes its own key (Secure Enclave) and fetches a
    certificate with the one-time code; the relay accepts "device:<id>" only with it."""
    base = acme_base(db)
    if not base:
        raise PkiError("Device-bound relay profiles need the website hostname (Settings → Network)")
    guest = is_guest(name)
    instance = instance_id(db)
    # The same identifier per client (as unbound profiles), so a new profile on the same phone
    # replaces the old one, as in profile().
    identifier = "org.openvpn.apple-relay." + hashlib.sha256((instance + "/" + name).encode()).hexdigest()
    title = ("Guest Relay · " if guest else "Full Access Relay · ") + name

    def payload(kind, suffix, uuid_value):
        return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": identifier + suffix,
                "PayloadUUID": uuid_value, "PayloadDisplayName": title}

    acme = payload("com.apple.security.acme", ".acme", str(uuid.uuid5(uuid.NAMESPACE_URL, identifier + "/device/" + device)).upper())
    acme.update({"DirectoryURL": base + "/acme/directory", "ClientIdentifier": code, "KeyType": "ECSECPrimeRandom",
                 "KeySize": 256, "HardwareBound": True, "Attest": False,
                 "Subject": [[["CN", "relay-device-" + device]]], "UsageFlags": 1,
                 "ExtendedKeyUsage": ["1.3.6.1.5.5.7.3.2"]})
    relay = payload("com.apple.relay.managed", ".relay", str(uuid.uuid5(uuid.NAMESPACE_URL, identifier + ".relay")).upper())
    relay.update({"Relays": [{**relay_urls(config), "PayloadCertificateUUID": acme["PayloadUUID"],
                              "AdditionalHTTPHeaderFields": {"Authorization": "Bearer device:" + device}}],
                  "MatchDomains": []})
    content = [acme, relay]
    if config["phone_dns"]:
        relay["ExcludedFQDNs"] = [urlsplit(config["url"]).hostname]     # as in profile()
        del relay["MatchDomains"]
        dns = payload("com.apple.dnsSettings.managed", ".dns", str(uuid.uuid5(uuid.NAMESPACE_URL, identifier + ".dns")).upper())
        dns["DNSSettings"] = {**dns_settings(config, "device:" + device), "PayloadCertificateUUID": acme["PayloadUUID"]}
        content.append(dns)
    result = payload("Configuration", "", str(uuid.uuid5(uuid.NAMESPACE_URL, identifier)).upper())
    result.update({"PayloadContent": content, "PayloadDescription":
                   ("Internet access through your server, without your local network. " if guest
                    else "Internet and LAN access through your server. ")
                   + "This profile works on one device only."})
    if config["phone_dns"]:
        result["PayloadScope"] = "System"     # as in profile()
    return plistlib.dumps(result, sort_keys=False)


def renewed(db, name, previous_serial):
    """An explicit UI renewal preserves this client's installed relay credential."""
    cert = eligible(name)
    if not cert:
        return
    with db.tx() as conn:
        key = "relay_client:" + name
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if row:
            grant = json.loads(row["value"])
            if grant["serial"] == previous_serial:
                grant["serial"] = cert["serial"]
                conn.execute("UPDATE settings SET value = ? WHERE key = ?", (json.dumps(grant), key))


def guest_routes(db) -> list[str]:
    """The networks the VPN pushes: closed to guests, as in the OpenVPN firewall. From the saved
    network settings, or, while those were never saved, what the UI read from server.conf."""
    network_settings = settings.read_network()
    if "routes" in network_settings:
        return network_settings["routes"]
    return json.loads(db.get_setting("pushed_routes") or "[]")


def vpn_dns_servers(db) -> list[str]:
    """The DNS servers OpenVPN gives its clients: the relay asks them too, as an OpenVPN phone
    would. From the saved network settings, or what server.conf pushed at the web service's start."""
    network_settings = settings.read_network()
    if "dns_servers" in network_settings:
        return network_settings["dns_servers"]
    return json.loads(db.get_setting("pushed_dns") or "[]")


def device_grant(db, device_id: str, fingerprint: str):
    """(client, credential id) of an enrolled, unrevoked device whose certificate the relay saw
    in this connection's TLS handshake, else None."""
    return _device_check(db, device_id, fingerprint)[0]


def _device_check(db, device_id: str, fingerprint: str):
    """(grant or None, why not, client): device_grant with the reason of a refusal and, when the
    device is known, its client."""
    if not relay_devices.ID_RE.match(device_id):
        return None, "unknown_device", ""
    getter = getattr(db, "get_device", None)
    row = getter(device_id) if getter else db.one(
        "SELECT id, client_name, fingerprint, revoked_at FROM relay_policy_devices WHERE id = ?", (device_id,))
    if not row:
        return None, "unknown_device", ""
    name = row["client_name"]
    if row["revoked_at"]:
        return None, "device_removed", name
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint or ""):
        return None, "no_device_certificate", name     # the phone sent no client certificate
    if not row["fingerprint"] or not hmac.compare_digest(row["fingerprint"], fingerprint):
        return None, "device_certificate_mismatch", name
    return (name, "device:" + device_id), "", name


# Why check() refused a credential: the relay logs it, and the UI lists it with the rejections.
DENY_REASONS = {
    "malformed": "not a relay credential",
    "unknown_device": "unknown device",
    "device_removed": "device removed",
    "no_device_certificate": "no device certificate",
    "device_certificate_mismatch": "other device certificate",
    "unknown_credential": "unknown profile",
    "wrong_secret": "wrong profile secret",
    "relay_off": "relay profiles off",
    "certificate_not_valid": "certificate expired or revoked",
    "certificate_renewed": "profile older than the certificate",
    "suspended": "suspended",
    "state_unavailable": "policy state unavailable",
}


def authorize(db, authorization: str, *, device: str = "", strict_state: bool = False) -> dict | None:
    """The policy for a relay request. device: the SHA-256 of the client certificate the relay
    saw in the TLS handshake (never a request header of the phone's)."""
    return check(db, authorization, device=device, strict_state=strict_state)[0]


def check(db, authorization: str, *, device: str = "", strict_state: bool = False) -> tuple[dict | None, str, str]:
    """(policy or None, why not, client): authorize with the reason of a refusal (a DENY_REASONS
    key) and the client. The client is given only when the credential names one that this server
    knows, so a made-up name never reaches the logs."""
    if not authorization.startswith("Bearer ") or len(authorization) > 512:
        return None, "malformed", ""
    name, sep, secret = authorization[7:].partition(":")
    if not sep:
        return None, "malformed", ""
    if name == "device" and relay_devices.ID_RE.match(secret):
        found, why, name = _device_check(db, secret, device)
        if not found:
            return None, why, name
        name, credential = found
        cert = eligible(name)
        config = get_settings(db)
        if not config["enabled"]:
            return None, "relay_off", name
        if not cert:
            return None, "certificate_not_valid", name
    else:
        raw = db.get_setting("relay_client:" + name)
        if not raw:
            return None, "unknown_credential", ""
        grant = json.loads(raw)
        if not hmac.compare_digest(secret.encode(), grant["secret"].encode()):
            return None, "wrong_secret", name
        cert = eligible(name)
        config = get_settings(db)
        if not config["enabled"]:
            return None, "relay_off", name
        if not cert:
            return None, "certificate_not_valid", name
        if cert["serial"] != grant["serial"]:
            return None, "certificate_renewed", name
        credential = hashlib.sha256(grant["secret"].encode()).hexdigest()
    if pki.is_suspended(name):          # suspended by an admin: every credential of the client waits
        return None, "suspended", name
    guest = is_guest(name)
    try:
        # The Relay page's own lists, else OpenVPN's.
        own_blocked, own_dns = config.get("guest_blocked"), config.get("dns_servers")
        routes = (own_blocked if own_blocked is not None else guest_routes(db)) if guest else []
        dns_servers = own_dns if own_dns is not None else vpn_dns_servers(db)
    except (OSError, ValueError):
        if strict_state:
            raise   # the policy service answers 503: state unavailable, not "denied"
        return None, "state_unavailable", name
    # Full access: internet and LAN. Guests: the internet without anything local
    # (the relay also refuses private ranges and its host's own networks).
    return {"client": name, "credential_id": credential,
            "guest": guest, "url": config["url"],
            # OpenVPN carries no IPv6 for anyone and the guest rules are IPv4: a guest gets none here either
            # (the relay answers a guest's IPv6 with "no route", as block-ipv6 does).
            "allowed_cidrs": ["0.0.0.0/0"] if guest else ["0.0.0.0/0", "::/0"],
            "blocked_cidrs": routes,
            # Lookups for this client go to the first of these DNS servers.
            "dns_servers": dns_servers}, "", name
