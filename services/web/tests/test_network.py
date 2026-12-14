import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from app import network, pki
from app.settings import settings


@pytest.fixture
def config(tmp_path, monkeypatch):
    path = tmp_path / "server.conf"
    path.write_text('management 127.0.0.1 2080\nserver 10.8.0.0 255.255.255.0 nopool\nifconfig-pool 10.8.0.2 10.8.0.99\npush "dhcp-option DNS 1.1.1.1"\n')
    monkeypatch.setattr(settings, "server_conf", path)
    monkeypatch.setattr(settings, "openvpn_dir", tmp_path)
    monkeypatch.setattr(settings, "network_file", tmp_path / "config/network/settings.conf")
    monkeypatch.setattr(settings, "_guest_sub", "")
    monkeypatch.setattr(pki, "static_ips", lambda: {})
    body = network.get_settings()
    body["proxy_cidrs"] = ["192.0.2.10/32"]
    body["gateway"] = {"domain": "example.test", "openvpn_host": "vpn.example.test", "trusted_cidrs": ["192.0.2.0/24"]}
    return body


class SavedSettings:
    def __init__(self, **values):
        self.values = {key: json.dumps(value) for key, value in values.items()}

    def get_setting(self, key, default=None):
        return self.values.get(key, default)

    def set_setting(self, key, value):
        self.values[key] = value


def test_network_saved_privately(config):
    result = network.save_settings(network.NetworkSettings(**config))
    assert result["restart_required"]
    assert stat.S_IMODE(settings.network_file.stat().st_mode) == 0o600
    assert "portal_listener" not in network.get_settings()["gateway"]
    assert settings.guest_sub == "10.8.0.128/25"
    assert "GUEST_PORTAL_TARGET" not in settings.network_file.read_text()


@pytest.mark.parametrize("change", [
    {"guest_subnet": "10.9.0.128/25"}, {"pool_last": "10.8.0.150"}, {"proxy_cidrs": ["::/0"]},
    {"gateway": {"trusted_cidrs": ["0.0.0.0/0"]}},
])
def test_invalid_network_changes_write_nothing(config, change):
    before = settings.server_conf.read_bytes()
    for key, value in change.items():
        if key == "gateway":
            config["gateway"].update(value)
        else:
            config[key] = value
    with pytest.raises(pki.PkiError):
        network.save_settings(network.NetworkSettings(**config))
    assert not settings.network_file.exists()
    assert settings.server_conf.read_bytes() == before


def test_saved_settings_reach_firewall_and_unprivileged_relay(config):
    network.save_settings(network.NetworkSettings(**config))
    root = Path(__file__).resolve().parents[3] / "services/openvpn"
    result = subprocess.run(["bash", "-euc", '''
        source "$SOURCE_ROOT/bin/guest-portal.sh"
        source "$SOURCE_ROOT/bin/network-settings.sh"
        load_network_settings
        printf '%s\\n' "$TRUST_SUB" "$GUEST_SUB"
    '''], env={**os.environ, "SOURCE_ROOT": str(root),
               "OPENVPN_DIR": str(settings.openvpn_dir), "SERVER_CONF": str(settings.server_conf)},
        check=True, capture_output=True, text=True)
    assert result.stdout.splitlines() == ["10.8.0.0/24", "10.8.0.128/25"]


def test_guest_relay_policy_is_internet_without_lan(config, monkeypatch):
    from app import relay
    config["routes"] = ["203.0.113.0/24"]
    config["dns_servers"] = ["192.0.2.53", "198.51.100.53"]
    network.save_settings(network.NetworkSettings(**config))
    monkeypatch.setattr(relay, "eligible", lambda name: {"serial": "01"})
    guest = {"value": True}
    monkeypatch.setattr(relay, "is_guest", lambda name: guest["value"])
    db = SavedSettings(apple_relay={"enabled": True, "url": "https://relay.example.test"}, **{"relay_client:alice": {"secret": "token", "serial": "01"}})
    policy = relay.authorize(db, "Bearer alice:token")
    assert policy["guest"] and policy["allowed_cidrs"] == ["0.0.0.0/0"]
    assert policy["blocked_cidrs"] == ["203.0.113.0/24"]   # the relay adds private ranges and its own networks
    assert "portal" not in policy
    assert policy["dns_servers"] == ["192.0.2.53", "198.51.100.53"]   # OpenVPN's: the relay asks the first
    guest["value"] = False
    policy = relay.authorize(db, "Bearer alice:token")
    assert policy["allowed_cidrs"] == ["0.0.0.0/0", "::/0"] and policy["blocked_cidrs"] == []
    assert policy["dns_servers"] == ["192.0.2.53", "198.51.100.53"]


def test_relay_network_of_its_own_wins_over_openvpns(config, monkeypatch):
    """The Relay page's own DNS servers and guest-closed networks; None: OpenVPN's."""
    from app import relay
    from app.pki import PkiError
    config["routes"], config["dns_servers"] = ["203.0.113.0/24"], ["192.0.2.53"]
    network.save_settings(network.NetworkSettings(**config))
    monkeypatch.setattr(relay, "eligible", lambda name: {"serial": "01"})
    monkeypatch.setattr(relay, "is_guest", lambda name: True)
    own = relay.validate_settings(relay.RelaySettings(enabled=True, url="https://relay.example.test",
                                                      dns_servers=[" 2001:db8::53", "198.51.100.53", "198.51.100.53"],
                                                      guest_blocked=["198.51.100.0/24"]))
    assert own["dns_servers"] == ["2001:db8::53", "198.51.100.53"] and own["guest_blocked"] == ["198.51.100.0/24"]
    db = SavedSettings(apple_relay=own, **{"relay_client:alice": {"secret": "token", "serial": "01"}})
    policy = relay.authorize(db, "Bearer alice:token")
    assert policy["dns_servers"] == ["2001:db8::53", "198.51.100.53"] and policy["blocked_cidrs"] == ["198.51.100.0/24"]
    db = SavedSettings(apple_relay={**own, "dns_servers": [], "guest_blocked": []}, **{"relay_client:alice": {"secret": "token", "serial": "01"}})
    policy = relay.authorize(db, "Bearer alice:token")
    assert policy["dns_servers"] == [] and policy["blocked_cidrs"] == []          # empty: this host's resolver, nothing extra
    db = SavedSettings(apple_relay={**own, "dns_servers": None, "guest_blocked": None}, **{"relay_client:alice": {"secret": "token", "serial": "01"}})
    policy = relay.authorize(db, "Bearer alice:token")
    assert policy["dns_servers"] == ["192.0.2.53"] and policy["blocked_cidrs"] == ["203.0.113.0/24"]
    for bad in ({"dns_servers": ["dns.example"]}, {"guest_blocked": ["0.0.0.0/0"]}, {"guest_blocked": ["198.51.100.1/24"]}):
        try:
            relay.validate_settings(relay.RelaySettings(**bad))
        except PkiError:
            continue
        raise AssertionError(bad)


def test_relay_dns_servers_before_the_network_settings_were_saved(config, monkeypatch):
    """What server.conf pushes, remembered at start-up for the policy service."""
    from app import relay
    from app.startup import remember_pushed_routes
    settings.server_conf.write_text(settings.server_conf.read_text()
                                    + 'push "dhcp-option DNS 192.0.2.1"\npush "dhcp-option DNS bad"\npush "dns server 0 address 192.0.2.1"\n')
    assert network.pushed_dns() == ["1.1.1.1", "192.0.2.1"]   # the template's, then ours; never a bad one twice
    db = SavedSettings()
    monkeypatch.setattr("app.startup.db", db)
    remember_pushed_routes()
    assert relay.vpn_dns_servers(db) == ["1.1.1.1", "192.0.2.1"]


def test_unreadable_network_settings_fail_closed_for_guests(config, monkeypatch):
    from app import relay
    settings.network_file.parent.mkdir(parents=True)
    settings.network_file.write_text("TRUST_SUB=10.8.0.0/24\n")   # no NETWORK_JSON
    monkeypatch.setattr(relay, "eligible", lambda name: {"serial": "01"})
    monkeypatch.setattr(relay, "is_guest", lambda name: True)
    db = SavedSettings(apple_relay={"enabled": True, "url": "https://relay.example.test"}, **{"relay_client:alice": {"secret": "token", "serial": "01"}})
    assert relay.authorize(db, "Bearer alice:token") is None
    with pytest.raises(ValueError):
        relay.authorize(db, "Bearer alice:token", strict_state=True)


def test_settings_saved_by_4_1_drop_the_gateway_file_fields(config):
    config["gateway"].update(openvpn_backend="http://192.0.2.20:8080", relay_host="example.test", relay_backend="192.0.2.20:8444",
                             relay_public_url="https://example.test:8443", replace_services=True, services=[])
    upgraded = network.NetworkSettings(**config).model_dump()
    assert upgraded["gateway"] == {"domain": "example.test", "openvpn_host": "vpn.example.test", "trusted_cidrs": ["192.0.2.0/24"]}


def test_existing_urls_prefill_gateway_without_exposing_signing_token(config, monkeypatch):
    monkeypatch.setattr(settings, "profile_base_url", "")
    monkeypatch.setattr(settings, "relay_signer_url", "")
    config["gateway"] = network.Gateway().model_dump()
    network.save_settings(network.NetworkSettings(**config))
    db = SavedSettings(apple_relay={"url": "https://example.test:8443"},
                       relay_signing={"url": "https://vpn.example.test/internal/relay-sign", "token": "private-token"})
    saved = network.get_settings(db)
    assert saved["gateway"]["domain"] == "example.test"
    assert saved["gateway"]["openvpn_host"] == "openvpn.example.test"
    assert saved["gateway"]["trusted_cidrs"] == []
    assert "private-token" not in json.dumps(saved)


def test_defaults_keep_custom_gateway_addresses(config, monkeypatch):
    network.save_settings(network.NetworkSettings(**config))
    monkeypatch.setattr(settings, "profile_base_url", "https://other.example.test")
    db = SavedSettings(apple_relay={"url": "https://another.example.test:8443"})
    assert network.get_settings(db)["gateway"] == config["gateway"]


def test_relay_needs_only_its_url():
    from app import relay
    assert relay.validate_settings(relay.RelaySettings(enabled=True, url="https://relay.example.test:8443/"))["url"] == "https://relay.example.test:8443"
    with pytest.raises(pki.PkiError, match="public HTTPS URL"):
        relay.validate_settings(relay.RelaySettings(enabled=True, url=""))
    assert relay.validate_settings(relay.RelaySettings(enabled=False, url=""))["enabled"] is False


@pytest.mark.parametrize("host,domain", [("vpn.example.test", "example.test"), ("example.test", "example.test"), ("192.0.2.20", "")])
def test_existing_vpn_endpoint_can_prefill_domain_without_using_ip_as_domain(config, monkeypatch, host, domain):
    monkeypatch.setattr(settings, "profile_base_url", "")
    monkeypatch.setattr(settings, "relay_signer_url", "")
    monkeypatch.setattr(pki, "get_remote", lambda: {"host": host})
    config["gateway"] = network.Gateway().model_dump()
    network.save_settings(network.NetworkSettings(**config))
    assert network.get_settings(SavedSettings())["gateway"]["domain"] == domain


def test_pushed_routes_are_closed_to_relay_guests_before_the_settings_were_ever_saved(config, monkeypatch, tmp_path):
    """The OpenVPN firewall reads the routes from server.conf; the policy service cannot, so the UI
    leaves them in the database for it."""
    from app import relay
    conf = tmp_path / "server.conf"
    conf.write_text('push "route 171.134.51.0 255.255.255.0"\npush "route 198.51.100.4"\n'
                    'push "route 0.0.0.0 128.0.0.0"\npush "route bogus 255.0.0.0"\n# push "route 10.9.0.0 255.255.0.0"\n')
    monkeypatch.setattr(network.settings, "server_conf", conf)
    assert network.pushed_routes() == ["171.134.51.0/24", "198.51.100.4/32"]
    monkeypatch.setattr(relay.settings, "read_network", lambda: {})
    db = SavedSettings(pushed_routes=network.pushed_routes())
    assert relay.guest_routes(db) == ["171.134.51.0/24", "198.51.100.4/32"]
    monkeypatch.setattr(relay.settings, "read_network", lambda: {"routes": ["203.0.113.0/24"]})
    assert relay.guest_routes(db) == ["203.0.113.0/24"]          # saved settings win: server.conf follows them
