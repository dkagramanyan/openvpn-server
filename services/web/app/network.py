"""Network settings edited in Settings → Network.

The settings are private deployment data. They are saved, mode 0600, in
config/network/settings.conf (ignored by Git), which the OpenVPN entrypoint
reads as data, and they also rewrite the network lines of server.conf.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from . import pki
from .pki import PkiError
from .settings import settings

HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class Gateway(BaseModel):
    """The public website as the reverse proxy serves it."""
    domain: str = ""
    openvpn_host: str = ""        # the website, e.g. access.example.com: one-time links and enrolment
    trusted_cidrs: list[str] = Field(default_factory=list, max_length=100)   # admin pages + 3x-ui through the proxy; empty: links only


class NetworkSettings(BaseModel):
    vpn_subnet: str
    pool_first: str
    pool_last: str
    guest_subnet: str
    dns_servers: list[str] = Field(default_factory=list, max_length=10)
    routes: list[str] = Field(default_factory=list, max_length=100)
    proxy_cidrs: list[str] = Field(default_factory=lambda: ["127.0.0.1/32", "::1/128"], max_length=100)
    gateway: Gateway = Field(default_factory=Gateway)


# -- validation helpers -------------------------------------------------------------
def hostname(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if len(value) > 253 or not HOSTNAME.fullmatch(value):
        raise PkiError("Enter a DNS hostname without a scheme, path or port")
    return value


def cidrs(values: list[str], *, ipv4: bool = False) -> list[str]:
    try:
        networks = [ipaddress.ip_network(value.strip(), strict=True) for value in values]
        if any(net.prefixlen == 0 or (ipv4 and net.version != 4) for net in networks):
            raise ValueError
    except ValueError:
        raise PkiError("Enter network CIDRs such as 192.0.2.0/24; /0 networks are not allowed") from None
    return list(dict.fromkeys(str(net) for net in networks))


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def url_host(url: str) -> str:
    """The DNS name in a URL, or "" for an IP address, a malformed URL or no URL."""
    try:
        host = hostname(urlsplit(url).hostname or "")
    except (ValueError, PkiError):
        return ""
    return "" if is_ip(host) else host


# -- reading -----------------------------------------------------------------------
def with_defaults(data: dict, db=None) -> dict:
    """Fill empty gateway fields from what is already configured elsewhere."""
    from . import relay

    gateway = data["gateway"]
    relay_host = url_host(relay.get_settings(db)["url"]) if db is not None else ""
    gateway["openvpn_host"] = gateway["openvpn_host"] or url_host(settings.profile_base_url)
    if not gateway["domain"]:
        # Only drop a familiar service prefix; never guess a registrable domain.
        if relay_host:
            gateway["domain"] = relay_host.removeprefix("relay.")
        elif gateway["openvpn_host"].startswith(("openvpn.", "vpn.")):
            gateway["domain"] = gateway["openvpn_host"].split(".", 1)[1]
        else:
            try:
                profile_host = hostname(pki.get_remote()["host"])
                if profile_host not in ("example.com", "vpn.example.com") and not is_ip(profile_host):
                    gateway["domain"] = profile_host.removeprefix("openvpn.").removeprefix("vpn.")
            except (OSError, PkiError):
                pass
    if not gateway["openvpn_host"] and gateway["domain"]:
        gateway["openvpn_host"] = "openvpn." + gateway["domain"]
    return data


def pushed_routes() -> list[str]:
    """The IPv4 networks server.conf pushes as routes, as the OpenVPN firewall reads them:
    without the two halves of a default route."""
    routes = []
    try:
        lines = settings.server_conf.read_text().splitlines()
    except OSError:
        return routes
    for line in lines:
        try:
            words = shlex.split(line, comments=True)
            pushed = shlex.split(words[1]) if len(words) > 1 and words[0] == "push" else []
            if pushed[:1] == ["route"] and len(pushed) > 1:
                net = ipaddress.ip_network(pushed[1] + "/" + (pushed[2] if len(pushed) > 2 else "32"), strict=False)
                if net.version == 4 and net.prefixlen > 1:
                    routes.append(str(net))
        except ValueError:
            continue
    return list(dict.fromkeys(routes))


def pushed_dns() -> list[str]:
    """The DNS servers server.conf pushes (dhcp-option DNS)."""
    servers = []
    try:
        lines = settings.server_conf.read_text().splitlines()
    except OSError:
        return servers
    for line in lines:
        try:
            words = shlex.split(line, comments=True)
            pushed = shlex.split(words[1]) if len(words) > 1 and words[0] == "push" else []
            if pushed[:2] == ["dhcp-option", "DNS"] and len(pushed) > 2:
                servers.append(str(ipaddress.IPv4Address(pushed[2])))
        except ValueError:
            continue
    return list(dict.fromkeys(servers))


def from_server_conf() -> dict:
    """First-time settings: what server.conf and the environment say today."""
    subnet = pki.vpn_subnet()
    if not subnet:
        raise PkiError("Fix the server subnet and pool in OpenVPN → Configuration first")
    net, (first, last) = subnet
    dns, routes = [], []
    for line in settings.server_conf.read_text().splitlines():
        words = shlex.split(line, comments=True)
        if len(words) < 2 or words[0] != "push":
            continue
        pushed = shlex.split(words[1])
        if pushed[:2] == ["dhcp-option", "DNS"]:
            dns.append(pushed[2])
        elif pushed and pushed[0] == "route":
            mask = pushed[2] if len(pushed) > 2 else "32"
            routes.append(str(ipaddress.ip_network(pushed[1] + "/" + mask, strict=False)))
    proxies = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1/32,::1/128").replace(",", " ").split()
    return NetworkSettings(vpn_subnet=str(net), pool_first=str(ipaddress.IPv4Address(first)),
                           pool_last=str(ipaddress.IPv4Address(last)), guest_subnet=settings.guest_sub,
                           dns_servers=list(dict.fromkeys(dns)), routes=routes, proxy_cidrs=cidrs(proxies)).model_dump()


def get_settings(db=None) -> dict:
    saved = settings.read_network()
    data = NetworkSettings(**saved).model_dump() if saved else from_server_conf()
    return with_defaults(data, db)


# -- validation and saving ------------------------------------------------------------
def validate_addressing(data: dict) -> None:
    try:
        net = ipaddress.IPv4Network(data["vpn_subnet"], strict=True)
        guest = ipaddress.IPv4Network(data["guest_subnet"], strict=True)
        first, last = ipaddress.IPv4Address(data["pool_first"]), ipaddress.IPv4Address(data["pool_last"])
        if net.prefixlen > 28 or not guest.subnet_of(net) or not net.prefixlen < guest.prefixlen <= 30:
            raise ValueError
        if not net.network_address + 1 < first <= last < net.broadcast_address:
            raise ValueError
        if first <= guest.broadcast_address and last >= guest.network_address:   # pool overlaps the guest range
            raise ValueError
        if net.network_address + 1 in guest:                                    # the server's own address
            raise ValueError
        data.update(vpn_subnet=str(net), guest_subnet=str(guest), pool_first=str(first), pool_last=str(last))
        data["dns_servers"] = list(dict.fromkeys(str(ipaddress.IPv4Address(v)) for v in data["dns_servers"]))
    except ValueError:
        raise PkiError("Use a valid VPN subnet, a client pool inside it and a separate guest subnet inside it") from None
    reserved = (net.network_address, net.network_address + 1, net.broadcast_address)
    for ip in pki.static_ips().values():
        addr = ipaddress.IPv4Address(ip)
        if addr not in net or addr in guest or first <= addr <= last or addr in reserved:
            raise PkiError("Move existing static client addresses before changing these networks")
    data["routes"] = cidrs(data["routes"], ipv4=True)
    data["proxy_cidrs"] = cidrs(data["proxy_cidrs"])
    if not data["proxy_cidrs"]:
        raise PkiError("Keep at least one trusted proxy address")


def validate_gateway(gateway: dict) -> None:
    for key in ("domain", "openvpn_host"):
        if gateway[key]:
            gateway[key] = hostname(gateway[key])
    gateway["trusted_cidrs"] = cidrs(gateway["trusted_cidrs"])


def validate(body: NetworkSettings) -> dict:
    data = body.model_dump()
    validate_addressing(data)
    validate_gateway(data["gateway"])
    return data


def server_conf_lines(data: dict) -> list[str]:
    """server.conf with the subnet, pool, DNS and route lines replaced."""
    lines = []
    for line in settings.server_conf.read_text().splitlines():
        words = shlex.split(line, comments=True)
        if words and words[0] in ("server", "ifconfig-pool"):
            continue
        if len(words) > 1 and words[0] == "push":
            pushed = shlex.split(words[1])
            if pushed and (pushed[0] in ("route", "dns") or pushed[:2] == ["dhcp-option", "DNS"]):
                continue
        lines.append(line)
    net = ipaddress.IPv4Network(data["vpn_subnet"])
    lines += [f"server {net.network_address} {net.netmask} nopool", f'ifconfig-pool {data["pool_first"]} {data["pool_last"]}']
    for i, dns in enumerate(data["dns_servers"]):
        lines += [f'push "dns server {i} address {dns}"', f'push "dhcp-option DNS {dns}"']
    for value in data["routes"]:
        route = ipaddress.IPv4Network(value)
        lines.append(f'push "route {route.network_address} {route.netmask}"')
    return lines


def write_private(path, text: str) -> None:
    temp = path.with_suffix(".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(text)
    temp.replace(path)


def save_settings(body: NetworkSettings) -> dict:
    data = validate(body)
    # Read by bin/network-settings.sh as KEY=value data, never executed.
    fields = {"TRUST_SUB": data["vpn_subnet"], "GUEST_SUB": data["guest_subnet"],
              "PROXY_CIDRS": " ".join(data["proxy_cidrs"]),
              "NETWORK_JSON": json.dumps(data, separators=(",", ":"))}
    path = settings.network_file
    path.parent.mkdir(parents=True, exist_ok=True)
    with pki.lock:
        pki.write_config("server", "\n".join(server_conf_lines(data)) + "\n")
        settings.server_conf.chmod(0o600)
        write_private(path, "".join(f"{key}={value}\n" for key, value in fields.items()))
    return {"settings": data, "restart_required": True}


class NetworkProxyHeaders:
    """Read proxy trust at request time so UI edits apply without a UI restart."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware
        if scope["type"] in ("http", "websocket"):
            scope.setdefault("state", {})["network_peer"] = (scope.get("client") or (None,))[0]
        config = settings.read_network()
        trusted = config.get("proxy_cidrs", os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1").split(","))
        await ProxyHeadersMiddleware(self.app, trusted_hosts=trusted)(scope, receive, send)
