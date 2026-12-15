"""Checks of the relay settings before they are saved: a value that would stop phones from
using the relay is refused with the reason. Each check runs only when its values change, so
a DNS server that is down for a moment never blocks an unrelated save."""
from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
from urllib.parse import urlsplit

from . import relay_services
from .pki import PkiError

TIMEOUT = 2.0


def ask(server: str, name: str) -> tuple[int, list[str]] | None:
    """(rcode, IPv4 addresses) of one A query to a DNS server over UDP; None: no answer."""
    qid = secrets.randbits(16)
    try:
        labels = name.rstrip(".").encode("idna").split(b".")
    except UnicodeError:
        return None
    query = (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
             + b"".join(bytes([len(label)]) + label for label in labels) + b"\0" + struct.pack(">HH", 1, 1))
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(TIMEOUT)
            sock.connect((server, 53))
            sock.send(query)
            while True:
                data = sock.recv(4096)
                if len(data) >= 12 and struct.unpack(">H", data[:2])[0] == qid:
                    break
    except OSError:
        return None
    return parse(data)


def system_lookup(host: str) -> tuple[int, list[str]]:
    """(rcode, IPv4 addresses) from this server's resolver; 3 (no such name) when it fails."""
    try:
        return 0, sorted({info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)})
    except OSError:
        return 3, []


def _skip_name(data: bytes, at: int) -> int:
    while True:
        length = data[at]
        if length >= 0xC0:          # a pointer ends the name
            return at + 2
        if length == 0:
            return at + 1
        at += 1 + length


def parse(data: bytes) -> tuple[int, list[str]] | None:
    try:
        flags, questions, answers = struct.unpack(">HHH", data[2:8])
        at = 12
        for _ in range(questions):
            at = _skip_name(data, at) + 4
        found = []
        for _ in range(answers):
            at = _skip_name(data, at)
            kind, _, _, length = struct.unpack(">HHIH", data[at:at + 10])
            at += 10
            if at + length > len(data):
                return None
            if kind == 1 and length == 4:
                found.append(str(ipaddress.IPv4Address(data[at:at + 4])))
            at += length
        return flags & 0x0F, found
    except (IndexError, struct.error):
        return None


def check(old: dict, new: dict, old_dns: list[str], new_dns: list[str]) -> None:
    """old/new: the relay settings before and after the save; *_dns: the DNS servers the relay
    asks with each (its own, or OpenVPN's). Raises PkiError for a value phones cannot use."""
    host = urlsplit(new["url"]).hostname if new["url"] else ""
    host_changed = host != (urlsplit(old["url"]).hostname if old["url"] else "")
    if host and host_changed:
        _certificate_covers(host)
    if new_dns and new_dns != old_dns:
        if not any(ask(server, _probe_name(host)) for server in new_dns):
            raise PkiError(f"No DNS server answers: {', '.join(new_dns)}. The relay could not look up any name.")
    if new["phone_dns"] and host and (host_changed or new_dns != old_dns or not old["phone_dns"]):
        _phones_reach(host, new_dns)


def _probe_name(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return "apple.com"
    except ValueError:
        return host or "apple.com"


def _certificate_covers(host: str) -> None:
    """The relay's certificate must name the profile address, or the phone refuses the relay.
    Skipped while the relay is not running or has no certificate."""
    tls = relay_services.runtime_status().get("tls") or {}
    names = [n.lower() for n in tls.get("names") or []]
    if not names:
        return
    host = host.lower()
    if host in names or any(n.startswith("*.") and host.partition(".")[2] == n[2:] for n in names):
        return
    raise PkiError(f"The relay certificate is for {', '.join(names)}, not {host}. Phones would refuse the relay.")


def _phones_reach(host: str, servers: list[str]) -> None:
    """With "Phones look up names through the relay", a phone asks the relay's DNS servers for
    every name, the relay's own too: they must answer it with a public address."""
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if not servers:     # the relay asks this server's resolver
        answer, who = system_lookup(host), "This server's resolver"
    else:
        answer, who = None, ""
        for server in servers:          # the first that answers, as the relay asks them
            answer, who = ask(server, host), server
            if answer:
                break
        if not answer:
            raise PkiError(f"No DNS server answers: {', '.join(servers)}. Phones could not look up any name.")
    rcode, addresses = answer
    if rcode or not addresses:
        raise PkiError(f"{who} does not know {host}. With phone DNS on, phones could not find the relay. "
                       "Add the name to that DNS server, or turn phone DNS off.")
    private = [a for a in addresses if not ipaddress.ip_address(a).is_global]
    if private:
        raise PkiError(f"{who} answers {host} with {', '.join(private)}, an address phones cannot reach "
                       "from outside. With phone DNS on, phones would lose the relay. "
                       "Make that DNS server answer the public address, or turn phone DNS off.")
