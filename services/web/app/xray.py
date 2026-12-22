"""Xray through 3x-ui (the xui service): one 3x-ui client per issued key, on every inbound
(protocol) that is on in 3x-ui, where the protocols are configured. A device gets its key through the client's link
(xray_link.py); a single key is for apps that cannot use the link. The email of a key starts with
the client name and its comment is MARK, so clients made in the 3x-ui panel by hand are never
touched. The access of the client counts here as in OpenVPN and the relay: full access reaches the
internet and the LAN, a guest the internet only (ensure_rules).

services/xui/start.sh writes the panel's base path, its login and an API token to xui/openvpn-ui.json.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import logging
import secrets
import socket
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import configs, network, pki, relay
from .pki import PkiError
from .settings import settings

log = logging.getLogger("access.xray")

class KeyGone(PkiError):
    """The key was deleted in the 3x-ui panel."""


MARK = "openvpn-ui"                 # comment of the 3x-ui clients this UI manages
RULE_TAG = "openvpn-ui-no-lan"      # ruleTag of our routing rule in the Xray template: no LAN ...
FULL_TAG = "openvpn-ui-full"        # ... except for clients with full access: their rules and outbound
DNS_TAG = FULL_TAG + "-dns"         # their lookups
# Settings of a 3x-ui client an update sends back unchanged (someone may have set them in the panel).
KEPT = ("subId", "limitIp", "limitHwid", "totalGB", "tgId", "group", "reset", "resetDay", "resetWeekday",
        "resetMax", "trafficReset", "trafficResetDay")
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # the panel is local: never a proxy
# Held while the key list changes: checking a client's room, issuing, removing, and following
# 3x-ui's list. No database transaction stays open across a 3x-ui call.
_lock = threading.RLock()


def get_settings(db) -> dict:
    return {"enabled": bool(json.loads(db.get_setting("xray", "{}")).get("enabled"))}


def save_settings(db, enabled: bool, certificate_name: str | None = None) -> dict:
    """On for the first time, with nothing in 3x-ui yet: the ready-made protocols are added."""
    if enabled:
        if not any(row["protocol"] in SHARED for row in inbounds()):
            add_missing(certificate_name)
        targets()                   # one is on, and the panel answers
    db.set_setting("xray", json.dumps({"enabled": enabled}))
    return get_settings(db)


def enabled(db) -> bool:
    return get_settings(db)["enabled"]


# -- the 3x-ui API ------------------------------------------------------------------
def _state() -> dict:
    try:
        state = json.loads((settings.openvpn_dir / "xui" / "openvpn-ui.json").read_text())
    except (OSError, ValueError):
        raise PkiError("3x-ui has not started yet (no xui/openvpn-ui.json): docker compose up -d xui")
    return state


def panel() -> str | None:
    """The path of the 3x-ui panel on this website (xui_proxy.py), or None before 3x-ui has started."""
    try:
        return _state()["base_path"]
    except PkiError:
        return None


def call(method: str, path: str, body: dict | None = None, form: dict | None = None, host: str | None = None):
    """The "obj" of a 3x-ui API answer. host: the Host header, which 3x-ui writes into share links."""
    state = _state()
    url = f"http://127.0.0.1:{settings.xui_port}{state['base_path'].rstrip('/')}/{path.lstrip('/')}"
    headers = {"Authorization": "Bearer " + state["token"], "Accept": "application/json"}
    data = None
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
    elif form is not None:
        data, headers["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    if host:
        headers["Host"] = host
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _opener.open(request, timeout=15) as response:
            answer = json.load(response)
    except urllib.error.HTTPError as exc:
        raise PkiError(f"3x-ui answered HTTP {exc.code} for {path}") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise PkiError(f"3x-ui is not reachable: {getattr(exc, 'reason', exc)}") from None
    if not answer.get("success"):
        raise PkiError(f"3x-ui: {answer.get('msg') or 'request refused'}")
    return answer.get("obj")


def panel_log(lines: int) -> str:
    """The last lines of the 3x-ui panel log, oldest first. It holds Xray's start-up lines,
    warnings and errors; "level" is needed, without it 3x-ui answers nothing."""
    return "\n".join(reversed(call("POST", f"panel/api/server/logs/{int(lines)}", form={"level": "info"}) or []))


def inbounds() -> list[dict]:
    return [{key: row.get(key) for key in ("id", "remark", "port", "protocol", "tag", "security", "network", "enable", "tlsFlowCapable")}
            for row in call("GET", "panel/api/inbounds/options") or []]


# The protocols of 3x-ui that a client can have a key and a share link for.
SHARED = ("vless", "vmess", "trojan", "shadowsocks", "hysteria")


def targets() -> list[dict]:
    """What clients get: every such inbound that is on in 3x-ui, in its order, VLESS TLS before the others."""
    found = sorted((row for row in inbounds() if row["enable"] and row["protocol"] in SHARED),
                   key=lambda row: title(row) != "VLESS TLS")
    if not found:
        raise PkiError("3x-ui has no protocol for clients that is on")
    return found


def title(target: dict) -> str:
    """The name of a protocol, as the apps and the 3x-ui page show it."""
    if target["protocol"] == "hysteria":
        return "Hysteria2"
    parts = [target["protocol"].upper(), {"reality": "REALITY", "tls": "TLS"}.get(target.get("security") or "", ""),
             "" if (target.get("network") or "tcp") == "tcp" else target["network"].upper()]
    return " ".join(part for part in parts if part)


def managed_clients() -> dict[str, dict]:
    """{email: client} of the 3x-ui clients this UI made."""
    rows = call("GET", "panel/api/clients/list") or []
    out = {}
    for row in rows:
        client = row.get("client", row)
        if client.get("comment") == MARK:
            out[client["email"]] = {**client, "inboundIds": row.get("inboundIds", client.get("inboundIds", []))}
    return out


# -- protocols made here ---------------------------------------------------------------
# Ready-made protocols with random keys, a start for an empty 3x-ui. TLS and Hysteria2 need a certificate of our own:
# the relay's, which relay-cert copies to CERT_DIR. REALITY borrows the TLS handshake of a real website.
CERT_DIR = "/etc/xui-tls"           # in the xui container (docker-compose.yml)
CERT_SEEN = Path("/xui-tls/fullchain.pem")      # the same volume in this one
SNIFFING = {"enabled": True, "destOverride": ["http", "tls", "quic"]}


def _reality() -> dict:
    """REALITY settings with new keys, for the first website of 3x-ui's list that this server can use."""
    sites = [site for site in call("POST", "panel/api/server/scanRealityTargets", form={"targets": ""}) or [] if site.get("feasible")]
    if not sites:
        raise PkiError("3x-ui found no website for REALITY: this server could not reach any of its candidates")
    pair = call("GET", "panel/api/server/getNewX25519Cert")
    return {"show": False, "xver": 0, "target": sites[0]["target"], "serverNames": [sites[0]["host"]],
            "privateKey": pair["privateKey"], "shortIds": [secrets.token_hex(8)],
            "settings": {"publicKey": pair["publicKey"], "fingerprint": "chrome", "serverName": "", "spiderX": "/"}}


READY_MADE = {"tls": ("VLESS TLS", 8449), "reality": ("VLESS REALITY", 8445), "xhttp": ("VLESS XHTTP", 8448),
              "hysteria2": ("Hysteria2", 8446)}         # the first port tried
OWN_CERTIFICATE = ("tls", "hysteria2")
OWN_PORTS = {8446, 8447}            # TCP: the relay's status listener and relay-policy, also while they are down


def _port_free(port: int, udp: bool) -> bool:
    """On this host (this service is on the host network, as Xray is). 3x-ui looks at its own
    inbounds only, and Xray refuses its whole configuration when one port is taken."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as probe:
        if not udp:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)     # old connections do not count
        try:
            probe.bind(("0.0.0.0", port))
        except OSError as exc:
            return exc.errno != errno.EADDRINUSE
    return True


def missing(rows: list[dict]) -> list[str]:
    """The ready-made protocols that 3x-ui has no inbound like."""
    have = {"hysteria2" if r["protocol"] == "hysteria" else "xhttp" if r.get("network") == "xhttp" else
            r.get("security") if (r.get("network") or "tcp") == "tcp" else "" for r in rows if r["protocol"] in ("vless", "hysteria")}
    return [kind for kind in READY_MADE if kind not in have]


def no_certificate(certificate_name: str | None) -> str | None:
    """Why VLESS TLS and Hysteria2 cannot be added, or None. certificate_name: the relay certificate's name."""
    if not certificate_name:
        return "VLESS TLS and Hysteria2 use the relay's certificate: set RELAY_CERT_DOMAIN and ACME_EMAIL in .env first"
    if not CERT_SEEN.exists():      # Xray does not start at all without the file: every protocol would be down
        return "VLESS TLS and Hysteria2 use the relay's certificate, which is not there yet: docker compose logs relay-cert"
    return None


def add_missing(certificate_name: str | None) -> list[str]:
    """Add the ready-made protocols 3x-ui does not have, each on a free port: what was added."""
    with _lock:
        rows, added, failed = inbounds(), [], None
        for kind in missing(rows):
            if kind in OWN_CERTIFICATE and no_certificate(certificate_name):
                continue
            udp, first = kind == "hysteria2", READY_MADE[kind][1]
            taken = {row["port"] for row in rows} | (set() if udp else OWN_PORTS)
            port = next((p for p in range(first, first + 50) if p not in taken and _port_free(p, udp)), None)
            if port is None:
                raise PkiError(f"No free port from {first} for {READY_MADE[kind][0]}")
            try:
                _add(kind, port, certificate_name)
            except PkiError as exc:         # no website for REALITY says nothing about Hysteria2
                log.warning("xray: %s not added: %s", READY_MADE[kind][0], exc)
                failed = exc
                continue
            rows.append({"port": port})
            added.append(f"{READY_MADE[kind][0]}, port {port}")
    if failed and not added:
        raise failed
    return added


def _tls(certificate_name: str, alpn: list[str], lowest: str, fingerprint: str) -> dict:
    return {"serverName": certificate_name, "alpn": alpn, "minVersion": lowest, "maxVersion": "1.3",
            "certificates": [{"certificateFile": CERT_DIR + "/fullchain.pem", "keyFile": CERT_DIR + "/privkey.pem",
                              "ocspStapling": 0, "oneTimeLoading": False, "usage": "encipherment"}],
            "settings": {"fingerprint": fingerprint, "echConfigList": ""}}


def _add(kind: str, port: int, certificate_name: str | None) -> None:
    if kind == "hysteria2":
        protocol, inbound_settings = "hysteria", {"version": 2, "clients": []}
        stream = {"network": "hysteria", "security": "tls", "hysteriaSettings": {"version": 2, "auth": "", "udpIdleTimeout": 60},
                  "tlsSettings": _tls(certificate_name, ["h3"], "1.3", "")}
    else:
        protocol, inbound_settings = "vless", {"clients": [], "decryption": "none", "encryption": "none"}
        stream = {"network": "xhttp", "xhttpSettings": {"path": "/" + secrets.token_hex(6), "host": "", "mode": "auto"}} \
            if kind == "xhttp" else {"network": "tcp", "tcpSettings": {"header": {"type": "none"}}}
        if kind == "tls":
            stream.update(security="tls", tlsSettings=_tls(certificate_name, ["h2", "http/1.1"], "1.2", "chrome"))
        else:
            stream.update(security="reality", realitySettings=_reality())
    name = {"tls": "TLS", "reality": "REALITY", "xhttp": "XHTTP", "hysteria2": "Hysteria2"}[kind]
    call("POST", "panel/api/inbounds/add", body={
        "enable": True, "remark": name, "listen": "", "port": port, "protocol": protocol, "total": 0, "expiryTime": 0,
        "settings": json.dumps(inbound_settings), "streamSettings": json.dumps(stream), "sniffing": json.dumps(SNIFFING)})


# -- keys ---------------------------------------------------------------------------
# One 3x-ui client per issued key. Its email is the client name (the single key of 2.8-2.10)
# or "<name>~<suffix>"; "~" cannot occur in a client name.
def owner(email: str) -> str:
    return email.split("~", 1)[0]


def _fields(email: str, expiry_ms: int, offered: list[dict]) -> dict:
    """What this UI decides about a 3x-ui client. Everything else stays as 3x-ui has it. The keys of
    a suspended client are switched off, not removed."""
    return {"email": email, "enable": not pki.is_suspended(owner(email)), "expiryTime": expiry_ms, "comment": MARK,
            # 3x-ui leaves it out where an inbound cannot use it
            "flow": "xtls-rprx-vision" if any(t.get("tlsFlowCapable") for t in offered) else ""}


def _update(email: str, expiry_ms: int, offered: list[dict]) -> None:
    # 3x-ui 3.11 clears omitted fields on update (comment, flow), so the stored settings go back
    # with it. Not the ids: the stored "id" is a row number, while "id" on writes is the credential,
    # which is kept when omitted. Not the protocol-specific fields, stored in other shapes than
    # they are written (allowedIPs).
    stored = call("GET", f"panel/api/clients/get/{urllib.parse.quote(email)}")["client"]
    body = {k: stored[k] for k in KEPT if k in stored}
    call("POST", f"panel/api/clients/update/{urllib.parse.quote(email)}", body={**body, **_fields(email, expiry_ms, offered)})


def _follow(client: dict, expiry_ms: int, offered: list[dict]) -> None:
    """The key is on the inbounds that are on and no others, with the client's end date and suspension."""
    path = f"panel/api/clients/{urllib.parse.quote(client['email'])}"
    want, have = [t["id"] for t in offered], client.get("inboundIds") or []
    missing, extra = [i for i in want if i not in have], [i for i in have if i not in want]
    if missing:
        call("POST", path + "/attach", body={"inboundIds": missing})
    if missing or client.get("expiryTime") != expiry_ms or bool(client.get("enable")) == pki.is_suspended(owner(client["email"])):
        _update(client["email"], expiry_ms, offered)
    if extra:
        call("POST", path + "/detach", body={"inboundIds": extra})


def _target(db, name: str) -> tuple[list[dict], int]:
    """(the inbounds that are on, the end of the client's certificate in ms)."""
    if not enabled(db):
        raise PkiError("Xray is off (3x-ui → Settings)")
    cert = relay.eligible(name)
    if not cert:
        raise PkiError("Xray access requires a valid client certificate")
    return targets(), int(cert["not_after"]) * 1000


def _drop_forgotten(db, managed: dict[str, dict]) -> None:
    """Remove the 3x-ui keys of clients whose keys forget() could not remove (Xray off or 3x-ui
    down at the time): of those names, only keys listed here belong to a current client."""
    pending = [row["client_name"] for row in db.query("SELECT client_name FROM xray_removals")]
    if not pending:
        return
    known = {row["email"] for row in db.query("SELECT email FROM xray_keys")}
    for email in [email for email in managed if owner(email) in pending and email not in known]:
        call("POST", f"panel/api/clients/del/{urllib.parse.quote(email)}")
        del managed[email]
        log.info("xray: removed %s (its client was revoked or replaced)", email)
    db.execute("DELETE FROM xray_removals WHERE client_name = ANY(?)", (pending,))


def sync(db, managed: dict[str, dict] | None = None) -> dict[str, dict]:
    """The key list follows 3x-ui: keys made before 2.11 are listed, keys deleted in the panel are
    dropped. Returns 3x-ui's managed clients."""
    with _lock:
        managed = managed_clients() if managed is None else managed
        _drop_forgotten(db, managed)
        with db.tx() as conn:
            known = {row["email"] for row in conn.execute("SELECT email FROM xray_keys").fetchall()}
            for email in managed.keys() - known:
                conn.execute("INSERT INTO xray_keys (email, client_name, created_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                             (email, owner(email), int(time.time())))
            for email in known - managed.keys():
                conn.execute("DELETE FROM xray_keys WHERE email = ?", (email,))
    return managed


def keys(db, name: str) -> list[dict]:
    """device: the key belongs to a device that added the client's link; last_seen: when its app last loaded it."""
    return db.query("SELECT email AS id, created_at, label, last_seen, hwid IS NOT NULL AS device FROM xray_keys "
                    "WHERE client_name = ? ORDER BY created_at, email", (name,))


def key_links(db, name: str, email: str) -> list[tuple[dict, str]]:
    """[(inbound, share link)] of one key, a link per protocol, with the public host in it."""
    offered, expiry = _target(db, name)
    existing = managed_clients().get(email)
    if existing is None:
        raise KeyGone("3x-ui no longer has this key: remove it and issue a new one")
    _follow(existing, expiry, offered)
    host = pki.get_remote()["host"] or settings.public_host
    if not host:
        raise PkiError("Set the public host of profiles in Settings first")
    links = call("GET", f"panel/api/clients/links/{urllib.parse.quote(email)}", host=host) or []
    out, schemes = [], {"hysteria": "hysteria2", "shadowsocks": "ss"}
    ports = {t["port"] for t in offered}
    for target in offered:
        own = [l for l in links if l.startswith(schemes.get(target["protocol"], target["protocol"]) + "://")]
        # An inbound with a Host in 3x-ui has another public port in its link.
        mine = [l for l in own if _port(l) in (target["port"], None)] or [l for l in own if _port(l) not in ports]
        links = [l for l in links if l not in mine]
        out += [(target, l) for l in mine]
    if not out:
        raise PkiError("3x-ui gave no link for this client (does the inbound have a protocol with links?)")
    return out


def _port(link: str) -> int | None:
    """The port of a share link, or None when it is not in plain sight (vmess)."""
    try:
        return urllib.parse.urlsplit(link).port
    except ValueError:
        return None


def key_link(db, name: str, email: str) -> str:
    """The share link (vless://… etc.) of a single key: the first protocol."""
    if owner(email) != name or not db.one("SELECT 1 AS x FROM xray_keys WHERE email = ? AND client_name = ?", (email, name)):
        raise PkiError("No such Xray key")
    return key_links(db, name, email)[0][1]


def issue(db, name: str, label: str | None = None, hwid: str | None = None) -> str:
    """A new key for the client (one slot of its configs): its id. label: the device's name; hwid: the
    hash of the ID of the device that asked for it through the client's link."""
    offered, expiry = _target(db, name)
    email = f"{name}~{secrets.token_hex(3)}"
    with _lock:
        sync(db)
        # The place is taken before 3x-ui makes the key: two requests at once never both get it,
        # also against a relay download (which checks in a transaction of its own).
        with db.tx() as conn:
            configs.check(db, name, conn=conn)
            conn.execute("INSERT INTO xray_keys (email, client_name, created_at, label, hwid) VALUES (?, ?, ?, ?, ?)",
                         (email, name, int(time.time()), label, hwid))
        try:
            client = {**_fields(email, expiry, offered), "limitIp": 0, "totalGB": 0}
            call("POST", "panel/api/clients/add", body={"client": client, "inboundIds": [t["id"] for t in offered]})
            # Not before: the rules may restart Xray, and 3x-ui lets a key in up to 30 seconds late just after that.
            ensure_rules(db, _shared_tags())
        except BaseException:
            with db.tx() as conn:       # 3x-ui may have made it all the same (on some inbounds, or late): the next check removes it
                conn.execute("DELETE FROM xray_keys WHERE email = ?", (email,))
                conn.execute("INSERT INTO xray_removals (client_name) VALUES (?) ON CONFLICT DO NOTHING", (name,))
            raise
    return email


def link(db, name: str, label: str | None = None) -> str:
    """A new single key and its share link."""
    email = issue(db, name, label)
    try:
        return key_link(db, name, email)
    except PkiError:
        remove_key(db, name, email)     # a key nobody received holds no slot
        raise


def apply_suspension(db, name: str) -> None:
    """Switch the client's keys off (suspended) or on again now; the hourly check repeats it."""
    if not enabled(db):
        return
    offered = [row for row in inbounds() if row["protocol"] in SHARED]      # also while all are off in 3x-ui
    with _lock:
        managed = managed_clients()
        for email in [k["id"] for k in keys(db, name)]:
            if email in managed:
                _update(email, managed[email].get("expiryTime") or 0, offered)


def remove_key(db, name: str, email: str) -> None:
    if owner(email) != name:
        raise PkiError("No such Xray key")
    with _lock:
        if email in managed_clients():
            call("POST", f"panel/api/clients/del/{urllib.parse.quote(email)}")
        db.execute("DELETE FROM xray_keys WHERE email = ? AND client_name = ?", (email, name))


def forget(db, name: str) -> None:
    """Remove every key of the client (revocation, deletion, a reused name), also while Xray is
    off. What 3x-ui cannot remove now stays listed in xray_removals: the next check, or the next
    key issued, removes it, and no key of it is ever counted for a new client of the name."""
    with _lock:
        with db.tx() as conn:
            conn.execute("DELETE FROM xray_keys WHERE client_name = ?", (name,))
            conn.execute("DELETE FROM xray_links WHERE client_name = ?", (name,))
            conn.execute("DELETE FROM xray_devices WHERE client_name = ?", (name,))
            if conn.execute("SELECT 1 FROM settings WHERE key = 'xray'").fetchone() is None:
                return          # Xray was never set up: 3x-ui has no key of ours
            conn.execute("INSERT INTO xray_removals (client_name) VALUES (?) ON CONFLICT DO NOTHING", (name,))
        try:
            _drop_forgotten(db, managed_clients())
        except PkiError as exc:
            log.warning("xray: could not remove the keys of %s now (%s); the next check removes them", name, exc)


# -- the routing rule and the periodic check ------------------------------------------
NOT_A_NETWORK = 0x80000000 | 0x01000000 | 0x00100000    # flags of an IPv6 route: an own address, a cached one, anycast


def host_networks() -> list[str]:
    """The networks this host reaches directly (LAN, Docker bridges, the VPN subnet), IPv4 and IPv6."""
    nets = set()
    try:
        lines = open("/proc/net/route").read().splitlines()[1:]
    except OSError:
        return []
    for line in lines:
        fields = line.split()
        if len(fields) < 8 or fields[2] != "00000000" or fields[1] == "00000000":
            continue
        dest = socket.inet_ntoa(struct.pack("<L", int(fields[1], 16)))
        mask = socket.inet_ntoa(struct.pack("<L", int(fields[7], 16)))
        nets.add(str(ipaddress.ip_network(f"{dest}/{mask}", strict=False)))
    return sorted(nets | _host_networks6())


def _host_networks6() -> set[str]:
    try:
        lines = open("/proc/net/ipv6_route").read().splitlines()
    except OSError:                 # no IPv6 here
        return set()
    nets = set()
    for line in lines:              # network, its length, source, its length, next hop, metric, references, use, flags, interface
        fields = line.split()
        if len(fields) < 10 or int(fields[4], 16) or fields[1] == "00" or fields[9] == "lo" or int(fields[8], 16) & NOT_A_NETWORK:
            continue
        net = ipaddress.IPv6Network((bytes.fromhex(fields[0]), int(fields[1], 16)), strict=False)
        if not net.is_link_local and not net.is_multicast:
            nets.add(str(net))
    return nets


# geoip:private of Xray without 198.18.0.0/15: these are the FakeIP addresses a router with podkop
# answers with, so blocking them blocks every site it reroutes.
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
           "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
           "::/127", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2620:4f:8000::/48", "3fff::/20",
           "5f00::/16", "fc00::/7", "fe80::/10", "ff00::/8"]
# Closed to everyone, as in the relay: this server's own loopback (its database and panels listen there),
# link-local, multicast and reserved addresses.
NEVER = ["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "::/127", "fe80::/10", "ff00::/8"]


def local_networks() -> list[str]:
    """PRIVATE and what this host has outside it. A new Docker network is inside: it changes no rule, and
    a change of the first outbound's finalRules would restart Xray."""
    covered = [ipaddress.ip_network(net) for net in PRIVATE]
    more = {ipaddress.ip_network(net) for net in [*host_networks(), *network.pushed_routes()]}
    return PRIVATE + sorted(str(net) for net in more if not any(net.version == c.version and net.subnet_of(c) for c in covered))


def full_users(db) -> list[str]:
    """The keys of the clients with full access, for the "user" of a rule. Exactly these: a client made by
    hand in 3x-ui is never among them. A key removed since may stay until the next check."""
    return [row["email"] for row in db.query("SELECT email, client_name FROM xray_keys ORDER BY email") if not relay.is_guest(row["client_name"])]


def lan_dns(db) -> list[str]:
    """The DNS servers that know the LAN's names: the relay's, else those OpenVPN gives its clients."""
    own = relay.get_settings(db).get("dns_servers")
    return own if own is not None else relay.vpn_dns_servers(db)


def _final_rules(rules: list[dict], networks: list[str]) -> list[dict]:
    """The rules of a "freedom" outbound with our block first. Xray checks them when it connects, after it
    has looked a name up. The routing rule sees only the name, so a local website would open by name."""
    ours = ("geoip:private", PRIVATE[0])        # the first: 3x-ui's default, and ours before 5.12
    others = [r for r in rules if not (r.get("action") == "block" and (r.get("ip") or [""])[0] in ours and set(r) == {"action", "ip"})]
    return [{"action": "block", "ip": networks}] + (others or [{"action": "allow"}])


def ensure_rules(db, inbound_tags: list[str]) -> bool:
    """Our rules ahead of every other rule of the Xray template, and the same networks blocked in its
    "freedom" outbounds: True when something had to be changed. 3x-ui applies it to the running Xray."""
    with _lock:
        answer = call("POST", "panel/api/xray/")
        answer = json.loads(answer) if isinstance(answer, str) else answer      # 3x-ui sends it JSON-encoded
        template = answer["xraySetting"]
        template = json.loads(template) if isinstance(template, str) else template
        before = json.dumps(template, sort_keys=True)
        local, full = local_networks(), full_users(db)
        routing = template.setdefault("routing", {})
        outbounds = [o for o in template.get("outbounds") or [] if not str(o.get("tag", "")).startswith(FULL_TAG)]
        if (template.get("dns") or {}).get("tag") == DNS_TAG:
            del template["dns"]
        for own in [o.setdefault("settings", {}) for o in outbounds if o.get("protocol") == "freedom"]:
            own["finalRules"] = _final_rules(own.get("finalRules") or [], local)
        by_name = bool(outbounds) and outbounds[0].get("protocol") == "freedom"
        if not any(o.get("tag") == "blocked" for o in outbounds):
            outbounds.append({"protocol": "blackhole", "tag": "blocked"})
        rule = {"type": "field", "ruleTag": RULE_TAG, "inboundTag": inbound_tags, "ip": local, "outboundTag": "blocked"}
        first, last = [rule], []
        if full:
            way = {"finalRules": [{"action": "block", "ip": NEVER}, {"action": "allow"}]}
            mine = {"type": "field", "inboundTag": inbound_tags, "user": full, "outboundTag": FULL_TAG}
            first = [{**mine, "ruleTag": FULL_TAG, "ip": local + ["198.18.0.0/15"]}, rule]
            servers = [] if template.get("dns") else lan_dns(db)       # DNS set in the panel: left to it
            if servers:
                # The device's own lookups: Xray answers them from these servers, whichever server the device asks.
                outbounds.append({"protocol": "dns", "tag": DNS_TAG, "settings": {"address": servers[0], "port": 53, "nonIPQuery": "skip"}})
                first.insert(0, {**mine, "ruleTag": DNS_TAG, "port": "53", "outboundTag": DNS_TAG})
                template["dns"] = {"tag": DNS_TAG, "servers": [{"address": server, "timeoutMs": 2000} for server in servers]}
                first.insert(0, {"type": "field", "ruleTag": DNS_TAG + "-lookups", "inboundTag": [DNS_TAG], "outboundTag": FULL_TAG})
                # The servers may be on this host's loopback. "UseIP" would pick IPv6 at random, also where this host has none.
                way = {"finalRules": [{"action": "allow", "ip": servers, "port": "53"}, *way["finalRules"]], "domainStrategy": "UseIPv4v6"}
            outbounds.append({"protocol": "freedom", "tag": FULL_TAG, "settings": way})
            # Whatever no rule of the panel has sent elsewhere: a local site opened by its name is among it.
            last = [{**mine, "ruleTag": FULL_TAG + "-names"}] if by_name else []
        others = [r for r in routing.get("rules") or [] if not str(r.get("ruleTag", "")).startswith((RULE_TAG, FULL_TAG))]
        # 3x-ui keeps its own "api" rule (its internal API inbound) first; ours come right after it.
        api = [r for r in others if r.get("inboundTag") == ["api"]]
        routing["rules"] = api + first + [r for r in others if r not in api] + last
        template["outbounds"] = outbounds
        if json.dumps(template, sort_keys=True) == before:
            return False
        call("POST", "panel/api/xray/update", form={"xraySetting": json.dumps(template, indent=2)})
    log.info("xray: routing rules updated (%d local networks, %d clients with full access)", len(local), len(full))
    return True


def _shared_tags() -> list[str]:
    return [row["tag"] for row in inbounds() if row["protocol"] in SHARED]


def apply_access(db, name: str) -> None:
    """The client became a guest or got full access: its keys follow now, also while Xray is not offered,
    since they still work then. Connections that are open keep their old way, so for a new guest Xray
    restarts, which ends them (apps connect again by themselves)."""
    if not keys(db, name):
        return
    if relay.is_guest(name):
        db.set_setting("xray_restart_due", "1")         # until it is done: reconcile tries again
    _apply_rules(db)


def _apply_rules(db) -> None:
    ensure_rules(db, _shared_tags())
    if db.get_setting("xray_restart_due") == "1":
        restart()
        db.set_setting("xray_restart_due", "")


def running() -> bool | None:
    """Xray in 3x-ui: True running, False stopped or failed, None no answer (3x-ui 3.11: GET server/status)."""
    try:
        status = call("GET", "panel/api/server/status")
    except PkiError:
        return None
    state = status.get("xray") if isinstance(status, dict) else None
    state = state.get("state") if isinstance(state, dict) else None
    return None if state is None else state == "running"


def restart() -> None:
    call("POST", "panel/api/server/restartXrayService")


# -- who is online ----------------------------------------------------------------------
# 3x-ui counts a key as online while Xray saw its traffic lately (POST clients/onlines: emails).
ONLINE_EVERY = 20                   # seconds between two looks
_online: dict = {"at": None, "clients": None, "keys": None}


def poll_online(db) -> None:
    """Our keys that are online, counted per client. Unknown (None) while Xray is off or 3x-ui
    does not answer: the Clients page then shows no number rather than a wrong 0."""
    counts = keys_on = None
    if enabled(db):
        try:
            emails = call("POST", "panel/api/clients/onlines") or []
            known = {r["email"]: r["client_name"] for r in db.query("SELECT email, client_name FROM xray_keys")}
            counts, keys_on = {}, set()
            for email in emails:
                if isinstance(email, str) and email in known:
                    counts[known[email]] = counts.get(known[email], 0) + 1
                    keys_on.add(email)
        except PkiError as exc:
            if _online["clients"] is not None or _online["at"] is None:     # once per outage, not every 20 s
                log.info("xray: online keys unknown: %s", exc)
            counts = keys_on = None
    _online.update(at=time.monotonic(), clients=counts, keys=keys_on)


def poll_traffic(db, now: int | None = None) -> None:
    """Our keys' traffic into the per-minute buckets (source "xray"). 3x-ui keeps cumulative counters
    per key (clients/list: traffic.up/down, updated from Xray every few seconds); the growth since the
    last look is added. The first look at a key sets its baseline only, so its earlier traffic does
    not land in one minute; a counter that went down was reset in 3x-ui and counts from zero."""
    if not enabled(db):
        return
    now = int(time.time()) if now is None else now
    counters = {}
    for row in call("GET", "panel/api/clients/list") or []:
        traffic = row.get("traffic") or {}
        email = (row.get("client") or row).get("email")
        if email and "up" in traffic and "down" in traffic:
            counters[email] = (int(traffic["up"] or 0), int(traffic["down"] or 0))
    with db.tx() as conn:
        for key in conn.execute("SELECT email, client_name, seen_up, seen_down FROM xray_keys").fetchall():
            if key["email"] not in counters:
                continue
            up, down = counters[key["email"]]
            if key["seen_up"] is not None:
                # "up" is what the client sent: bytes_in, as for OpenVPN and the relay.
                db.add_traffic(conn, now - now % 60, key["client_name"],
                               up - key["seen_up"] if up >= key["seen_up"] else up,
                               down - key["seen_down"] if down >= key["seen_down"] else down, source="xray")
            if (up, down) != (key["seen_up"], key["seen_down"]):
                conn.execute("UPDATE xray_keys SET seen_up = ?, seen_down = ? WHERE email = ?", (up, down, key["email"]))


def online() -> dict | None:
    """{client: keys online} from the last look, or None when unknown (no look in the last 2 minutes)."""
    at = _online["at"]
    return _online["clients"] if at is not None and time.monotonic() - at < 120 else None


def online_keys() -> set | None:
    """The emails of our keys online at the last look, or None when unknown."""
    return _online["keys"] if online() is not None else None


LOG_READ = 500                       # 3x-ui log lines read per look


def store_log(db) -> None:
    """New lines of the 3x-ui panel log into service_logs (source "xui"). 3x-ui gives only its last
    lines, so the new ones are those after the last one stored. They are stamped with the time
    they were read: 3x-ui's own clock may be in another time zone."""
    lines = [line for line in panel_log(LOG_READ).splitlines() if line.strip()]
    marker = db.get_setting("logpos:xui")
    if marker is not None and marker in lines:
        lines = lines[len(lines) - lines[::-1].index(marker):]
    if not lines:
        return
    now = int(time.time())
    with db.tx() as conn:
        db.add_logs(conn, "xui", [(now, line) for line in lines])
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     ("logpos:xui", lines[-1]))


class OnlineWatcher(threading.Thread):
    def __init__(self, db) -> None:
        super().__init__(name="xray-online", daemon=True)
        self.db, self._stop = db, threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                poll_online(self.db)
            except Exception:
                log.exception("xray: online keys not read")
            try:
                poll_traffic(self.db)
            except PkiError:
                pass        # 3x-ui not answering: poll_online has said so once
            except Exception:
                log.exception("xray: traffic not read")
            try:
                store_log(self.db)
            except PkiError:
                pass
            except Exception:
                log.exception("xray: panel log not read")
            self._stop.wait(ONLINE_EVERY)


def reconcile(db) -> None:
    """Every hour and after settings change: the rule is in place, and clients whose certificate
    ended lose their Xray access; renewed ones get the new end date."""
    if db.one("SELECT 1 AS x FROM xray_removals LIMIT 1"):
        try:
            sync(db)        # keys of revoked clients go first, also while Xray is off
        except PkiError as exc:
            log.warning("xray: keys of revoked clients not removed yet: %s", exc)
    offer = enabled(db)
    if not offer and not db.one("SELECT 1 AS x FROM xray_keys LIMIT 1"):
        return
    try:
        _apply_rules(db)        # before any key is on them; keys also work while Xray is not offered
        if not offer:
            return
        offered = targets()
        with _lock:
            managed = managed_clients()
            _drop_forgotten(db, managed)
            for email, client in list(managed.items()):
                name = owner(email)
                cert = relay.eligible(name) if pki.NAME_RE.match(name) else None
                if not cert:
                    call("POST", f"panel/api/clients/del/{urllib.parse.quote(email)}")
                    del managed[email]
                    log.info("xray: removed %s (certificate no longer valid)", email)
                else:
                    _follow(client, int(cert["not_after"]) * 1000, offered)
            sync(db, managed)
    except PkiError as exc:
        log.warning("xray: check skipped: %s", exc)
