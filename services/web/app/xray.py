"""Xray through 3x-ui (the xui service): one 3x-ui client per issued key on the inbound chosen
on the 3x-ui page. Its email starts with the client name and its comment is MARK, so clients made in the
3x-ui panel by hand are never touched. Xray gives internet access only: a routing rule of ours
sends private ranges and the networks of this host to "blocked", for guests and everyone else.

services/xui/start.sh writes the panel's base path and an API token to xui/openvpn-ui.json.
"""
from __future__ import annotations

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

from . import configs, network, pki, relay
from .pki import PkiError
from .settings import settings

log = logging.getLogger("access.xray")

MARK = "openvpn-ui"                 # comment of the 3x-ui clients this UI manages
RULE_TAG = "openvpn-ui-no-lan"      # ruleTag of our routing rule in the Xray template
# Settings of a 3x-ui client an update sends back unchanged (someone may have set them in the panel).
KEPT = ("subId", "limitIp", "limitHwid", "totalGB", "tgId", "group", "reset", "resetDay", "resetWeekday",
        "resetMax", "trafficReset", "trafficResetDay")
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # the panel is local: never a proxy
# Held while the key list changes: checking a client's room, issuing, removing, and following
# 3x-ui's list. No database transaction stays open across a 3x-ui call.
_lock = threading.RLock()


def get_settings(db) -> dict:
    saved = json.loads(db.get_setting("xray", "{}"))
    return {"enabled": bool(saved.get("enabled")), "inbound_id": saved.get("inbound_id")}


def save_settings(db, enabled: bool, inbound_id: int | None) -> dict:
    if enabled:
        if inbound_id is None:
            raise PkiError("Choose the inbound clients get")
        inbound(inbound_id)         # it exists, and the panel answers
    db.set_setting("xray", json.dumps({"enabled": enabled, "inbound_id": inbound_id}))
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


def panel(gateway: dict) -> dict | None:
    """{"path", "url"} of the 3x-ui panel, or None before 3x-ui has started. The UI serves it at
    its base path on the website hostname (xui_proxy.py, trusted networks only)."""
    try:
        base = _state()["base_path"]
    except PkiError:
        return None
    return {"path": base, "url": f"https://{gateway['openvpn_host']}{base}" if gateway.get("openvpn_host") else None}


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


def inbound(inbound_id: int) -> dict:
    for row in inbounds():
        if row["id"] == inbound_id:
            return row
    raise PkiError(f"3x-ui has no inbound {inbound_id}")


def managed_clients() -> dict[str, dict]:
    """{email: client} of the 3x-ui clients this UI made."""
    rows = call("GET", "panel/api/clients/list") or []
    out = {}
    for row in rows:
        client = row.get("client", row)
        if client.get("comment") == MARK:
            out[client["email"]] = {**client, "inboundIds": row.get("inboundIds", client.get("inboundIds", []))}
    return out


# -- keys ---------------------------------------------------------------------------
# One 3x-ui client per issued key. Its email is the client name (the single key of 2.8-2.10)
# or "<name>~<suffix>"; "~" cannot occur in a client name.
def owner(email: str) -> str:
    return email.split("~", 1)[0]


def _fields(email: str, expiry_ms: int, target: dict) -> dict:
    """What this UI decides about a 3x-ui client. Everything else stays as 3x-ui has it. The keys of
    a suspended client are switched off, not removed."""
    return {"email": email, "enable": not pki.is_suspended(owner(email)), "expiryTime": expiry_ms, "comment": MARK,
            "flow": "xtls-rprx-vision" if target.get("tlsFlowCapable") else ""}


def _update(email: str, expiry_ms: int, target: dict) -> None:
    # 3x-ui 3.11 clears omitted fields on update (comment, flow), so the stored settings go back
    # with it. Not the ids: the stored "id" is a row number, while "id" on writes is the credential,
    # which is kept when omitted. Not the protocol-specific fields, stored in other shapes than
    # they are written (allowedIPs).
    stored = call("GET", f"panel/api/clients/get/{urllib.parse.quote(email)}")["client"]
    body = {k: stored[k] for k in KEPT if k in stored}
    call("POST", f"panel/api/clients/update/{urllib.parse.quote(email)}", body={**body, **_fields(email, expiry_ms, target)})


def _target(db, name: str) -> tuple[dict, dict, int]:
    """(settings, our inbound, the end of the client's certificate in ms)."""
    config = get_settings(db)
    if not config["enabled"]:
        raise PkiError("Xray is off (3x-ui → Settings)")
    cert = relay.eligible(name)
    if not cert:
        raise PkiError("Xray access requires a valid client certificate")
    return config, inbound(config["inbound_id"]), int(cert["not_after"]) * 1000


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
    return db.query("SELECT email AS id, created_at, label FROM xray_keys WHERE client_name = ? ORDER BY created_at, email", (name,))


def key_link(db, name: str, email: str) -> str:
    """The share link (vless://… etc.) of one key on our inbound, with the public host in it."""
    if owner(email) != name or not db.one("SELECT 1 AS x FROM xray_keys WHERE email = ? AND client_name = ?", (email, name)):
        raise PkiError("No such Xray key")
    config, target, expiry = _target(db, name)
    existing = managed_clients().get(email)
    if existing is None:
        raise PkiError("3x-ui no longer has this key: remove it and issue a new one")
    if config["inbound_id"] not in existing["inboundIds"]:
        call("POST", f"panel/api/clients/{urllib.parse.quote(email)}/attach", body={"inboundIds": [config["inbound_id"]]})
    if existing.get("expiryTime") != expiry or bool(existing.get("enable")) == pki.is_suspended(name):
        _update(email, expiry, target)
    host = pki.get_remote()["host"] or settings.public_host
    if not host:
        raise PkiError("Set the public host of profiles in Settings first")
    links = call("GET", f"panel/api/clients/links/{urllib.parse.quote(email)}", host=host) or []
    port = f":{target['port']}"
    mine = [l for l in links if l.startswith(f"{target['protocol']}://") and port in l] or links
    if not mine:
        raise PkiError("3x-ui gave no link for this client (does the inbound have a protocol with links?)")
    return mine[0]


def link(db, name: str, label: str | None = None) -> str:
    """A new key for the client (one slot of its configs) and its share link. label: the device's name."""
    config, target, expiry = _target(db, name)
    email = f"{name}~{secrets.token_hex(3)}"
    with _lock:
        sync(db)
        # The place is taken before 3x-ui makes the key: two requests at once never both get it,
        # also against a relay download (which checks in a transaction of its own).
        with db.tx() as conn:
            configs.check(db, name, conn=conn)
            conn.execute("INSERT INTO xray_keys (email, client_name, created_at, label) VALUES (?, ?, ?, ?)",
                         (email, name, int(time.time()), label))
        try:
            client = {**_fields(email, expiry, target), "limitIp": 0, "totalGB": 0}
            call("POST", "panel/api/clients/add", body={"client": client, "inboundIds": [config["inbound_id"]]})
        except BaseException:
            db.execute("DELETE FROM xray_keys WHERE email = ?", (email,))
            raise
    try:
        return key_link(db, name, email)
    except PkiError:
        remove_key(db, name, email)     # a key nobody received holds no slot
        raise


def apply_suspension(db, name: str) -> None:
    """Switch the client's keys off (suspended) or on again now; the hourly check repeats it."""
    if not enabled(db):
        return
    config = get_settings(db)
    target = inbound(config["inbound_id"])
    with _lock:
        managed = managed_clients()
        for email in [k["id"] for k in keys(db, name)]:
            if email in managed:
                _update(email, managed[email].get("expiryTime") or 0, target)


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
            if conn.execute("SELECT 1 FROM settings WHERE key = 'xray'").fetchone() is None:
                return          # Xray was never set up: 3x-ui has no key of ours
            conn.execute("INSERT INTO xray_removals (client_name) VALUES (?) ON CONFLICT DO NOTHING", (name,))
        try:
            _drop_forgotten(db, managed_clients())
        except PkiError as exc:
            log.warning("xray: could not remove the keys of %s now (%s); the next check removes them", name, exc)


# -- the routing rule and the periodic check ------------------------------------------
def host_networks() -> list[str]:
    """The networks this host reaches directly (LAN, Docker bridges, the VPN subnet), from /proc/net/route."""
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
    return sorted(nets)


def blocked_networks() -> list[str]:
    return ["geoip:private"] + sorted(set(host_networks()) | set(network.pushed_routes()))


def ensure_rule(inbound_tag: str) -> bool:
    """Our rule ahead of every other rule of the Xray template: True when it had to be changed
    (Xray restarted)."""
    answer = call("POST", "panel/api/xray/")
    answer = json.loads(answer) if isinstance(answer, str) else answer      # 3x-ui 3.11 sends it JSON-encoded
    template = answer["xraySetting"]
    template = json.loads(template) if isinstance(template, str) else template
    rule = {"type": "field", "ruleTag": RULE_TAG, "inboundTag": [inbound_tag], "ip": blocked_networks(), "outboundTag": "blocked"}
    routing = template.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    outbounds = template.setdefault("outbounds", [])
    has_blocked = any(o.get("tag") == "blocked" for o in outbounds)
    # 3x-ui keeps its own "api" rule (its internal API inbound) first; ours comes right after it.
    others = [r for r in rules if r.get("ruleTag") != RULE_TAG]
    api = [r for r in others if r.get("inboundTag") == ["api"]]
    wanted = api + [rule] + [r for r in others if r not in api]
    if rules == wanted and has_blocked:
        return False
    routing["rules"] = wanted
    if not has_blocked:
        outbounds.append({"protocol": "blackhole", "tag": "blocked"})
    call("POST", "panel/api/xray/update", form={"xraySetting": json.dumps(template, indent=2)})
    call("POST", "panel/api/server/restartXrayService")
    log.info("xray: routing rule %s updated (%d networks)", RULE_TAG, len(rule["ip"]))
    return True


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
    config = get_settings(db)
    if db.one("SELECT 1 AS x FROM xray_removals LIMIT 1"):
        try:
            sync(db)        # keys of revoked clients go first, also while Xray is off
        except PkiError as exc:
            log.warning("xray: keys of revoked clients not removed yet: %s", exc)
    if not config["enabled"]:
        return
    try:
        target = inbound(config["inbound_id"])
        ensure_rule(target["tag"])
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
                elif (client.get("expiryTime") != int(cert["not_after"]) * 1000
                      or bool(client.get("enable")) == pki.is_suspended(name)):
                    _update(email, int(cert["not_after"]) * 1000, target)
            sync(db, managed)
    except PkiError as exc:
        log.warning("xray: check skipped: %s", exc)
