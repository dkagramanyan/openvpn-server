"""The first use of each key: an event in the log and a message in the bot.

A key is an OpenVPN certificate (client name + serial: a renewed certificate is a new profile), a relay
credential (a device's, or the shared one of older profiles) or an Xray key. OpenVPN and the relay are
read from the stored sessions, so a short connection between two looks is not missed; Xray from the
keys 3x-ui reports online.

On the first start every key already used (and every existing Xray key, which has no history) is
recorded without a message, so an upgrade does not send one message per key.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from . import relay, xray
from .pki import PkiError

log = logging.getLogger("openvpn-ui")

EVERY = 30              # seconds between two looks
WINDOW = 6 * 3600       # sessions started this recently are looked at (all of them on the first start)
SEEDED = "key_usage_seeded"
NAMES = {"openvpn": "OpenVPN", "relay": "Apple Relay", "xray": "Xray"}


def _openvpn(db, since: int) -> list[tuple]:
    found = []
    for row in db.query("SELECT client_name, MAX(connected_at) AS at FROM vpn_sessions WHERE connected_at >= ? "
                        "GROUP BY client_name", (since,)):
        try:
            cert = relay.eligible(row["client_name"])
        except PkiError:            # an earlier certificate's row ("name#serial")
            continue
        if cert and row["at"] >= (cert.get("not_before") or 0):
            found.append(("openvpn", f"{row['client_name']}:{cert['serial']}", row["client_name"], None))
    return found


def _relay(db, since: int) -> list[tuple]:
    labels = {"device:" + r["id"]: r["label"] for r in db.query("SELECT id, label FROM relay_devices")}
    return [("relay", row["credential_id"], row["client_name"], labels.get(row["credential_id"]))
            for row in db.query("SELECT DISTINCT client_name, credential_id FROM relay_sessions WHERE last_seen >= ?", (since,))]


def _xray(db) -> list[tuple]:
    online = xray.online_keys() if xray.enabled(db) else None
    if not online:
        return []
    rows = {r["email"]: r for r in db.query("SELECT email, client_name, label FROM xray_keys")}
    return [("xray", email, rows[email]["client_name"], rows[email]["label"]) for email in sorted(online) if email in rows]


def record(db, found: list[tuple]) -> list[dict]:
    """Insert the keys not seen before; the ones that are new."""
    new = []
    now = int(time.time())
    for kind, key, client, label in found:
        row = db.one("INSERT INTO key_usage (kind, key, client_name, first_at) VALUES (?, ?, ?, ?) "
                     "ON CONFLICT (kind, key) DO NOTHING RETURNING kind", (kind, key, client, now))
        if row:
            new.append({"kind": kind, "key": key, "client": client, "label": label})
    return new


def seed(db) -> None:
    if db.get_setting(SEEDED):
        return
    found = _openvpn(db, 0) + _relay(db, 0)
    found += [("xray", r["email"], r["client_name"], r["label"]) for r in db.query("SELECT email, client_name, label FROM xray_keys")]
    record(db, found)
    db.set_setting(SEEDED, str(int(time.time())))


def check(db, notify: Callable[[dict], None]) -> list[dict]:
    """One look: the keys used for the first time, each logged and passed to notify."""
    seed(db)
    since = int(time.time()) - WINDOW
    new = record(db, _openvpn(db, since) + _relay(db, since) + _xray(db))
    for item in new:
        detail = NAMES[item["kind"]] + (f" «{item['label']}»" if item["label"] else "")
        db.add_event("key_first_used", item["client"], None, detail)
        try:
            notify(item)
        except Exception:
            log.exception("key usage: the message about %s was not sent", item["client"])
    return new


def message(item: dict) -> str:
    return (f"Ключ начал работать: {item['client']}, {NAMES[item['kind']]}"
            + (f" «{item['label']}»" if item["label"] else "") + ".")


class Watcher(threading.Thread):
    def __init__(self, db, notify: Callable[[dict], None]) -> None:
        super().__init__(name="key-usage", daemon=True)
        self.db, self.notify, self._stop = db, notify, threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:
        while not self._stop.wait(EVERY):
            try:
                check(self.db, self.notify)
            except Exception:
                log.exception("key usage: look failed")
