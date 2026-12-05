"""What runs once when the UI starts: database migrations and imports of older data."""
from __future__ import annotations

import json
import secrets
import time

from . import auth, network, pki, relay_history
from .core import db, log
from .pki import PkiError
from .settings import settings


def bootstrap() -> None:
    settings.network_file.parent.mkdir(parents=True, exist_ok=True)
    # Ensure mount targets before the policy container masks private key areas.
    for relative in ("private", "renewed", "revoked"):
        (settings.pki_dir / relative).mkdir(parents=True, exist_ok=True)
    for d in (settings.clients_dir, settings.static_dir, settings.guests_dir, settings.suspended_dir, settings.db_path.parent):
        d.mkdir(parents=True, exist_ok=True)
    if settings.db_path.exists() and db.get_setting("migration:legacy_sqlite") is None and db.get_setting("migration:postgres_dump") is None:
        raise RuntimeError("Legacy state needs migration: run bin/upgrade-relay.sh before starting this UI")
    migrate()
    remember_pushed_routes()
    if db.one("SELECT 1 FROM users LIMIT 1") is None:
        password = settings.admin_password or secrets.token_urlsafe(12)
        db.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
                   (settings.admin_username, auth.hash_password(password), int(time.time())))
        if settings.admin_password:
            log.info("created admin user '%s'", settings.admin_username)
        else:
            log.warning("created admin user '%s' with generated password: %s  (change it in Settings)",
                        settings.admin_username, password)
    try:
        # Also when client.conf is back to the template's placeholder (e.g. after a git checkout).
        placeholder = pki.get_remote()["host"] in ("", "127.0.0.1", "localhost")
        if settings.public_host and (placeholder or db.get_setting("remote_from_env") != settings.public_host):
            pki.set_remote(settings.public_host)
            db.set_setting("remote_from_env", settings.public_host)
            log.info("client profiles now point at %s", settings.public_host)
        elif pki.sync_remotes():
            log.info("client profiles now list every protocol OpenVPN listens on")
    except PkiError as exc:
        log.error("cannot update the client profiles' address: %s", exc)


def remember_pushed_routes() -> None:
    """For the relay's policy service, which cannot read server.conf: the routes it pushes are closed
    to guests there as in the OpenVPN firewall, also before the network settings were ever saved."""
    db.set_setting("pushed_routes", json.dumps(network.pushed_routes()))


def migrate() -> None:
    """One-time data fixes for databases and client files from earlier releases."""
    db.purge_client("UNDEF")          # handshakes in progress that 1.3 recorded as sessions
    # 3.0: clients have no web accounts any more (the bot and one-time links replace the portal).
    db.execute("DELETE FROM web_sessions WHERE user_id IN (SELECT id FROM users WHERE client_name IS NOT NULL)")
    removed = db.execute("DELETE FROM users WHERE client_name IS NOT NULL").rowcount
    if removed:
        log.info("%d client web accounts removed: clients use the Telegram bot and one-time links", removed)
    moved = pki.migrate_guest_static_ips()
    if moved:
        log.info("guests now get an address per device: %s", ", ".join(moved))
    if db.get_setting("migration:identities") != "1":
        # Up to 1.3 a client created again under an old name inherited the old history.
        for name in pki.list_clients(set()):
            start = pki.identity_start(name)
            if start and db.archive_client_history(name, before=start):
                log.info("history of an earlier '%s' archived", name)
        db.set_setting("migration:identities", "1")
    booked = relay_history.backfill_traffic(db)
    if booked:
        log.info("traffic of %d earlier relay sessions added to the statistics", booked)
    grouped = db.group_sessions()
    if grouped:
        log.info("%d earlier sessions merged into visits", grouped)
    # Up to 1.4 every VPN connection also wrote two audit events, which buried the admin's own.
    db.execute("DELETE FROM events WHERE kind IN ('vpn_connect', 'vpn_disconnect')")
