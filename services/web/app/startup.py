"""What runs once when the UI starts: folders, the first administrator and the profiles' address."""
from __future__ import annotations

import json
import secrets
import time

from . import auth, network, pki
from .clients_view import release_telegram
from .core import db, log
from .pki import PkiError
from .settings import settings


def bootstrap() -> None:
    settings.network_file.parent.mkdir(parents=True, exist_ok=True)
    # Ensure mount targets before the policy container masks private key areas.
    for relative in ("private", "renewed", "revoked"):
        (settings.pki_dir / relative).mkdir(parents=True, exist_ok=True)
    for d in (settings.clients_dir, settings.static_dir, settings.guests_dir, settings.suspended_dir, settings.openvpn_dir / "db"):
        d.mkdir(parents=True, exist_ok=True)
    remember_pushed_routes()
    release_telegram()      # clients revoked before 5.8, or outside the UI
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
    to guests there as in the OpenVPN firewall, and its DNS servers answer the relay's lookups, also
    before the network settings were ever saved."""
    db.set_setting("pushed_routes", json.dumps(network.pushed_routes()))
    db.set_setting("pushed_dns", json.dumps(network.pushed_dns()))   # the relay asks these too
