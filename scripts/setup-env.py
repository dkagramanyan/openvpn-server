#!/usr/bin/env python3
"""Prepare a checkout: the data/ folder Compose mounts, and missing local PostgreSQL secrets.
Existing settings are never replaced."""
from pathlib import Path
import os
import re
import secrets
import tempfile

root = Path(__file__).resolve().parents[1]
data = root / "data"
# Before 4.0 the runtime state was in the checkout root. A new empty data/ next to it would start
# a second server with a new CA, so the old state has to be moved first.
OLD_STATE = ("pki", "server.conf", "clients", "config/network", "xui")
if not data.exists() and any((root / name).exists() for name in OLD_STATE):
    raise SystemExit("The server's state is still in the checkout root (3.x layout). Stop the stack and run "
                     "scripts/move-to-data.py first, see README, Upgrading to 4.0.")
# The folders docker-compose.yml mounts (it never creates them).
for name in ("log", "pki", "guests", "suspended", "xui", "config/network", "config/acme", "relay-tls"):
    (data / name).mkdir(parents=True, exist_ok=True)
for name in ("server.conf", "config/client.conf"):
    runtime = data / name
    if not runtime.exists():
        saved = data / "config/network" / runtime.name
        source = saved if saved.is_file() else root / "services/openvpn/defaults" / runtime.name
        runtime.parent.mkdir(parents=True, exist_ok=True)
        with runtime.open("x") as stream:
            stream.write(source.read_text())
        runtime.chmod(0o600)
path = root / ".env"
previous = path.read_text() if path.exists() else ""
text = previous
for key in ("POSTGRES_PASSWORD", "OPENVPN_DB_PASSWORD", "RELAY_POLICY_DB_PASSWORD"):
    match = re.search(r"(?m)^\s*" + key + r"\s*=([^\n]*)$", text)
    if match and match.group(1).strip() not in ("", "''", '\"\"'):
        continue
    line = key + "='" + secrets.token_urlsafe(32) + "'"
    if match: text = text[:match.start()] + line + text[match.end():]
    else: text += ("\n" if text and not text.endswith("\n") else "") + line + "\n"
# Migrate the former default auth URL to the independent evaluator.
text = re.sub(r"(?m)^APPLE_RELAY_AUTH_URL=['\"]?http://127\.0\.0\.1:8080/api/relay/authorize['\"]?\s*$",
              "APPLE_RELAY_AUTH_URL=http://127.0.0.1:8447/api/relay/authorize", text)
fd, name = tempfile.mkstemp(prefix=".env-", dir=root)
try:
    with os.fdopen(fd, "w") as stream: stream.write(text)
    Path(name).replace(path)
finally:
    Path(name).unlink(missing_ok=True)
print("PostgreSQL credentials prepared in .env; values were not printed.")
