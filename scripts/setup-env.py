#!/usr/bin/env python3
"""Prepare a checkout: the data/ folder Compose mounts, and missing local secrets (PostgreSQL, the
profile signer's token).
Existing settings are never replaced."""
from pathlib import Path
import os
import re
import secrets
import tempfile

root = Path(__file__).resolve().parents[1]
data = root / "data"
# The folders docker-compose.yml mounts (it never creates them).
for name in ("log", "pki", "guests", "suspended", "xui", "config/network", "config/acme", "relay-tls"):
    (data / name).mkdir(parents=True, exist_ok=True)
for name in ("server.conf", "config/client.conf"):
    runtime = data / name
    if not runtime.exists():
        source = root / "services/openvpn/defaults" / runtime.name
        runtime.parent.mkdir(parents=True, exist_ok=True)
        with runtime.open("x") as stream:
            stream.write(source.read_text())
        runtime.chmod(0o600)
path = root / ".env"
previous = path.read_text() if path.exists() else ""
text = previous
for key in ("POSTGRES_PASSWORD", "OPENVPN_DB_PASSWORD", "RELAY_POLICY_DB_PASSWORD", "RELAY_PROFILE_SIGNING_TOKEN"):
    match = re.search(r"(?m)^\s*" + key + r"\s*=([^\n]*)$", text)
    if match and match.group(1).strip() not in ("", "''", '\"\"'):
        continue
    line = key + "='" + secrets.token_urlsafe(32) + "'"
    if match: text = text[:match.start()] + line + text[match.end():]
    else: text += ("\n" if text and not text.endswith("\n") else "") + line + "\n"
fd, name = tempfile.mkstemp(prefix=".env-", dir=root)
try:
    with os.fdopen(fd, "w") as stream: stream.write(text)
    Path(name).replace(path)
finally:
    Path(name).unlink(missing_ok=True)
print("Secrets prepared in .env; values were not printed.")
