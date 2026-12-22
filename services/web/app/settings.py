"""Runtime configuration, taken from the environment and server.conf."""
from __future__ import annotations

import os
import json
import ipaddress
import re
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


class Settings:
    def __init__(self) -> None:
        self.openvpn_dir = Path(_env("OPENVPN_DIR", "/etc/openvpn"))
        self.easyrsa_dir = Path(_env("EASYRSA_DIR", "/usr/share/easy-rsa"))
        self.bin_dir = Path(_env("OVPN_BIN_DIR", "/opt/app/bin"))
        self.log_dir = Path(_env("OVPN_LOG_DIR", "/var/log/openvpn"))
        self.pki_dir = Path(_env("EASYRSA_PKI", str(self.openvpn_dir / "pki")))

        self.database_url = _env("OVPN_DATABASE_URL", "")
        self.database_schema = _env("OVPN_DATABASE_SCHEMA", "public")
        self.server_conf = self.openvpn_dir / "server.conf"
        # The checkout's Compose file and .env, mounted read only for the backup archives.
        self.host_dir = Path(_env("OVPN_HOST_DIR", "/opt/host"))
        self.network_file = self.openvpn_dir / "config/network/settings.conf"
        self.vars_template = self.openvpn_dir / "config" / "easy-rsa.vars"
        self.clients_dir = self.openvpn_dir / "clients"
        self.static_dir = self.openvpn_dir / "staticclients"
        self.guests_dir = self.openvpn_dir / "guests"
        self.suspended_dir = self.openvpn_dir / "suspended"
        self.oath_secrets = self.clients_dir / "oath.secrets"

        self.poll_interval = max(2.0, float(_env("OVPN_UI_POLL_INTERVAL", "5")))
        self.session_ttl = int(_env("OVPN_UI_SESSION_TTL", str(12 * 3600)))
        self.admin_username = _env("OPENVPN_ADMIN_USERNAME", "admin").strip() or "admin"
        self.admin_password = _env("OPENVPN_ADMIN_PASSWORD", "")
        # Public host for client profiles; protocols and default ports follow server.conf.
        self.public_host = _env("OVPN_PUBLIC_HOST", "").strip()
        self.secure_cookies = _env("OVPN_UI_SECURE_COOKIES", "auto").strip().lower()
        self.tfa_issuer = _env("OVPN_TFA_ISSUER", "OpenVPN").strip() or "OpenVPN"
        self._guest_sub = _env("GUEST_SUB", "").strip()
        self.relay_transport = _env("OVPN_RELAY_TRANSPORT", "http2").strip().lower()
        if self.relay_transport == "both":      # the relay's own older word for it
            self.relay_transport = "http2+http3"
        if self.relay_transport not in ("http2", "http3", "http2+http3"):
            raise ValueError("OVPN_RELAY_TRANSPORT must be http2, http3 or http2+http3")
        # New relay profiles make the phone ask the relay for every name, until the relay settings are saved once.
        self.relay_dns = _env("OVPN_RELAY_DNS", "").strip().lower() in ("1", "true")
        # The name in the relay's certificate, when relay-cert keeps it: Hysteria2 uses it too.
        self.relay_cert_domain = _env("RELAY_CERT_DOMAIN", "").strip().lower()
        # The profile signer of this server (docker-compose.yml, profile-signer).
        self.relay_signer_url = _env("OVPN_RELAY_SIGNER_URL", "http://127.0.0.1:8085/internal/relay-sign").strip()
        self.relay_signing_required = _env("OVPN_RELAY_REQUIRE_SIGNED", "true").lower() not in ("0", "false")
        self.relay_signer_token = _env("RELAY_PROFILE_SIGNING_TOKEN", "").strip()
        # Daily backup archives (PKI, profiles, configuration, database); keep 0 turns them off.
        self.backup_dir = Path(_env("OVPN_BACKUP_DIR", str(self.openvpn_dir / "backups")))
        self.backup_keep = max(0, int(_env("OVPN_BACKUP_KEEP", "14")))
        # An age public key ("age1..."): archives are encrypted to it and only the matching
        # private key, which is kept off this server, opens them.
        self.backup_recipient = _env("OVPN_BACKUP_RECIPIENT", "").strip()
        # Public base URL of the one-time profile links (a reverse proxy forwarding /p/ to the UI).
        self.profile_base_url = _env("OVPN_PROFILE_BASE_URL", "").strip().rstrip("/")
        # Token of the Telegram bot clients use to get their links and manage their devices (from @BotFather).
        self.telegram_token = _env("OVPN_TELEGRAM_BOT_TOKEN", "").strip()
        # Port of the 3x-ui panel (xui service, host network), reached at 127.0.0.1.
        self.xui_port = int(_env("XUI_PORT", "2053"))

    def read_network(self):
        try:
            lines = self.network_file.read_text().splitlines()
        except FileNotFoundError:
            return {}
        for line in lines:
            if line.startswith("NETWORK_JSON="):
                return json.loads(line.partition("=")[2])
        raise ValueError("Network settings are incomplete; save them again in Settings")

    @property
    def guest_sub(self):
        saved = self.read_network()
        if saved:
            return saved["guest_subnet"]
        if self._guest_sub:
            return self._guest_sub
        try:
            match = re.search(r"(?m)^\s*server\s+(\S+)\s+(\S+)", self.server_conf.read_text())
            net = ipaddress.IPv4Network(match[1] + "/" + match[2])
            return str(list(net.subnets(prefixlen_diff=1))[1])
        except (OSError, ValueError, TypeError):
            return "10.8.0.128/25"  # Generic bootstrap, replaced by UI settings.

    # -- management interface ---------------------------------------------
    def management_endpoint(self) -> tuple[str, int, Path | None]:
        """(host, port, password file) from server.conf, overridable by env."""
        host, port, pw_file = "127.0.0.1", 2080, None
        try:
            for line in self.server_conf.read_text().splitlines():
                m = re.match(r"^\s*management\s+(\S+)\s+(\d+)(?:\s+(\S+))?", line)
                if m:
                    host, port = m.group(1), int(m.group(2))
                    if m.group(3):
                        pw_file = Path(m.group(3))
                        if not pw_file.is_absolute():
                            pw_file = self.openvpn_dir / pw_file
                    break
        except OSError:
            pass
        host = _env("MGMT_HOST", host)
        port = int(_env("MGMT_PORT", str(port)))
        if host == "0.0.0.0":
            host = "127.0.0.1"
        return host, port, pw_file

    def status_file(self) -> tuple[Path | None, int]:
        """(path, refresh interval) of the "status" file in server.conf, or (None, 0)."""
        try:
            text = self.server_conf.read_text()
        except OSError:
            return None, 0
        m = re.search(r"^\s*status\s+(\S+)(?:\s+(\d+))?", text, re.M)
        if not m:
            return None, 0
        path = Path(m.group(1))
        if not path.is_absolute():
            path = self.openvpn_dir / path
        return path, int(m.group(2) or 60)     # OpenVPN's default refresh is 60 s

    def management_password(self) -> str | None:
        _, _, pw_file = self.management_endpoint()
        if pw_file and pw_file.exists():
            try:
                return pw_file.read_text().strip() or None
            except OSError:
                return None
        return None


settings = Settings()
