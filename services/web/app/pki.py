"""PKI and configuration operations, delegated to easy-rsa and the scripts in services/openvpn/bin/ (/opt/app/bin in the images)."""
from __future__ import annotations

import base64
import functools
import hashlib
import io
import ipaddress
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import segno

from .settings import settings

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}\Z")       # \Z: "$" would accept a trailing newline
IP_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$")
HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]{1,253}$")
RESERVED = {"server", "ca"}
REVOKE_REASONS = {"unspecified", "keyCompromise", "CACompromise", "affiliationChanged", "superseded",
                  "cessationOfOperation", "certificateHold"}

TFA_LINES = ("auth-user-pass-verify /opt/app/bin/oath.sh via-file", "auth-gen-token 43200")

# One at a time for everything that changes the PKI, the profiles or a configuration file: two
# easy-rsa runs at once corrupt its index, and the scripts write through fixed temporary names.
lock = threading.RLock()


def _locked(fn):
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with lock:
            return fn(*args, **kwargs)
    return wrapper


class PkiError(Exception):
    pass


def validate_name(name: str) -> str:
    if not NAME_RE.match(name or ""):
        raise PkiError("Invalid client name: use 1-64 characters from letters, digits, _ . @ -")
    if name.lower() in RESERVED:
        raise PkiError(f"'{name}' is a reserved name")
    return name


# -- process helpers -----------------------------------------------------------
def _env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "HOME": "/tmp",
        "OPENVPN_DIR": str(settings.openvpn_dir),
        "EASYRSA_DIR": str(settings.easyrsa_dir),
        "EASYRSA_PKI": str(settings.pki_dir),
        "EASYRSA_BATCH": "1",
    }
    if extra:
        env.update({k: v for k, v in extra.items() if v})
    return env


def _run(cmd: list[str], extra_env: dict[str, str] | None = None, timeout: int = 180) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=_env(extra_env), timeout=timeout,
                              cwd=str(settings.openvpn_dir))
    except subprocess.TimeoutExpired as exc:
        raise PkiError(f"{Path(cmd[0]).name} timed out") from exc
    except OSError as exc:
        raise PkiError(f"cannot run {cmd[0]}: {exc}") from exc
    if proc.returncode != 0:
        msg = (proc.stderr.strip() or proc.stdout.strip()).splitlines()
        raise PkiError(" ".join(msg[-3:]) if msg else f"{Path(cmd[0]).name} failed ({proc.returncode})")
    return proc.stdout


def script(name: str, *args: str, extra_env: dict[str, str] | None = None) -> str:
    with lock:
        return _run([str(settings.bin_dir / name), *args], extra_env)


def easyrsa(*args: str) -> str:
    with lock:
        return _run([str(settings.easyrsa_dir / "easyrsa"), *args])


def openssl(*args: str) -> str:
    return _run(["openssl", *args], timeout=30)


# -- parsing helpers -----------------------------------------------------------
def parse_asn1_time(value: str) -> int | None:
    value = value.strip()
    for fmt in ("%y%m%d%H%M%SZ", "%Y%m%d%H%M%SZ"):
        try:
            return int(datetime.strptime(value, fmt).replace(tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
    return None


def parse_openssl_time(value: str) -> int | None:
    try:
        return int(datetime.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z")
                   .replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None


def _cn_from_dn(dn: str) -> str:
    m = re.search(r"(?:^|[/,])CN=([^/,]+)", dn)
    return m.group(1).strip() if m else ""


def parse_index(text: str) -> dict[str, dict[str, Any]]:
    """pki/index.txt -> {serial: entry}. Tolerates the extra fields older tooling appended to the DN."""
    entries: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 6 or parts[0] not in ("V", "R", "E"):
            continue
        status, expiry, revocation, serial, _fname, dn = parts[:6]
        revoked_at, reason = None, None
        if revocation:
            date_part, _, reason = revocation.partition(",")
            revoked_at = parse_asn1_time(date_part)
            reason = reason or None
        entries[serial.upper()] = {
            "status": status,
            "expires": parse_asn1_time(expiry),
            "revoked_at": revoked_at,
            "reason": reason,
            "serial": serial.upper(),
            "cn": _cn_from_dn(dn),
        }
    return entries


def read_index() -> dict[str, dict[str, Any]]:
    path = settings.pki_dir / "index.txt"
    try:
        return parse_index(path.read_text())
    except OSError:
        return {}


_cert_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def cert_info(path: Path) -> dict[str, Any] | None:
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    cached = _cert_cache.get(str(path))
    if cached and cached[0] == mtime:
        return dict(cached[1])
    try:
        out = openssl("x509", "-in", str(path), "-noout", "-serial", "-startdate", "-enddate",
                      "-subject", "-nameopt", "RFC2253", "-fingerprint", "-sha256")
    except PkiError:
        return None
    info: dict[str, Any] = {"serial": "", "not_before": None, "not_after": None, "cn": "", "fingerprint": ""}
    for line in out.splitlines():
        key, _, val = line.partition("=")
        key = key.strip().lower()
        if key == "serial":
            info["serial"] = val.strip().upper()
        elif key == "notbefore":
            info["not_before"] = parse_openssl_time(val)
        elif key == "notafter":
            info["not_after"] = parse_openssl_time(val)
        elif key == "subject":
            info["cn"] = _cn_from_dn(val)
        elif "fingerprint" in key:
            info["fingerprint"] = val.strip()
    _cert_cache[str(path)] = (mtime, dict(info))
    return info


# -- static IPs / 2FA state ----------------------------------------------------
def static_ips() -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        for f in settings.static_dir.iterdir():
            if not f.is_file() or f.name.startswith("."):
                continue
            try:
                for line in f.read_text().splitlines():
                    m = re.match(r"^\s*ifconfig-push\s+(\S+)", line)
                    if m:
                        result[f.name] = m.group(1)
                        break
            except OSError:
                continue
    except OSError:
        pass
    return result


def vpn_subnet() -> tuple[ipaddress.IPv4Network, tuple[int, int]] | None:
    """The "server" network from server.conf and its dynamic pool (first, last address as ints)."""
    text = read_config("server")
    m = re.search(r"^\s*server\s+([\d.]+)\s+([\d.]+)(\s+nopool)?", text, re.M)
    if not m:
        return None
    try:
        net = ipaddress.IPv4Network(f"{m.group(1)}/{m.group(2)}", strict=False)
        pool = (int(net.network_address) + 2, int(net.broadcast_address) - 1)
        if m.group(3):
            p = re.search(r"^\s*ifconfig-pool\s+([\d.]+)\s+([\d.]+)", text, re.M)
            pool = (int(ipaddress.IPv4Address(p.group(1))), int(ipaddress.IPv4Address(p.group(2)))) if p else (0, -1)
    except ValueError:      # a mistyped address or mask in server.conf
        return None
    return net, pool


def static_ip_problem(name: str, ip: str) -> str | None:
    """Why OpenVPN could not hand out <ip> to <name> as a static address, or None."""
    try:
        addr = ipaddress.IPv4Address(ip)        # stricter than IP_RE: no "10.8.0.07"
    except ValueError:
        return "Invalid IPv4 address"
    subnet = vpn_subnet()
    if subnet:
        net, (first, last) = subnet
        # With "topology subnet" OpenVPN only accepts addresses inside the server network.
        if addr not in net or addr in (net.network_address, net.network_address + 1, net.broadcast_address):
            return f"{ip} is not a client address in the VPN subnet {net}"
        if first <= int(addr) <= last:
            return (f"{ip} is in the dynamic pool {ipaddress.IPv4Address(first)}-{ipaddress.IPv4Address(last)}; "
                    "use a free address outside it")
    if in_guest_range(ip):
        return f"{ip} is in the guest range {settings.guest_sub}, where guests get their addresses"
    other = next((n for n, a in static_ips().items() if a == ip and n != name), None)
    return f"{ip} is already assigned to {other}" if other else None


def in_guest_range(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(settings.guest_sub, strict=False)
    except ValueError:
        return False


# -- guests ------------------------------------------------------------------------
# A guest is a file guests/<name>. bin/client-access.sh gives each of its devices
# a free address from the guest range, which the firewall limits to internet + DNS.
def guests() -> set[str]:
    try:
        return {f.name for f in settings.guests_dir.iterdir() if f.is_file() and NAME_RE.match(f.name)}
    except OSError:
        return set()


@_locked
def set_guest(name: str, guest: bool) -> None:
    validate_name(name)
    marker = settings.guests_dir / name
    if guest:
        (settings.static_dir / name).unlink(missing_ok=True)    # guests get addresses per device
        settings.guests_dir.mkdir(parents=True, exist_ok=True)
        marker.touch()
        marker.chmod(0o644)
    else:
        marker.unlink(missing_ok=True)


# -- suspended clients (2.16) ---------------------------------------------------------
# A suspended client is a file suspended/<name>. OpenVPN (bin/client-access.sh) and the relay refuse
# it and its Xray keys are switched off; its certificate, profiles and keys stay for its return.
def suspended() -> set[str]:
    try:
        return {f.name for f in settings.suspended_dir.iterdir() if f.is_file() and NAME_RE.match(f.name)}
    except OSError:
        return set()


def is_suspended(name: str) -> bool:
    return bool(NAME_RE.match(name)) and (settings.suspended_dir / name).is_file()


@_locked
def set_suspended(name: str, value: bool) -> None:
    validate_name(name)
    marker = settings.suspended_dir / name
    if value:
        settings.suspended_dir.mkdir(parents=True, exist_ok=True)
        settings.suspended_dir.chmod(0o755)        # read by the unprivileged OpenVPN user
        marker.touch()
        marker.chmod(0o644)
    else:
        marker.unlink(missing_ok=True)


def migrate_guest_static_ips() -> list[str]:
    """Up to 1.3, a guest was a static IP in the guest range. Turn those into guest markers."""
    moved = [n for n, ip in static_ips().items() if in_guest_range(ip) and NAME_RE.match(n)]
    for name in moved:
        set_guest(name, True)
    return moved


@_locked
def set_static_ip(name: str, ip: str | None) -> None:
    validate_name(name)
    if ip and name in guests():
        raise PkiError("Guests get an address from the guest range for each device; make the client "
                       "a full-access one to give it a static IP")
    path = settings.static_dir / name
    if not ip:
        path.unlink(missing_ok=True)
        return
    if problem := static_ip_problem(name, ip):
        raise PkiError(problem)
    subnet = vpn_subnet()
    mask = str(subnet[0].netmask) if subnet else "255.255.255.0"
    settings.static_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(f"ifconfig-push {ip} {mask}\n")
    path.chmod(0o644)


def tfa_secrets() -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        for line in settings.oath_secrets.read_text().splitlines():
            name, sep, secret = line.strip().partition(":")
            if sep and name and secret:
                result[name] = secret
    except OSError:
        pass
    return result


def tfa_uri(name: str) -> str | None:
    secret = tfa_secrets().get(name)
    if not secret:
        return None
    try:
        b32 = base64.b32encode(bytes.fromhex(secret)).decode().rstrip("=")
    except ValueError:
        return None
    issuer = settings.tfa_issuer.replace(" ", "%20")
    return f"otpauth://totp/{issuer}:{name}?secret={b32}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"


def qr_svg(uri: str, inline: bool = False) -> str:
    """An SVG file, or with inline=True an <svg> element for an HTML page that scales with CSS."""
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=5, dark="#0b0b0b", light=None, xmldecl=not inline,
                                    svgns=True, omitsize=inline)
    return buf.getvalue().decode()


def enable_tfa(name: str) -> str:
    validate_name(name)
    out = script("oath-sec-gen.sh", name, settings.tfa_issuer)
    uri = out.strip().splitlines()[0] if out.strip() else ""
    if (settings.pki_dir / "issued" / f"{name}.crt").exists():
        script("mkovpn.sh", name)
    return uri


def disable_tfa(name: str) -> None:
    validate_name(name)
    script("oath-sec-rm.sh", name)
    if (settings.pki_dir / "issued" / f"{name}.crt").exists():
        script("mkovpn.sh", name)


# -- client listing --------------------------------------------------------------
def list_clients(hidden_serials: set[str]) -> dict[str, dict[str, Any]]:
    """Every client known to the PKI, keyed by name, with certificate state."""
    now = int(time.time())
    index = read_index()
    clients: dict[str, dict[str, Any]] = {}
    issued_dir = settings.pki_dir / "issued"
    renewed_dir = settings.pki_dir / "renewed" / "issued"
    revoked_dir = settings.pki_dir / "revoked" / "certs_by_serial"

    def cert_state(info: dict[str, Any]) -> dict[str, Any]:
        entry = index.get(info["serial"], {})
        status = entry.get("status", "V")
        expires = info.get("not_after") or entry.get("expires")
        if status == "R":
            state = "revoked"
        elif expires is not None and expires <= now:
            state = "expired"
        else:
            state = "valid"
        return {
            "serial": info["serial"], "cn": info["cn"], "state": state,
            "not_before": info.get("not_before"), "not_after": expires,
            "revoked_at": entry.get("revoked_at"), "reason": entry.get("reason"),
            "fingerprint": info.get("fingerprint", ""),
        }

    try:
        issued = sorted(issued_dir.glob("*.crt"))
    except OSError:
        issued = []
    for path in issued:
        name = path.stem
        if name in RESERVED:
            continue
        info = cert_info(path)
        if not info:
            continue
        cert = cert_state(info)
        previous = None
        prev_path = renewed_dir / f"{name}.crt"
        if prev_path.exists():
            prev_info = cert_info(prev_path)
            if prev_info:
                previous = cert_state(prev_info)
        clients[name] = {"name": name, "cert": cert, "previous": previous, "history": []}

    try:
        revoked = sorted(revoked_dir.glob("*.crt"))
    except OSError:
        revoked = []
    for path in revoked:
        info = cert_info(path)
        if not info or info["serial"] in hidden_serials:
            continue
        name = info["cn"] or info["serial"]
        cert = cert_state(info)
        if name in clients:
            clients[name]["history"].append(cert)
        else:
            clients[name] = {"name": name, "cert": cert, "previous": None, "history": []}
    for c in clients.values():
        c["history"].sort(key=lambda x: x.get("not_before") or 0, reverse=True)
    return clients


def identity_start(name: str) -> int | None:
    """When the current client <name> began: the earliest certificate with the same public key.
    A renewal keeps the key, so it continues the client; a certificate created again under the
    same name has a new key and starts a new one."""
    def pubkey(path: Path) -> str:
        try:
            return hashlib.sha256(openssl("x509", "-in", str(path), "-noout", "-pubkey").encode()).hexdigest()
        except PkiError:
            return ""
    current = settings.pki_dir / "issued" / f"{name}.crt"
    info = cert_info(current)
    if not info or not info.get("not_before"):
        return None
    key, start = pubkey(current), info["not_before"]
    others = [settings.pki_dir / "renewed" / "issued" / f"{name}.crt"]
    try:
        others += list((settings.pki_dir / "revoked" / "certs_by_serial").glob("*.crt"))
    except OSError:
        pass
    for path in others:
        other = cert_info(path)
        if other and other["cn"] == name and other.get("not_before") and pubkey(path) == key:
            start = min(start, other["not_before"])
    return start


# -- client operations -------------------------------------------------------------
def create_client(name: str, days: int | None = None, passphrase: str | None = None,
                  static_ip: str | None = None) -> None:
    validate_name(name)
    if days is not None and not (1 <= days <= 3650):
        raise PkiError("Validity must be between 1 and 3650 days")
    if static_ip and (problem := static_ip_problem(name, static_ip)):
        raise PkiError(problem)
    if passphrase and len(passphrase) < 4:
        raise PkiError("Passphrase must be at least 4 characters")
    args = [name] + ([static_ip] if static_ip else [])
    script("genclient.sh", *args, extra_env={
        "OVPN_CERT_DAYS": str(days) if days else "",
        "OVPN_KEY_PASSPHRASE": passphrase or "",
    })


def revoke_client(name: str, reason: str | None = None) -> None:
    validate_name(name)
    if reason and reason not in REVOKE_REASONS:
        raise PkiError("Invalid revocation reason")
    script("revoke.sh", name, *([reason] if reason else []))


def revoke_previous(name: str) -> None:
    validate_name(name)
    script("revoke.sh", "--renewed", name)


def renew_client(name: str, days: int | None = None) -> None:
    validate_name(name)
    if days is not None and not (1 <= days <= 3650):
        raise PkiError("Validity must be between 1 and 3650 days")
    script("renew.sh", name, extra_env={"OVPN_CERT_DAYS": str(days) if days else ""})


def remove_client(name: str) -> None:
    validate_name(name)
    script("rmcert.sh", name)


def build_profile(name: str) -> str:
    validate_name(name)
    out = script("mkovpn.sh", name).strip()
    path = Path(out.splitlines()[-1]) if out else settings.clients_dir / f"{name}.ovpn"
    return path.read_text()


# -- configuration files ---------------------------------------------------------
CONFIG_FILES = {"server": "server.conf", "client": "config/client.conf", "vars": "pki/vars"}


def config_path(which: str) -> Path:
    if which not in CONFIG_FILES:
        raise PkiError("Unknown configuration file")
    path = settings.openvpn_dir / CONFIG_FILES[which]
    if which == "vars" and not path.exists():
        path = settings.vars_template
    return path


def read_config(which: str) -> str:
    try:
        return config_path(which).read_text()
    except OSError:
        return ""


# OpenVPN runs as root on the server and often on the clients, so a configuration line that
# names a program to run, code to load or a file to write hands that power to whoever can edit
# the file. The editor keeps such lines as they are and refuses new or changed ones.
PRIVILEGED = frozenset((
    # programs OpenVPN runs (every option of the class OPT_P_SCRIPT in options.c), and plugins
    "up", "down", "ipchange", "route-up", "route-pre-down", "tls-verify", "auth-user-pass-verify",
    "client-connect", "client-disconnect", "client-crresponse", "learn-address", "dns-updown",
    "tls-crypt-v2-verify", "tls-export-cert", "plugin",
    # code OpenSSL loads, and the "ip" program
    "engine", "providers", "pkcs11-providers", "iproute",
    # what scripts may do and see, other files of options, where OpenVPN runs
    "script-security", "setenv", "setenv-safe", "config", "cd", "chroot", "daemon",
    # files OpenVPN writes
    "log", "log-append", "status", "writepid", "ifconfig-pool-persist", "replay-persist", "tmp-dir",
    "management-client-user", "management-client-group",
))
MAX_LINE = 255          # OpenVPN reads longer lines in pieces, the rest as a line of its own
_C_SPACE = " \t\n\v\f\r"
# The variables of easy-rsa that describe certificates; others name programs and directories.
_VARS_LINE = re.compile(
    r"set_var[ \t]+EASYRSA_(DN|REQ_(COUNTRY|PROVINCE|CITY|ORG|EMAIL|OU|CN|SERIAL)|ALGO|CURVE|KEY_SIZE|DIGEST|"
    r"CA_EXPIRE|CERT_EXPIRE|CRL_DAYS|CERT_RENEW|PRE_EXPIRY_WINDOW|RAND_SN|NS_SUPPORT|NS_COMMENT)"
    r'[ \t]+("[^"$`\\]*"|[A-Za-z0-9_.,@:/+-]+)([ \t]+#.*)?')


def option_name(line: str) -> str:
    """The option a configuration line sets, read the way OpenVPN reads it (parse_line() in
    options_parse.c): quotes and backslashes resolved, a leading "--" and the <> of an inline
    block dropped. "" for a blank or comment line."""
    name, state, backslash = [], "start", False
    for ch in line + "\0":
        space = ch == "\0" or ch in _C_SPACE
        if ch == "\\" and not backslash and state != "single":
            backslash = True
            continue
        if state == "start":
            if not space:
                if ch in ";#":
                    break
                if ch == '"' and not backslash:
                    state = "double"
                elif ch == "'" and not backslash:
                    state = "single"
                else:
                    name.append(ch)
                    state = "plain"
        elif (state == "plain" and space and not backslash) or (state == "double" and ch == '"' and not backslash) \
                or (state == "single" and ch == "'"):
            break               # the first parameter is complete
        elif ch != "\0":
            name.append(ch)
        backslash = False
    word = "".join(name)
    if len(word) >= 3 and word.startswith("--"):
        word = word[2:]
    return word[1:-1] if word.startswith("<") and word.endswith(">") else word


def check_edit(which: str, content: str) -> None:
    """Refuse what an edit made in the web UI may not add to a configuration file."""
    content = content.replace("\r\n", "\n")
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f]", content):
        raise PkiError("The file contains control characters")
    # A line that is in force today stays; so do the two lines of the 2FA switch.
    known = {l.strip(_C_SPACE) for l in read_config(which).split("\n")} | set(TFA_LINES)
    # Lines as OpenVPN and the shell see them: ended by "\n" only, after a byte order mark.
    for n, raw in enumerate(content.removeprefix("﻿").split("\n"), 1):
        line = raw.strip(_C_SPACE)
        if line in known:
            continue
        if which == "vars":     # easy-rsa runs this file as a shell script
            if line and not line.startswith("#") and not _VARS_LINE.fullmatch(line):
                raise PkiError(f"Line {n}: only comments and 'set_var EASYRSA_... value' lines for the certificate "
                               "fields, key type and lifetimes can be added here")
        elif len(raw.encode()) > MAX_LINE:
            raise PkiError(f"Line {n} is longer than {MAX_LINE} bytes, which OpenVPN does not read as one line")
        elif option_name(raw) in PRIVILEGED:
            raise PkiError(f"Line {n}: '{option_name(raw)}' runs a program or redirects a file. Such a line cannot "
                           f"be added or changed here - edit {CONFIG_FILES[which]} on the server instead.")


def write_config(which: str, content: str) -> None:
    path = config_path(which)
    if len(content) > 200_000:
        raise PkiError("Configuration file too large")
    content = content.replace("\r\n", "\n")
    if not content.endswith("\n"):
        content += "\n"
    if which == "server":
        if not re.search(r"^\s*management\s+", content, re.M):
            raise PkiError("server.conf must keep the 'management' line - the UI needs it")
    try:
        with lock:
            if path.exists():
                backup = path.with_name(path.name + ".bak")
                backup.write_text(path.read_text())
            # Write in place so bind mounts keep pointing at the same inode.
            with open(path, "w") as fh:
                fh.write(content)
    except OSError as exc:
        raise PkiError(f"cannot write {path.name}: {exc}") from exc


def get_remote() -> dict[str, Any]:
    """The address in client profiles: {"host", "remotes": [{"port", "proto"}, ...]}."""
    text = read_config("client")
    m = re.search(r"^\s*proto\s+(udp|tcp)", text, re.M)
    default = m.group(1) if m else "udp"
    found = re.findall(r"^\s*remote\s+(\S+)\s+(\d+)(?:\s+(udp|tcp)\S*)?", text, re.M)
    return {"host": found[0][0] if found else "",
            "remotes": [{"port": port, "proto": proto or default} for _, port, proto in found]}


def server_listen() -> list[dict[str, str]]:
    """The sockets OpenVPN listens on, from server.conf: the "local" lines, else "port"/"proto"."""
    text = read_config("server")
    m = re.search(r"^\s*proto\s+(udp|tcp)", text, re.M)
    proto = m.group(1) if m else "udp"                 # OpenVPN's own defaults
    m = re.search(r"^\s*port\s+(\d+)", text, re.M)
    port = m.group(1) if m else "1194"
    local = re.findall(r"^\s*local\s+\S+(?:\s+(\d+))?(?:\s+(udp|tcp)\S*)?", text, re.M)
    return [{"port": p or port, "proto": pr or proto} for p, pr in local] or [{"port": port, "proto": proto}]


def validate_remote(host: str, ports: dict[str, int | str] | None = None) -> list[str]:
    """Validate the public endpoint without changing files or client profiles."""
    host = host.strip()
    if not HOST_RE.match(host):
        raise PkiError("Invalid host name or IP address")
    current = {r["proto"]: r["port"] for r in get_remote()["remotes"]}
    remotes = []
    for sock in sorted(server_listen(), key=lambda l: l["proto"] != "udp"):
        port = str((ports or {}).get(sock["proto"], current.get(sock["proto"]) or sock["port"]))
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise PkiError(f"Invalid {sock['proto'].upper()} port")
        remotes.append(f"remote {host} {port} {sock['proto']}")
    return remotes


@_locked
def set_remote(host: str, ports: dict[str, int | str] | None = None) -> None:
    """Update public profile endpoints; protocols always follow server.conf."""
    remotes = validate_remote(host, ports)
    lines = [l for l in read_config("client").splitlines() if not re.match(r"^\s*(remote|proto)\s+", l)]
    at = next((i + 1 for i, l in enumerate(lines) if l.strip() == "client"), 0)   # keep "client" first
    write_config("client", "\n".join(lines[:at] + remotes + lines[at:]) + "\n")
    regenerate_profiles()


def sync_remotes() -> bool:
    """Give the profiles one remote per listening protocol after server.conf changed. True when it did."""
    remote = get_remote()
    if not remote["host"] or sorted(r["proto"] for r in remote["remotes"]) == sorted(l["proto"] for l in server_listen()):
        return False
    set_remote(remote["host"])
    return True


def regenerate_profiles() -> list[str]:
    failed: list[str] = []
    try:
        names = [p.stem for p in (settings.pki_dir / "issued").glob("*.crt") if p.stem not in RESERVED]
    except OSError:
        return failed
    for name in names:
        try:
            script("mkovpn.sh", name)
        except PkiError:
            failed.append(name)
    return failed


def control_channel() -> str:
    """How server.conf protects the control channel: tls-crypt-v2, tls-crypt or tls-auth."""
    m = re.search(r"^\s*(tls-crypt-v2|tls-crypt|tls-auth)\s", read_config("server"), re.M)
    return m.group(1) if m else "none"


@_locked
def set_control_channel(per_client: bool) -> None:
    """Switch between one shared tls-crypt key and a tls-crypt-v2 key per client. Every profile
    changes, so clients need their profile again, and OpenVPN a restart."""
    key = settings.pki_dir / "tc2-server.key"
    if per_client and not key.exists():
        _run(["openvpn", "--genkey", "tls-crypt-v2-server", str(key)])
    line = "tls-crypt-v2 pki/tc2-server.key" if per_client else "tls-crypt pki/ta.key"
    text = re.sub(r"(?m)^\s*(tls-crypt-v2|tls-crypt|tls-auth)\s.*$", line, read_config("server"), count=1)
    write_config("server", text)
    regenerate_profiles()


def tfa_enforced() -> bool:
    return bool(re.search(r"^\s*auth-user-pass-verify\s+", read_config("server"), re.M))


@_locked
def set_tfa_enforced(enabled: bool) -> None:
    text = read_config("server")
    lines = [l for l in text.splitlines()
             if not re.match(r"^\s*#?\s*(auth-user-pass-verify|auth-gen-token)\s+", l)]
    if enabled:
        lines += list(TFA_LINES)
    else:
        lines += ["#" + l for l in TFA_LINES]
    write_config("server", "\n".join(lines) + "\n")


# -- PKI status ------------------------------------------------------------------
def crl_info() -> dict[str, Any]:
    path = settings.pki_dir / "crl.pem"
    info: dict[str, Any] = {"exists": path.exists(), "last_update": None, "next_update": None, "revoked": 0}
    if not info["exists"]:
        return info
    try:
        out = openssl("crl", "-in", str(path), "-noout", "-lastupdate", "-nextupdate")
        for line in out.splitlines():
            key, _, val = line.partition("=")
            if key == "lastUpdate":
                info["last_update"] = parse_openssl_time(val)
            elif key == "nextUpdate":
                info["next_update"] = parse_openssl_time(val)
    except PkiError:
        pass
    info["revoked"] = sum(1 for e in read_index().values() if e["status"] == "R")
    return info


def gen_crl() -> None:
    easyrsa("gen-crl")
    try:
        (settings.pki_dir / "crl.pem").chmod(0o644)
    except OSError:
        pass


def ensure_crl_fresh(min_days: int = 30) -> bool:
    info = crl_info()
    if info["exists"] and info["next_update"] and info["next_update"] - time.time() > min_days * 86400:
        return False
    gen_crl()
    return True


def pki_status() -> dict[str, Any]:
    ca = cert_info(settings.pki_dir / "ca.crt")
    server = cert_info(settings.pki_dir / "issued" / "server.crt")
    vars_text = read_config("vars")
    algo = re.search(r'EASYRSA_ALGO\s+"?(\w+)"?', vars_text)
    curve = re.search(r'EASYRSA_CURVE\s+"?([\w-]+)"?', vars_text)
    keysize = re.search(r'EASYRSA_KEY_SIZE\s+"?(\d+)"?', vars_text)
    return {
        "ca": ca,
        "server": server,
        "crl": crl_info(),
        "tls_key": (settings.pki_dir / "ta.key").exists(),
        "algo": (algo.group(1) if algo else "rsa"),
        "curve": curve.group(1) if curve else None,
        "key_size": int(keysize.group(1)) if keysize else None,
        "cert_days": int(m.group(1)) if (m := re.search(r"EASYRSA_CERT_EXPIRE\s+(\d+)", vars_text)) else 825,
    }


def tail_file(path: Path, lines: int = 200, max_bytes: int = 512 * 1024) -> str:
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        return ""
    return "\n".join(data.splitlines()[-lines:])
