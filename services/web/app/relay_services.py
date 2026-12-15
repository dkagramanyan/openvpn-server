"""Private relay diagnostics and verified CMS profile downloads."""
from __future__ import annotations

import json
import ssl
import subprocess

from pydantic import BaseModel, Field
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlencode
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from .pki import PkiError
from .settings import settings


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class SigningUnavailable(PkiError):
    pass


class SigningSettings(BaseModel):
    url: str = Field(default="", max_length=2048)
    token: str | None = Field(default=None, max_length=512, repr=False, json_schema_extra={"writeOnly": True})
    required: bool = True
    use_environment: bool = False


def signing_config(db=None):
    saved = json.loads(db.get_setting("relay_signing", "{}")) if db is not None else {}
    return {"url": saved.get("url", settings.relay_signer_url),
            "token": saved.get("token", settings.relay_signer_token),
            "required": saved.get("required", settings.relay_signing_required),
            "source": "ui" if saved else "environment"}


def validate_signer_url(url):
    try:
        parsed = urlsplit(url)
        valid_port = parsed.port != 0
    except ValueError:
        raise PkiError("Signing URL must be a valid HTTPS URL") from None
    # Plain HTTP only to a signer on this host (the profile-signer service listens on loopback).
    local = parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1", "localhost")
    if (not (parsed.scheme == "https" or local) or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment or not valid_port
            or parsed.path != "/internal/relay-sign" or any(c.isspace() for c in url) or "\\" in url):
        raise PkiError("Signing URL must be HTTPS, or http://127.0.0.1:<port> for the signer on this server, "
                       "and end in /internal/relay-sign")


def save_signing(db, body):
    if body.use_environment:
        db.execute("DELETE FROM settings WHERE key = ?", ("relay_signing",))
        return signing_status(db)
    current = signing_config(db)
    url = body.url.strip()
    if url: validate_signer_url(url)
    token = current["token"] if body.token is None else body.token.strip()
    if token and (not 32 <= len(token) <= 512 or any(ord(c) < 33 or ord(c) > 126 for c in token)):
        raise PkiError("Use the signer's shared token (32–512 printable characters)")
    db.set_setting("relay_signing", json.dumps({"url": url, "token": token, "required": body.required}))
    # Never return the token to the browser, including after saving it.
    return signing_status(db)


def signing_request(content=None, config=None):
    config = config or signing_config()
    validate_signer_url(config["url"])
    if not 32 <= len(config["token"]) <= 512 or any(ord(c) < 33 or ord(c) > 126 for c in config["token"]):
        raise PkiError("Configure the valid shared profile signing token on both hosts")
    req = Request(config["url"], data=content, headers={
        "Authorization": "Bearer " + config["token"],
        "Content-Type": "application/x-apple-aspen-config"})
    try:
        opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
        with opener.open(req, timeout=10) as response:
            body = response.read(256 * 1024 + 1)
            if len(body) > 256 * 1024:
                raise PkiError("Profile signer returned an oversized response")
            return body
    except HTTPError as exc:
        detail = {403: "check the shared token and allowed source IP", 404: "the signing address was not found",
                  422: "check the signer's certificate files", 503: "the signer is temporarily unavailable"}.get(exc.code, "check the signer service")
        raise PkiError("Cannot reach the profile signer: " + detail) from exc
    except (OSError, URLError) as exc:
        # Keep credentials, response bodies and exception URLs out of the UI.
        raise PkiError("Cannot reach the profile signer; check that it runs, its address and token") from exc


def sign_profile(content, hostname, db=None):
    config = signing_config(db)
    if not config["url"]:
        if config["required"]:
            raise SigningUnavailable("Signed relay downloads require setup in Relay → Profile signing. Configure the signer URL and its shared token.")
        return content
    try:
        signed = signing_request(content, config=config)
    except PkiError as exc:
        raise SigningUnavailable(str(exc)) from exc
    try:
        verified = subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                                   "-purpose", "any", "-verify_hostname", hostname, "-verify_retcode"],
                                  input=signed, capture_output=True, check=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise SigningUnavailable("Profile signature could not be verified; no unsigned profile was returned") from exc
    if verified != content:
        raise SigningUnavailable("Profile signer changed the profile contents")
    return signed


def signing_status(db=None):
    config = signing_config(db)
    base = {"configured": bool(config["url"]), "url": config["url"], "token_configured": bool(config["token"]),
            "required": config["required"], "source": config["source"]}
    if not config["url"]:
        return {**base, "ready": False, "message": "Set the signer URL and its shared token; signed downloads are blocked until setup is complete" if config["required"] else "Unsigned downloads explicitly allowed"}
    try:
        info = json.loads(signing_request(config=config))
        return {**base, "ready": bool(info["ready"]), "subject": info["subject"],
                "expires_at": info["expires_at"], "fingerprint": info["fingerprint"]}
    except (PkiError, ValueError, KeyError, TypeError) as exc:
        return {**base, "ready": False, "message": str(exc) if isinstance(exc, PkiError) else "Invalid signer status"}


STATUS_LIMIT = 8 * 1024 * 1024


def runtime_status(client=None, since=None):
    # Deliberately fixed to host loopback: never let an API parameter choose a URL.
    query = {key: value for key, value in (("client", client), ("since", since)) if value not in (None, "")}
    endpoint = "http://127.0.0.1:8446/status" + ("?" + urlencode(query) if query else "")
    try:
        with build_opener(ProxyHandler({})).open(endpoint, timeout=2) as response:
            content = response.read(STATUS_LIMIT + 1)
            if len(content) > STATUS_LIMIT: raise ValueError("Oversized relay status")
            return json.loads(content)
    except (OSError, ValueError, URLError):
        return {"ready": False, "message": "Relay backend is unreachable on this host", "events": [], "active": [], "clients": []}


def debug_wanted(db) -> bool:
    """The Relay page's "Complete log" switch (setting relay_debug)."""
    return db.get_setting("relay_debug") == "1"


def set_runtime_debug(on: bool) -> bool:
    """Turn the relay's complete log on or off now; False when the relay does not answer
    (then the status poller applies the switch once it is back)."""
    request = Request("http://127.0.0.1:8446/debug", data=json.dumps({"debug": bool(on)}).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
    try:
        with build_opener(ProxyHandler({})).open(request, timeout=2) as response:
            return json.loads(response.read(256)).get("debug") is bool(on)
    except (OSError, ValueError, URLError, AttributeError):
        return False


def runtime_log(after: int) -> dict:
    """The relay's log lines numbered above `after` that it still holds (1000 at most), oldest
    first: {"instance", "next", "lines": [{"seq", "ts", "line"}]}."""
    try:
        with build_opener(ProxyHandler({})).open(f"http://127.0.0.1:8446/log?after={int(after)}", timeout=2) as response:
            content = response.read(STATUS_LIMIT + 1)
            if len(content) > STATUS_LIMIT: raise ValueError("Oversized relay log")
            return json.loads(content)
    except (OSError, ValueError, URLError) as exc:
        raise PkiError(f"The relay is not reachable on this host: {getattr(exc, 'reason', exc)}") from None
