"""The Telegram Bot API client and the errors bot operations raise."""
from __future__ import annotations

import http.client
import json
import secrets
import urllib.error
import urllib.request


class ApiError(Exception):
    def __init__(self, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.retry_after = retry_after      # seconds, from a 429 "Too Many Requests"


class Refused(Exception):
    """An admin action the server refused; the message is shown to the admin as it is."""


class AddRefused(Exception):
    """/add could not create the client. reason: a key of ADD_REFUSED; other: the client that has the username."""
    def __init__(self, reason: str, other: str = ""):
        super().__init__(reason)
        self.reason, self.other = reason, other


class Api:
    """The Bot API over HTTPS. The token is part of the URL: never log a URL or a request."""
    bot_id: int | None = None       # from getMe, once the poller starts with this token

    def __init__(self, token: str, base: str = "https://api.telegram.org"):
        self._url = f"{base.rstrip('/')}/bot{token}/"

    def call(self, method: str, http_timeout: float = 15, files: dict | None = None, **params):
        """files: {field: (filename, bytes)}, sent as a form upload (a photo); the rest as JSON."""
        # http_timeout, not timeout: "timeout" is a parameter of getUpdates itself (the long poll).
        if files:
            boundary = secrets.token_hex(16)
            parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'.encode()
                     + (value if isinstance(value, str) else json.dumps(value)).encode() + b"\r\n" for key, value in params.items()]
            parts += [f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"; filename="{filename}"\r\n'
                      "Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n"
                      for key, (filename, data) in files.items()]
            body, kind = b"".join(parts) + f"--{boundary}--\r\n".encode(), f"multipart/form-data; boundary={boundary}"
        else:
            body, kind = json.dumps(params).encode(), "application/json"
        request = urllib.request.Request(self._url + method, data=body, headers={"Content-Type": kind})
        try:
            with urllib.request.urlopen(request, timeout=http_timeout) as response:
                body = json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                body = json.load(exc)
            except ValueError:
                raise ApiError(f"{method}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
            raise ApiError(f"{method}: {getattr(exc, 'reason', exc)}") from None
        if not body.get("ok"):
            raise ApiError(f"{method}: {body.get('description', 'error')}", (body.get("parameters") or {}).get("retry_after"))
        return body["result"]
