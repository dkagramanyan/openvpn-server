"""Admin API: the stored log lines of OpenVPN, its 2FA check, the relay and 3x-ui (5.6)."""
from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from ..core import db
from ..web import Authed

router = APIRouter()

SOURCES = ("openvpn", "oath", "relay", "xui")


def _sources(source: str) -> list[str]:
    asked = [s for s in source.split(",") if s]
    if not asked or any(s not in SOURCES for s in asked):
        raise HTTPException(400, "Unknown log")
    return asked


@router.get("/api/logs")
def logs(source: str, since: int | None = None, until: int | None = None, q: str = "", limit: int = 1000,
         user: dict[str, Any] = Authed):
    """Stored lines, oldest first: the newest `limit` (up to `until`), or with `since` and no
    `until` the first `limit` from `since` on. Times in seconds since 1970."""
    return db.logs(_sources(source), since, until, q.strip()[:200], max(10, min(limit, 5000)))


@router.get("/api/logs.txt")
def logs_text(source: str, since: int | None = None, until: int | None = None, q: str = "",
              user: dict[str, Any] = Authed):
    """The same lines as a text file (20000 at most), each after the time it is stored with."""
    asked = _sources(source)
    rows = db.logs(asked, since, until, q.strip()[:200], 20000)
    text = "".join(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))}  {r['line']}\n" for r in rows)
    name = f"{'-'.join(asked)}-log-{time.strftime('%Y-%m-%d-%H%M')}.txt"
    return PlainTextResponse(text, headers={"Content-Disposition": f'attachment; filename="{name}"'})
