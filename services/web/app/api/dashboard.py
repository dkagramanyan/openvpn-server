"""Admin API: dashboard."""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from .. import auth, backup, pki, relay_history, sections
from ..api.router import router_status
from ..clients_view import merged_sessions
from ..core import COOKIE, STARTED, collector, db
from ..periods import Period, fill_series, hidden_serials, split
from ..settings import settings
from ..web import Authed

router = APIRouter()


EXPIRING_DAYS = 30
BACKUP_WARN_DAYS = 3
SESSION_RECHECK = 60    # seconds between two looks at the session of an open live stream


@router.get("/api/overview")
def overview(period: Period = Depends(), user: dict[str, Any] = Authed):
    start, end = period.start, period.end
    now = int(time.time())
    live = collector.snapshot()
    by_client = db.traffic_by_client(start, end)
    by_source = {source: (sum(v.get(source, (0, 0))[0] for v in by_client.values()),
                          sum(v.get(source, (0, 0))[1] for v in by_client.values())) for source in ("vpn", "relay")}
    top = sorted(by_client.items(), key=lambda kv: sum(a + b for a, b in kv[1].values()), reverse=True)[:8]
    # Visits (reconnects of one client from one address merged) that overlap the period.
    visits = db.one("SELECT COUNT(DISTINCT grp) AS n, COUNT(*) AS c FROM vpn_sessions "
                    "WHERE last_seen >= ? AND connected_at < ?", (start, end))
    hour_start = now - 3600
    certs = pki.list_clients(hidden_serials())
    counts = {"valid": 0, "expiring": 0, "expired": 0, "revoked": 0}
    for c in certs.values():
        st = c["cert"]["state"]
        counts[st] = counts.get(st, 0) + 1
        if st == "valid" and c["cert"]["not_after"] and c["cert"]["not_after"] - now < EXPIRING_DAYS * 86400:
            counts["expiring"] += 1
    status = pki.pki_status()
    warnings: list[str] = []
    if not live["connected"]:
        warnings.append(f"OpenVPN management interface unreachable: {live.get('error') or 'not connected'}")
    remote, listen = pki.get_remote(), pki.server_listen()
    if remote["host"] in ("", "127.0.0.1", "localhost", "::1"):
        warnings.append("Client profiles point at " + (remote["host"] or "no address")
                        + " - set this server's public address under Settings, then hand out the profiles again")
    dial = {r["proto"]: r["port"] for r in remote["remotes"]}
    for sock in listen:
        port, proto = sock["port"], sock["proto"]
        if proto not in dial:
            warnings.append(f"OpenVPN listens on {port}/{proto} but client profiles have no {proto.upper()} "
                            "address - save the public address again under Settings")
        elif dial[proto] != port:
            warnings.append(f"Client profiles dial {dial[proto]}/{proto} but OpenVPN listens on {port}/{proto}"
                            " - correct it under Settings, unless a router forwards one port to the other")
    crl = status["crl"]
    if crl["exists"] and crl["next_update"] and crl["next_update"] - now < EXPIRING_DAYS * 86400:
        warnings.append("The certificate revocation list expires soon - regenerate it on the Server page")
    if status["server"] and status["server"]["not_after"] and status["server"]["not_after"] - now < EXPIRING_DAYS * 86400:
        warnings.append("The server certificate expires within 30 days")
    if status["ca"] and status["ca"]["not_after"] and status["ca"]["not_after"] - now < 90 * 86400:
        warnings.append("The certificate authority expires within 90 days")
    if counts["expiring"]:
        warnings.append(f"{counts['expiring']} client certificate(s) expire within {EXPIRING_DAYS} days")
    bak = backup.status()
    # The first archive is written a minute after the start, so a missing one only counts later.
    if bak["enabled"] and now - (bak["last"] or STARTED) > BACKUP_WARN_DAYS * 86400:
        warnings.append(f"No backup for more than {BACKUP_WARN_DAYS} days - see the Server page and the UI log")
    bad_ips = [f"{n} ({ip})" for n, ip in sorted(pki.static_ips().items())
               if n in certs and certs[n]["cert"]["state"] == "valid" and pki.static_ip_problem(n, ip)]
    if bad_ips:
        warnings.append("OpenVPN cannot hand out these static IPs - set new ones on the client pages: "
                        + ", ".join(bad_ips))
    if pki.tfa_enforced():
        enrolled = pki.tfa_secrets()
        missing = [n for n, c in certs.items() if c["cert"]["state"] == "valid" and n not in enrolled]
        if missing:
            warnings.append(f"2FA is enforced but {len(missing)} client(s) have no TOTP secret: "
                            + ", ".join(sorted(missing)[:5]) + ("..." if len(missing) > 5 else ""))
    return {
        **period.info(),
        "live": live,
        # "clients": active users, the clients with traffic in the period over OpenVPN or the relay.
        "totals": {**split(by_source), "clients": len(by_client),
                   "vpn_clients": sum(1 for v in by_client.values() if "vpn" in v),
                   "relay_clients": sum(1 for v in by_client.values() if "relay" in v),
                   "vpn_visits": int(visits["n"]) if visits else 0,
                   "vpn_connections": int(visits["c"]) if visits else 0,
                   "relay_sessions": relay_history.count_between(db, start, end)},
        "top": [{"name": n, **split(v)} for n, v in top],
        "hour": fill_series(db.series(hour_start, now + 60, 60), hour_start, now + 60, 60),
        "series": period.series(),
        "counts": counts,
        "warnings": warnings,
        "tfa_enforced": pki.tfa_enforced(),
        "rejections": db.rejections(now - 86400),
    }


@router.get("/api/stream")
async def stream(request: Request, user: dict[str, Any] = Authed):
    token = request.cookies.get(COOKIE)

    # Async on purpose: a sync generator would hold one of the 40 worker threads for as long as
    # the stream is open, and enough open tabs (or proxy connections) would stall every endpoint.
    async def gen() -> AsyncIterator[str]:
        q = collector.subscribe()
        checked = time.monotonic()
        try:
            yield "data: " + json.dumps(collector.snapshot()) + "\n\n"
            while True:
                if time.monotonic() - checked > SESSION_RECHECK:
                    # A stream opened before a sign-out or a password change ends with the session.
                    if auth.get_session_user(db, token, settings.session_ttl, extend=False) is None:
                        return
                    checked = time.monotonic()
                try:
                    item = await asyncio.wait_for(q.get(), 15)
                    yield "data: " + json.dumps(item) + "\n\n"
                except TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            collector.unsubscribe(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.get("/api/sections")
def sections_overview(period: Period = Depends(), user: dict[str, Any] = Authed):
    """Every client's traffic by podkop section in a period, with the top clients of each."""
    return {**period.info(), **sections.report(db, period.start, period.end), "router": router_status()}


# -- sessions / traffic -----------------------------------------------------------
@router.get("/api/sessions")
def sessions(name: str | None = None, limit: int = 100, offset: int = 0, active: bool = False,
             merge: bool = False, via: str = "vpn", user: dict[str, Any] = Authed):
    """Sessions, newest first. via: "vpn", "relay" or "all" (both in one list); merge=true folds the
    OpenVPN reconnects of one client from one address into visits."""
    if name:
        pki.validate_name(name)
    total, rows = merged_sessions(name or None, via, max(1, min(limit, 500)), max(0, offset), active, merge)
    return {"total": total, "sessions": rows}


@router.get("/api/connections")
def connections(period: Period = Depends(), user: dict[str, Any] = Authed):
    """How the OpenVPN sessions of each client went in a period: count, length, endings, share over TCP."""
    return {**period.info(), "clients": db.connection_stats(period.start, period.end)}


@router.get("/api/traffic")
def traffic(name: str | None = None, period: Period = Depends(), user: dict[str, Any] = Authed):
    if name:
        pki.validate_name(name)
    by_source = {source: db.totals(period.start, period.end, name, source) for source in ("vpn", "relay")}
    return {**period.info(), "series": period.series(name), "totals": split(by_source)}


@router.get("/api/events")
def events(limit: int = 100, user: dict[str, Any] = Authed):
    rows = db.query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))
    return {"events": [dict(r) for r in rows]}
