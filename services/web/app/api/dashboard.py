"""Admin API: dashboard."""
from __future__ import annotations

import asyncio
import datetime
import json
import os
import time
import urllib.request
from typing import Any, AsyncIterator
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from .. import auth, backup, core, pki, relay, relay_history, sections
from ..api.router import router_status
from ..clients_view import merged_sessions
from ..core import COOKIE, STARTED, collector, db
from ..db import BUSY_BYTES
from ..periods import SOURCES, Period, fill_series, hidden_serials, split
from ..settings import settings
from ..web import Authed

router = APIRouter()


EXPIRING_DAYS = 30
BACKUP_WARN_DAYS = 3
SESSION_RECHECK = 60    # seconds between two looks at the session of an open live stream


REJECTION_WARN = 20     # rejected OpenVPN attempts in 24 h that make a warning on the Overview
TELEGRAM_STALE = 180    # seconds without an answered poll before the bot counts as down (one poll waits 50 s)
POLICY_URL = "http://{}/healthz".format(os.environ.get("RELAY_POLICY_BIND", "127.0.0.1:8447"))


def _item(level: str, key: str, title: str, detail: str = "", label: str = "", href: str | None = None,
          call: str | None = None, warning: str | None = None) -> dict[str, Any]:
    """One entry of "Needs attention". warning: the line /api/overview has always listed for it."""
    action = {"label": label, "href": href} if href else {"label": label, "call": call} if call else None
    return {"level": level, "key": key, "title": title, "detail": detail, "action": action, "warning": warning}


# The page of each service, for "is down" in "Needs attention".
SERVICE_PAGES = {"relay": ("Relay", "#/relay"), "relay_policy": ("Relay", "#/relay"), "xray": ("3x-ui", "#/xui"),
                 "telegram": ("Settings", "#/settings/telegram")}


def _clients_href(names: list[str], query: str) -> str:
    return "#/clients/" + quote(names[0]) if len(names) == 1 else "#/clients?filter=" + query


def services_status(live: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The parts of the server: up True, down False, not in use None; detail is one short line."""
    from ..bot_service import BotAdmin       # here: bot_service imports the API modules
    live = live or collector.snapshot()
    health = BotAdmin.health()
    relay_on = relay.get_settings(db)["enabled"]
    out = [{"key": "openvpn", "name": "OpenVPN", "up": health["openvpn"],
            "detail": " ".join((live.get("version") or "").split(" ")[:2]) if live["connected"] else (live.get("error") or "starting")}]
    out.append({"key": "relay", "name": "Apple relay", "up": health["relay"],
                "detail": "off" if health["relay"] is None else "ready" if health["relay"] else "not answering"})
    policy = None
    if relay_on:
        try:
            with urllib.request.urlopen(POLICY_URL, timeout=1) as r:
                policy = r.status == 200
        except (OSError, ValueError):
            policy = False
    out.append({"key": "relay_policy", "name": "Relay policy", "up": policy,
                "detail": "off" if policy is None else "ok" if policy else "not answering"})
    try:
        version = (db.one("SELECT current_setting('server_version') AS v") or {}).get("v") or ""
        out.append({"key": "postgres", "name": "PostgreSQL", "up": True, "detail": version.split(" ")[0]})
    except Exception as exc:       # noqa: BLE001 - any database error means: down
        out.append({"key": "postgres", "name": "PostgreSQL", "up": False, "detail": type(exc).__name__})
    out.append({"key": "xray", "name": "Xray (3x-ui)", "up": health["xray"],
                "detail": "off" if health["xray"] is None else "running" if health["xray"] else "not running"})
    bot = core.bot
    if bot is None or not bot.configured:
        tg, detail = None, "off"
    elif bot.last_ok_poll is None:
        tg, detail = (None, "starting") if time.time() - STARTED < TELEGRAM_STALE else (False, "no answer from Telegram")
    else:
        ago = int(time.time() - bot.last_ok_poll)
        tg, detail = ago < TELEGRAM_STALE, ("polled " + ("just now" if ago < 60 else f"{ago // 60} min ago"))
    out.append({"key": "telegram", "name": "Telegram bot", "up": tg, "detail": detail})
    return out


def attention_report(live: dict[str, Any], now: int, services: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """What needs the administrator: errors (broken now) first, then warnings (break soon)."""
    certs = pki.list_clients(hidden_serials())
    counts = {"valid": 0, "expiring": 0, "expired": 0, "revoked": 0}
    expiring: list[tuple[int, str]] = []
    for name, c in certs.items():
        st = c["cert"]["state"]
        counts[st] = counts.get(st, 0) + 1
        if st == "valid" and c["cert"]["not_after"] and c["cert"]["not_after"] - now < EXPIRING_DAYS * 86400:
            counts["expiring"] += 1
            expiring.append(((c["cert"]["not_after"] - now) // 86400, name))
    status = pki.pki_status()
    items: list[dict[str, Any]] = []
    if not live["connected"]:
        error = live.get("error") or "not connected"
        items.append(_item("error", "management", "OpenVPN management interface unreachable", error, "OpenVPN", "#/openvpn",
                           warning=f"OpenVPN management interface unreachable: {error}"))
    remote, listen = pki.get_remote(), pki.server_listen()
    if remote["host"] in ("", "127.0.0.1", "localhost", "::1"):
        items.append(_item("error", "profile-host", "Client profiles point at " + (remote["host"] or "no address"),
                           "Set the public address, then send the profiles again", "OpenVPN", "#/openvpn",
                           warning="Client profiles point at " + (remote["host"] or "no address")
                           + " - set this server's public address on the OpenVPN page, then hand out the profiles again"))
    dial = {r["proto"]: r["port"] for r in remote["remotes"]}
    for sock in listen:
        port, proto = sock["port"], sock["proto"]
        if proto not in dial:
            items.append(_item("error", f"profile-{proto}", f"Client profiles have no {proto.upper()} address",
                               f"OpenVPN listens on {port}/{proto}. Save the public address again.", "OpenVPN", "#/openvpn",
                               warning=f"OpenVPN listens on {port}/{proto} but client profiles have no {proto.upper()} "
                               "address - save the public address again on the OpenVPN page"))
        elif dial[proto] != port:
            items.append(_item("error", f"profile-{proto}", f"Client profiles dial {dial[proto]}/{proto}, OpenVPN listens on {port}/{proto}",
                               "Fix it, unless the router forwards one port to the other", "OpenVPN", "#/openvpn",
                               warning=f"Client profiles dial {dial[proto]}/{proto} but OpenVPN listens on {port}/{proto}"
                               " - correct it on the OpenVPN page, unless a router forwards one port to the other"))
    key = "tc2-server.key" if pki.control_channel() == "tls-crypt-v2" else "ta.key"
    if not (settings.pki_dir / key).exists():
        items.append(_item("error", "tls-key", "tls-crypt key missing", f"pki/{key} is missing. Clients cannot connect.",
                           "OpenVPN", "#/openvpn"))
    crl = status["crl"]
    if not crl["exists"]:
        items.append(_item("error", "crl-missing", "Revocation list missing",
                           "OpenVPN refuses every client without it", "Regenerate CRL", call="/api/server/crl"))
    bad_ips = [(n, ip) for n, ip in sorted(pki.static_ips().items())
               if n in certs and certs[n]["cert"]["state"] == "valid" and pki.static_ip_problem(n, ip)]
    if bad_ips:
        listed = ", ".join(f"{n} ({ip})" for n, ip in bad_ips)
        items.append(_item("error", "static-ips", "OpenVPN cannot hand out these static IPs", listed, "Open client",
                           "#/clients/" + quote(bad_ips[0][0]),
                           warning="OpenVPN cannot hand out these static IPs - set new ones on the client pages: " + listed))
    if pki.tfa_enforced():
        enrolled = pki.tfa_secrets()
        missing = sorted(n for n, c in certs.items() if c["cert"]["state"] == "valid" and n not in enrolled)
        if missing:
            names = ", ".join(missing[:5]) + ("..." if len(missing) > 5 else "")
            items.append(_item("error", "tfa-missing", f"2FA is enforced but {len(missing)} client{'s have' if len(missing) != 1 else ' has'} no TOTP secret",
                               names + " cannot connect", "Open client", "#/clients/" + quote(missing[0]),
                               warning=f"2FA is enforced but {len(missing)} client(s) have no TOTP secret: " + names))
    if not collector.alive():
        items.append(_item("error", "collector", "Collector stopped",
                           "Traffic and sessions are not recorded. The container restarts by itself.", "OpenVPN", "#/openvpn"))
    for svc in services if services is not None else services_status(live):
        # OpenVPN down is the management item above.
        if svc["up"] is False and svc["key"] != "openvpn":
            label, href = SERVICE_PAGES.get(svc["key"], ("OpenVPN", "#/openvpn"))
            items.append(_item("error", "service-" + svc["key"], f"{svc['name']} is down", svc["detail"], label, href))
    if expiring:
        expiring.sort()
        names = [n for _, n in expiring]
        items.append(_item("warning", "clients-expiring", f"{len(expiring)} client certificate{'s expire' if len(expiring) != 1 else ' expires'} within {EXPIRING_DAYS} days",
                           " · ".join(f"{n} ({d} d)" for d, n in expiring[:5]) + (" …" if len(expiring) > 5 else ""),
                           "Renew", _clients_href(names, "expiring"),
                           warning=f"{counts['expiring']} client certificate(s) expire within {EXPIRING_DAYS} days"))
    if crl["exists"] and crl["next_update"] and crl["next_update"] - now < EXPIRING_DAYS * 86400:
        items.append(_item("warning", "crl-expiring", f"The revocation list expires in {max(0, (crl['next_update'] - now) // 86400)} days",
                           "Regenerate it before then", "Regenerate CRL", call="/api/server/crl",
                           warning="The certificate revocation list expires soon - regenerate it on the OpenVPN page"))
    if status["server"] and status["server"]["not_after"] and status["server"]["not_after"] - now < EXPIRING_DAYS * 86400:
        items.append(_item("warning", "server-cert", f"Server certificate expires within {EXPIRING_DAYS} days",
                           "Renew it with easy-rsa, then restart OpenVPN", "OpenVPN", "#/openvpn",
                           warning="The server certificate expires within 30 days"))
    if status["ca"] and status["ca"]["not_after"] and status["ca"]["not_after"] - now < 90 * 86400:
        items.append(_item("warning", "ca-cert", "CA expires within 90 days",
                           "Every client needs a new profile from a new CA", "OpenVPN", "#/openvpn",
                           warning="The certificate authority expires within 90 days"))
    bak = backup.status()
    # The first archive is written a minute after the start, so a missing one only counts later.
    if bak["enabled"] and now - (bak["last"] or STARTED) > BACKUP_WARN_DAYS * 86400:
        items.append(_item("warning", "backup", f"No backup for more than {BACKUP_WARN_DAYS} days",
                           f"Last one {datetime.datetime.fromtimestamp(bak['last']).strftime('%Y-%m-%d %H:%M') if bak['last'] else 'never'}"
                           " · see the web log", "Back up now", call="/api/server/backup",
                           warning=f"No backup for more than {BACKUP_WARN_DAYS} days - see the OpenVPN page and the UI log"))
    rejected = db.rejections(now - 86400)
    attempts = sum(r["count"] for r in rejected)
    if attempts >= REJECTION_WARN:
        sources = len({r["address"] for r in rejected})
        items.append(_item("warning", "rejections", f"{attempts} rejected connection attempts in 24 h",
                           f"From {sources} address{'es' if sources != 1 else ''}. The list is at the bottom of the Overview."))
    items.sort(key=lambda i: i["level"] != "error")      # stable: errors first, each in the order above
    return {"attention": [{k: v for k, v in i.items() if k != "warning"} for i in items],
            "warnings": [i["warning"] for i in items if i["warning"]], "counts": counts}


@router.get("/api/overview")
def overview(period: Period = Depends(), user: dict[str, Any] = Authed):
    start, end = period.start, period.end
    now = int(time.time())
    live = collector.snapshot()
    by_client = db.traffic_by_client(start, end)
    by_source = {source: (sum(v.get(source, (0, 0))[0] for v in by_client.values()),
                          sum(v.get(source, (0, 0))[1] for v in by_client.values())) for source in SOURCES}
    top = sorted(by_client.items(), key=lambda kv: sum(a + b for a, b in kv[1].values()), reverse=True)[:8]
    # Visits (reconnects of one client from one address merged) that overlap the period.
    visits = db.one("SELECT COUNT(DISTINCT grp) AS n, COUNT(*) AS c FROM vpn_sessions "
                    "WHERE last_seen >= ? AND connected_at < ?", (start, end))
    hour_start = now - 3600
    report = attention_report(live, now)
    counts = report["counts"]
    return {
        **period.info(),
        "live": live,
        # "clients": active users, the clients with traffic in the period over OpenVPN, the relay or Xray.
        "totals": {**split(by_source), "clients": len(by_client),
                   "vpn_clients": sum(1 for v in by_client.values() if "vpn" in v),
                   "relay_clients": sum(1 for v in by_client.values() if "relay" in v),
                   "xray_clients": sum(1 for v in by_client.values() if "xray" in v),
                   "vpn_visits": int(visits["n"]) if visits else 0,
                   "vpn_connections": int(visits["c"]) if visits else 0,
                   "relay_sessions": relay_history.count_between(db, start, end)},
        "top": [{"name": n, **split(v)} for n, v in top],
        "hour": fill_series(db.series(hour_start, now + 60, 60), hour_start, now + 60, 60),
        "series": period.series(),
        "counts": counts,
        "warnings": report["warnings"],
        "attention": report["attention"],
        "tfa_enforced": pki.tfa_enforced(),
        "rejections": db.rejections(now - 86400),
    }


@router.get("/api/attention")
def attention(user: dict[str, Any] = Authed):
    """The Overview and the sidebar: what needs action, the parts of the server, the client counts.
    No traffic queries, so every page can ask for it."""
    live = collector.snapshot()
    services = services_status(live)
    report = attention_report(live, int(time.time()), services)
    return {"attention": report["attention"], "counts": report["counts"], "services": services}


STATS_DAYS = 14         # active clients per day
HEAT_DAYS = 7           # busiest hours


@router.get("/api/statistics")
def statistics(tz: int = 0, user: dict[str, Any] = Authed):
    """The busiest hours of the last 7 days (weekday x hour of the browser's clock, Monday first)
    and the clients with traffic on each of the last 14 local days."""
    tz = max(-14 * 3600, min(14 * 3600, tz))
    now = int(time.time())
    by_cell = db.traffic_by_weekday_hour(now - HEAT_DAYS * 86400, now + 60, tz)
    first_day = ((now + tz) // 86400 - (STATS_DAYS - 1)) * 86400 - tz
    by_day = db.active_clients_by_day(first_day, now + 60, tz)
    return {"heat_start": now - HEAT_DAYS * 86400, "end": now,
            "heat": [[by_cell.get((d, hr), 0) for hr in range(24)] for d in range(7)],
            "daily": [{"ts": first_day + i * 86400, "clients": by_day.get(first_day + i * 86400, 0)} for i in range(STATS_DAYS)],
            "speed": speed_report(db.busy_by_day(first_day, now + 60, tz))}


def speed_report(days: list[dict[str, Any]]) -> dict[str, Any]:
    """Download speed while in use, from the busy minutes (BUSY_BYTES or more downloaded) of each
    source: their minutes, bytes and the largest minute, per source, per client and source, and per day."""
    def add(into: dict, row: dict) -> None:
        into["minutes"] += row["minutes"]
        into["bytes"] += row["bytes"]
        into["peak"] = max(into["peak"], row["peak"])
    sources = {source: {"minutes": 0, "bytes": 0, "peak": 0} for source in SOURCES}
    clients: dict[tuple[str, str], dict] = {}
    for row in days:
        add(sources.setdefault(row["source"], {"minutes": 0, "bytes": 0, "peak": 0}), row)
        add(clients.setdefault((row["client"], row["source"]), {"client": row["client"], "source": row["source"],
                                                                "minutes": 0, "bytes": 0, "peak": 0}), row)
    return {"busy_bytes": BUSY_BYTES, "sources": sources,
            "clients": sorted(clients.values(), key=lambda c: (-c["minutes"], c["client"], c["source"])), "days": days}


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
    by_source = {source: db.totals(period.start, period.end, name, source) for source in SOURCES}
    return {**period.info(), "series": period.series(name), "totals": split(by_source)}


@router.get("/api/events")
def events(limit: int = 100, name: str | None = None, user: dict[str, Any] = Authed):
    """The audit log, newest first; name: one client's events only."""
    limit = max(1, min(limit, 1000))
    if name:
        pki.validate_name(name)
        rows = db.query("SELECT * FROM events WHERE client_name = ? ORDER BY id DESC LIMIT ?", (name, limit))
    else:
        rows = db.query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
    return {"events": [dict(r) for r in rows]}
