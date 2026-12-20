"""The clients list as the admin pages and the bot see it."""
from __future__ import annotations

import json
import time
from typing import Any

from fastapi import HTTPException

from . import configs, pki, relay, relay_history, xray
from .core import collector, db
from .db import _TRAFFIC_UNION
from .periods import Period, hidden_serials, split

SPARK_POINTS = 24


def client_sparks(start: int, end: int) -> dict[str, list[int]]:
    """{client: bytes (both directions) in up to 24 equal steps of [start, end)}, one query for everyone."""
    step = max(60, -(-(end - start) // SPARK_POINTS))
    points = max(1, min(SPARK_POINTS, -(-(end - start) // step)))
    out: dict[str, list[int]] = {}
    for r in db.query(f"SELECT client_name, CAST((ts - ?) / ? AS INTEGER) AS b, SUM(bytes_in + bytes_out) AS n "
                      f"FROM ({_TRAFFIC_UNION}) GROUP BY client_name, b", (start, step, *((start, end) * 3))):
        if 0 <= r["b"] < points:
            out.setdefault(r["client_name"], [0] * points)[r["b"]] = int(r["n"] or 0)
    return out


def client_top_sections(start: int, end: int) -> dict[str, dict[str, Any]]:
    """{client: {"section", "share"}}: the podkop section with the most traffic in [start, end), as a share of
    the client's counted traffic. Direct ('') and unknown ('?') only when the client has no named section."""
    by_client: dict[str, dict[str, int]] = {}
    for r in db.query("SELECT client_name, section, SUM(bytes_in + bytes_out) AS n FROM section_traffic "
                      "WHERE ts >= ? AND ts < ? GROUP BY client_name, section", (start, end)):
        by_client.setdefault(r["client_name"], {})[r["section"]] = int(r["n"] or 0)
    out = {}
    for name, parts in by_client.items():
        total = sum(parts.values())
        named = {k: v for k, v in parts.items() if k not in ("", "?") and v > 0}
        pick = named or {k: v for k, v in parts.items() if v > 0}
        if total > 0 and pick:
            section = max(pick, key=lambda k: (pick[k], k))
            out[name] = {"section": section, "share": round(pick[section] / total, 3)}
    return out


def clients_payload(period: Period | None = None, extras: bool = False, name: str | None = None) -> list[dict[str, Any]]:
    """extras: the list page's sparkline and top section for the period (two more queries).
    name: only that client, with its own totals (a client's page or an action on it)."""
    period = period or Period("today", 0, None, None)
    sparks = client_sparks(period.start, period.end) if extras else {}
    top_sections = client_top_sections(period.start, period.end) if extras else {}
    certs = pki.list_clients(hidden_serials())
    if name is not None:
        certs = {name: certs[name]} if name in certs else {}
    statics = pki.static_ips()
    guests = pki.guests()
    paused = pki.suspended()
    relay_enabled = relay.get_settings(db)["enabled"]
    xray_enabled = xray.enabled(db)
    tfa = pki.tfa_secrets()
    live = collector.snapshot()
    online: dict[str, list[dict[str, Any]]] = {}
    for c in live["clients"]:
        online.setdefault(c["cn"], []).append(c)
    relay_live = {c["client"]: c for c in live.get("relay", [])}
    xray_online = xray.online() if xray_enabled else None
    issued = configs.by_client(db)
    traffic = db.traffic_by_client(period.start, period.end, name)
    totals = db.session_stats_by_client(name)
    relay_totals = relay_history.stats_by_client(db, name)
    saved = {r["name"]: r for r in db.query("SELECT name, note, telegram, telegram_id, telegram_name FROM clients")}
    emails = last_emails() if extras or name is not None else {}
    now = int(time.time())
    rows = []
    for name, c in certs.items():
        cert = c["cert"]
        t, r = totals.get(name, {}), relay_totals.get(name, {})
        xray_now = None if xray_online is None else xray_online.get(name, 0)
        via = [source for source, on in (("vpn", name in online), ("relay", name in relay_live), ("xray", bool(xray_now))) if on]
        seen = [x for x in (t.get("last_seen"), r.get("last_seen")) if x]
        first = [x for x in (t.get("first_seen"), r.get("first_seen")) if x]
        rows.append({
            "name": name,
            "state": cert["state"],
            "cert": cert,
            "previous": c["previous"],
            "history": c["history"],
            "expires": cert["not_after"],
            "days_left": (cert["not_after"] - now) // 86400 if cert["not_after"] else None,
            "static_ip": statics.get(name),
            "guest": name in guests,
            "suspended": name in paused,
            "relay_available": relay_enabled and cert["state"] == "valid",
            "xray_available": xray_enabled and cert["state"] == "valid",
            "tfa": name in tfa,
            # Online = an OpenVPN connection or an open relay connection.
            "online": bool(via),
            "online_via": via,
            "sessions_live": online.get(name, []),
            # The oldest OpenVPN connection that is still open (the relay reports no start).
            "online_since": min((x["connected_since"] for x in online.get(name, []) if x.get("connected_since")), default=None),
            "relay_live": relay_live.get(name),
            # Devices connected now by kind (xray None: unknown), and the configs issued: relay
            # devices installed and waiting, Xray keys, and the client's number of them.
            "devices": {"vpn": len(online.get(name, [])), "relay": (relay_live.get(name) or {}).get("devices", 0), "xray": xray_now,
                        "configs": issued.get(name) or {"relay": 0, "waiting": 0, "xray": 0, "limit": configs.default_limit(db)}},
            "traffic": split(traffic.get(name, {})),
            # All time. "sessions" = OpenVPN visits (reconnects merged) + relay sessions.
            "total": {**split({"vpn": (t.get("bytes_in", 0), t.get("bytes_out", 0)),
                               "relay": (r.get("bytes_in", 0), r.get("bytes_out", 0))}),
                      "sessions": t.get("visits", 0) + r.get("sessions", 0),
                      "vpn_visits": t.get("visits", 0), "vpn_connections": t.get("sessions", 0),
                      "relay_sessions": r.get("sessions", 0),
                      "last_seen": max(seen) if seen else None, "first_seen": min(first) if first else None,
                      "online_seconds": t.get("online_seconds", 0)},
            "note": (saved.get(name) or {}).get("note", ""),
            "telegram": {"username": (saved.get(name) or {}).get("telegram") or "",
                         "linked": (saved.get(name) or {}).get("telegram_id") is not None,
                         "name": (saved.get(name) or {}).get("telegram_name") or ""},
            "email": emails.get(name, ""),      # where the client's links were last sent
            **({"spark": sparks.get(name, []), "top_section": top_sections.get(name)} if extras else {}),
        })
    order = {"valid": 0, "expired": 1, "revoked": 2}
    rows.sort(key=lambda r: (not r["online"], order.get(r["state"], 3), r["name"].lower()))
    return rows


def find_client(name: str) -> dict[str, Any]:
    pki.validate_name(name)
    rows = clients_payload(name=name)
    if not rows:
        raise HTTPException(404, "Client not found")
    return rows[0]


def drop_share_links(name: str) -> None:
    db.execute("DELETE FROM share_tokens WHERE client_name = ?", (name,))


def last_emails() -> dict[str, str]:
    """{client: the address its one-time links were last sent to}, from the audit log. Links sent to an
    earlier client of the same name do not count."""
    return {r["client_name"]: r["detail"].split(": ", 1)[0] for r in db.query(
        "SELECT DISTINCT ON (e.client_name) e.client_name, e.detail FROM events e LEFT JOIN clients c ON c.name = e.client_name "
        "WHERE e.kind = 'keys_emailed' AND e.ts >= COALESCE(c.created_at, 0) ORDER BY e.client_name, e.ts DESC, e.id DESC")}


def release_telegram() -> None:
    """Free the Telegram accounts of revoked clients, so that another client can have them, and drop
    their unused bot invitations. Covers clients revoked outside the UI (revoke.sh) too. Only a
    certificate seen as revoked counts: an unreadable PKI must not unlink anyone."""
    revoked = {name for name, c in pki.list_clients(set()).items() if c["cert"]["state"] == "revoked"}
    with db.tx() as conn:
        for row in conn.execute("SELECT name, telegram, telegram_id FROM clients "
                                "WHERE telegram IS NOT NULL OR telegram_id IS NOT NULL").fetchall():
            if row["name"] in revoked:
                conn.execute("UPDATE clients SET telegram = NULL, telegram_id = NULL, telegram_name = NULL WHERE name = ?", (row["name"],))
                db.add_event("telegram_released", row["name"], None,
                             "@" + row["telegram"] if row["telegram"] else f"ID {row['telegram_id']}", conn=conn)
        for row in conn.execute("SELECT key, value FROM settings WHERE starts_with(key, 'telegram_start:')").fetchall():
            if json.loads(row["value"])["client"] in revoked:
                conn.execute("DELETE FROM settings WHERE key = ?", (row["key"],))


def relay_visit(row: dict[str, Any]) -> dict[str, Any]:
    """A relay session in the shape of an OpenVPN visit (relay up = bytes_in, down = bytes_out)."""
    return {"via": "relay", "id": row["id"], "client_name": row["client"], "connected_at": row["started_at"],
            "disconnected_at": row["ended_at"], "last_seen": row["last_seen"], "state": row["state"],
            "open": int(row["active"] or 0), "connections": int(row["accepted"] or 0),
            "denied": int(row["denied"] or 0), "failed": int(row["failed"] or 0),
            "bytes_in": int(row["bytes_up"] or 0), "bytes_out": int(row["bytes_down"] or 0),
            "transport": row.get("transport") or ""}


def merged_sessions(name: str | None, via: str, limit: int, offset: int, active: bool = False,
                    merge: bool = True) -> tuple[int, list[dict[str, Any]]]:
    """OpenVPN visits (or single connections) and relay sessions in one list, newest first."""
    if via not in ("all", "vpn", "relay"):
        raise HTTPException(400, "Unknown connection type")
    total, rows = 0, []
    reach = limit + offset if via == "all" else limit       # a merged page may come from either source
    skip = 0 if via == "all" else offset
    if via in ("all", "vpn"):
        where, params = (["client_name = ?"], [name]) if name else ([], [])
        if merge:
            n, found = db.visits(" WHERE " + " AND ".join(where) if where else "", params, reach, skip, active)
        else:
            if active:
                where.append("disconnected_at IS NULL")
            sql = "SELECT * FROM vpn_sessions" + (" WHERE " + " AND ".join(where) if where else "")
            n = int(db.one(f"SELECT COUNT(*) AS n FROM ({sql})", params)["n"])
            found = [dict(r) for r in db.query(sql + " ORDER BY connected_at DESC, id DESC LIMIT ? OFFSET ?",
                                               params + [reach, skip])]
        total += n
        rows += [{"via": "vpn", **r} for r in found]
    if via in ("all", "relay"):
        n, found = relay_history.visits(db, client=name, active=active, limit=reach, offset=skip)
        total += n
        rows += [relay_visit(r) for r in found]
    if via == "all":
        rows.sort(key=lambda r: r["connected_at"], reverse=True)
        rows = rows[offset:offset + limit]
    return total, rows


def admin_client_counts() -> dict[int, int]:
    """Clients each bot admin added that are not revoked: what an admin's limit counts."""
    kept = {r["name"] for r in clients_payload() if r["state"] != "revoked"}
    counts: dict[int, int] = {}
    for row in db.query("SELECT name, added_by FROM clients WHERE added_by IS NOT NULL"):
        if row["name"] in kept:
            counts[row["added_by"]] = counts.get(row["added_by"], 0) + 1
    return counts
