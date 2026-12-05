"""Statistics periods: range bounds, buckets and series."""
from __future__ import annotations

import datetime
import time
from typing import Any

from fastapi import HTTPException, Query

from .core import db
from .db import HOUR_RETENTION, MINUTE_RETENTION, empty_point

# Calendar periods in the browser's time zone; "custom" takes from/to dates. The rolling
# periods of earlier releases are still accepted.
PERIODS = ("today", "yesterday", "week", "month", "last_month", "all", "custom")
ROLLING = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400}


def range_bounds(name: str, tz: int, date_from: str | None = None, date_to: str | None = None,
                 now: int | None = None) -> tuple[int, int]:
    """[start, end) of a period, in seconds. tz is the browser's offset east of UTC: days, weeks
    (from Monday) and months begin at its local midnight."""
    now = int(time.time()) if now is None else now
    if name in ROLLING:
        return now - ROLLING[name], now + 1
    if name not in PERIODS or abs(tz) > 14 * 3600:
        raise HTTPException(400, "Unknown range")
    utc = datetime.timezone.utc
    local = datetime.datetime.fromtimestamp(now + tz, utc)      # wall-clock time of the browser
    stamp = lambda d: int(datetime.datetime(d.year, d.month, d.day, tzinfo=utc).timestamp()) - tz
    today = local.date()
    if name == "today":
        return stamp(today), now + 1
    if name == "yesterday":
        return stamp(today - datetime.timedelta(days=1)), stamp(today)
    if name == "week":
        return stamp(today - datetime.timedelta(days=today.weekday())), now + 1
    if name == "month":
        return stamp(today.replace(day=1)), now + 1
    if name == "last_month":
        first = today.replace(day=1)
        return stamp((first - datetime.timedelta(days=1)).replace(day=1)), stamp(first)
    if name == "all":
        return db.first_traffic_ts() or now - 86400, now + 1
    try:
        first, last = datetime.date.fromisoformat(date_from or ""), datetime.date.fromisoformat(date_to or "")
    except ValueError:
        raise HTTPException(400, "A custom period needs from and to dates (YYYY-MM-DD)") from None
    start, end = stamp(first), min(stamp(last + datetime.timedelta(days=1)), now + 1)
    if first > last or start >= end:
        raise HTTPException(400, "The period must start before it ends, and not in the future")
    return start, end


def bucket_for(start: int, end: int, now: int | None = None) -> int:
    """Chart step for a period: ten minutes up to two days, an hour up to two weeks, else a day;
    never finer than the stored data (minutes for two days, hours for 90)."""
    now = int(time.time()) if now is None else now
    span = end - start
    bucket = 600 if span <= 2 * 86400 + 1 else 3600 if span <= 14 * 86400 + 1 else 86400
    if start < now - HOUR_RETENTION:
        return 86400
    if start < now - MINUTE_RETENTION:
        return max(bucket, 3600)
    return bucket


class Period:
    def __init__(self, range: str = "today", tz: int = 0, date_from: str | None = Query(None, alias="from"),
                 date_to: str | None = Query(None, alias="to")) -> None:
        self.name, self.tz = range, tz
        self.start, self.end = range_bounds(range, tz, date_from, date_to)
        self.bucket = 86400 if range == "all" else bucket_for(self.start, self.end)

    def info(self) -> dict[str, Any]:
        return {"range": self.name, "start": self.start, "end": self.end, "bucket": self.bucket}

    def series(self, client: str | None = None) -> list[dict[str, int]]:
        return fill_series(db.series(self.start, self.end, self.bucket, client, self.tz),
                           self.start, self.end, self.bucket, self.tz)


def hidden_serials() -> set[str]:
    return {r["serial"] for r in db.query("SELECT serial FROM hidden_certs")}


def fill_series(points: list[dict[str, int]], start: int, end: int, bucket: int, tz: int = 0) -> list[dict[str, int]]:
    by_ts = {p["ts"]: p for p in points}
    t = ((start + tz) // bucket) * bucket - tz
    out = []
    while t < end:
        out.append(by_ts.get(t) or empty_point(t))
        t += bucket
    return out


def split(by_source: dict[str, tuple[int, int]]) -> dict[str, Any]:
    """Traffic of one client or period: the total and its OpenVPN and relay parts."""
    parts = {source: {"bytes_in": by_source.get(source, (0, 0))[0], "bytes_out": by_source.get(source, (0, 0))[1]}
             for source in ("vpn", "relay")}
    return {"bytes_in": sum(p["bytes_in"] for p in parts.values()),
            "bytes_out": sum(p["bytes_out"] for p in parts.values()), **parts}
