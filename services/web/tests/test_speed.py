"""5.2: download speed while in use (busy minutes kept through the hourly and daily folds) and
Xray traffic from 3x-ui's per-key counters."""
from pg_fixture import Database
from app import xray
from app.db import BUSY_BYTES, MINUTE_RETENTION

DAY = 86400


def minute(db, ts, name, down, source="vpn"):
    with db.tx() as conn:
        db.add_traffic(conn, ts, name, 1000, down, source)


def test_busy_minutes_survive_the_folds():
    db = Database()
    t0 = 1_700_000_000 // DAY * DAY            # a UTC midnight
    minute(db, t0 + 60, "alice", 3 * BUSY_BYTES)
    minute(db, t0 + 120, "alice", BUSY_BYTES)
    minute(db, t0 + 180, "alice", BUSY_BYTES - 1)     # not busy: no speed, only traffic
    minute(db, t0 + 3600, "alice", 2 * BUSY_BYTES, "relay")
    expect = [{"day": t0, "client": "alice", "source": "relay", "minutes": 1, "bytes": 2 * BUSY_BYTES, "peak": 2 * BUSY_BYTES},
              {"day": t0, "client": "alice", "source": "vpn", "minutes": 2, "bytes": 4 * BUSY_BYTES, "peak": 3 * BUSY_BYTES}]
    assert db.busy_by_day(t0, t0 + DAY) == expect
    db.rollup(now=t0 + MINUTE_RETENTION + DAY)                     # minutes -> hours
    assert db.one("SELECT COUNT(*) AS n FROM traffic_minute")["n"] == 0
    assert db.busy_by_day(t0, t0 + DAY) == expect
    db.rollup(now=t0 + 200 * DAY)                                  # hours -> days
    assert db.one("SELECT COUNT(*) AS n FROM traffic_hour")["n"] == 0
    assert db.busy_by_day(t0, t0 + DAY) == expect
    # A second fold into the same day adds up; the peak stays the largest minute.
    minute(db, t0 + 7200, "alice", 5 * BUSY_BYTES)
    db.rollup(now=t0 + 200 * DAY)
    vpn = [r for r in db.busy_by_day(t0, t0 + DAY) if r["source"] == "vpn"][0]
    assert (vpn["minutes"], vpn["bytes"], vpn["peak"]) == (3, 9 * BUSY_BYTES, 5 * BUSY_BYTES)
    assert db.totals(t0, t0 + DAY, "alice", "vpn") == (4000, 10 * BUSY_BYTES - 1)


def test_xray_traffic_counts_growth_from_a_baseline(monkeypatch):
    db = Database()
    db.execute("INSERT INTO xray_keys (email, client_name, created_at) VALUES ('bob~a1', 'bob', 1), ('carol', 'carol', 1)")
    panel = {"bob~a1": (100, 5000), "carol": (0, 0), "stranger": (9, 9)}
    monkeypatch.setattr(xray, "enabled", lambda db: True)
    monkeypatch.setattr(xray, "call", lambda method, path, *a, **k: [
        {"email": email, "inboundIds": [1], "traffic": {"email": email, "up": up, "down": down}} for email, (up, down) in panel.items()])
    t = 1_700_000_040
    xray.poll_traffic(db, now=t)                   # the first look: baselines only
    assert db.totals(0, 2 * t, None, "xray") == (0, 0)
    panel["bob~a1"] = (300, 9000)
    xray.poll_traffic(db, now=t + 20)
    assert db.totals(0, 2 * t, "bob", "xray") == (200, 4000)
    panel["bob~a1"] = (50, 700)                    # reset in 3x-ui: counts from zero
    xray.poll_traffic(db, now=t + 80)
    assert db.totals(0, 2 * t, "bob", "xray") == (250, 4700)
    assert db.totals(0, 2 * t, "stranger") == (0, 0) and db.totals(0, 2 * t, "carol") == (0, 0)
    rows = db.query("SELECT ts FROM traffic_minute WHERE source = 'xray' ORDER BY ts")
    assert [r["ts"] for r in rows] == [t // 60 * 60, (t + 80) // 60 * 60]
