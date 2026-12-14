"""The Overview: what needs attention (errors, then warnings), the services panel and /api/statistics."""
import datetime
import re
import time

from app.core import db

from .env import TMP, H, issue


def stamp(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y%m%d%H%M%SZ")


def test_attention_lists_errors_first_with_one_action_each_and_keeps_the_old_warnings(client):
    now = int(time.time())
    issue(TMP / "pki", "dave", "client", stamp(now - 86400), stamp(now + 10 * 86400))
    data = client.get("/api/overview?range=today").json()
    items = data["attention"]
    levels = [i["level"] for i in items]
    assert set(levels) <= {"error", "warning"} and levels == sorted(levels, key=lambda lv: lv != "error")
    for item in items:
        assert item["title"] and item["key"]
        assert item["action"] is None or item["action"]["label"] and ("href" in item["action"]) != ("call" in item["action"])
    by_key = {i["key"]: i for i in items}
    # The test server has no management interface: broken now, so an error.
    assert by_key["management"]["level"] == "error" and by_key["management"]["action"]["href"] == "#/openvpn"
    # dave expires in 10 days: a warning that names him.
    assert by_key["clients-expiring"]["level"] == "warning" and re.search(r"\bdave \((9|10) d\)", by_key["clients-expiring"]["detail"])
    # The plain lines stay for whatever still reads them.
    assert any("unreachable" in w for w in data["warnings"]) and any("expire within" in w for w in data["warnings"])
    assert "warning" not in items[0]


def test_many_rejected_attempts_are_a_warning_not_an_error(client):
    now = int(time.time())
    db.execute("INSERT INTO rejections (day, client_name, reason, address, count, last_ts) VALUES (?, ?, ?, ?, ?, ?)",
               (now // 86400 * 86400, "?", "TLS handshake failed", "203.0.113.9", 25, now - 60))
    try:
        items = {i["key"]: i for i in client.get("/api/attention").json()["attention"]}
        assert items["rejections"]["level"] == "warning" and items["rejections"]["title"].startswith("25 rejected")
        assert items["rejections"]["action"] is None
    finally:
        db.execute("DELETE FROM rejections WHERE address = '203.0.113.9'")
    assert "rejections" not in {i["key"] for i in client.get("/api/attention").json()["attention"]}


def test_services_panel_and_a_bot_that_stopped_polling(client, telegram):
    bot, _ = telegram
    data = client.get("/api/attention").json()
    services = {s["key"]: s for s in data["services"]}
    assert list(services) == ["openvpn", "relay", "relay_policy", "postgres", "xray", "telegram"]
    assert services["postgres"]["up"] is True and services["postgres"]["detail"][0].isdigit()
    assert services["xray"]["up"] is None and services["xray"]["detail"] == "off"       # not set up: grey, not an error
    assert data["counts"]["valid"] >= 1
    bot.last_ok_poll = time.time() - 30
    telegram_now = {s["key"]: s for s in client.get("/api/attention").json()["services"]}["telegram"]
    assert telegram_now["up"] is True and telegram_now["detail"] == "polled just now"
    bot.last_ok_poll = time.time() - 600
    data = client.get("/api/attention").json()
    assert {s["key"]: s for s in data["services"]}["telegram"] == {"key": "telegram", "name": "Telegram bot", "up": False,
                                                                  "detail": "polled 10 min ago"}
    assert {i["key"]: i for i in data["attention"]}["service-telegram"]["level"] == "error"


def test_relay_policy_is_checked_only_while_the_relay_is_on(client, configured):
    services = {s["key"]: s for s in client.get("/api/attention").json()["services"]}
    assert services["relay_policy"]["up"] is False          # nothing listens on its port in the tests
    assert "service-relay_policy" in {i["key"] for i in client.get("/api/attention").json()["attention"]}


def test_statistics_buckets_by_weekday_and_hour_of_the_browser_clock(client):
    now = int(time.time())
    ts = (now - 2 * 3600) // 60 * 60
    with db.tx() as conn:
        db.add_traffic(conn, ts, "dave", 1000, 9000, "vpn")
    try:
        for tz in (0, 3 * 3600, -5 * 3600 - 1800):
            data = client.get(f"/api/statistics?tz={tz}").json()
            local = datetime.datetime.fromtimestamp(ts + tz, datetime.timezone.utc)
            assert len(data["heat"]) == 7 and all(len(row) == 24 for row in data["heat"])
            assert data["heat"][local.weekday()][local.hour] >= 10000
            days = data["daily"]
            assert len(days) == 14 and days[-1]["ts"] == (now + tz) // 86400 * 86400 - tz
            assert all(b["ts"] - a["ts"] == 86400 for a, b in zip(days, days[1:]))
            day_of_ts = (ts + tz) // 86400 * 86400 - tz
            assert next(d for d in days if d["ts"] == day_of_ts)["clients"] >= 1
        assert client.get("/api/statistics?tz=999999999").status_code == 200
    finally:
        db.execute("DELETE FROM traffic_minute WHERE client_name = 'dave'")


def test_xray_is_a_third_source_and_the_speed_report(client):
    now = int(time.time())
    ts = (now - 600) // 60 * 60
    with db.tx() as conn:
        db.add_traffic(conn, ts, "erin", 10, 3_000_000, "xray")
        db.add_traffic(conn, ts - 60, "erin", 10, 1_000_000, "xray")
        db.add_traffic(conn, ts, "erin", 20, 500, "vpn")             # not a busy minute
    try:
        data = client.get("/api/overview?range=week").json()
        t = data["totals"]
        assert t["xray"] == {"bytes_in": 20, "bytes_out": 4_000_000} and t["xray_clients"] >= 1
        assert t["bytes_out"] == t["vpn"]["bytes_out"] + t["relay"]["bytes_out"] + t["xray"]["bytes_out"]
        point = next(p for p in data["hour"] if p["ts"] == ts)
        assert point["xray_out"] == 3_000_000 and point["vpn_out"] >= 500   # Xray is not counted as OpenVPN
        sp = client.get("/api/statistics").json()["speed"]
        assert sp["busy_bytes"] == 1_000_000
        assert sp["sources"]["xray"]["minutes"] >= 2 and sp["sources"]["xray"]["peak"] >= 3_000_000
        erin = [c for c in sp["clients"] if c["client"] == "erin"]
        assert erin == [{"client": "erin", "source": "xray", "minutes": 2, "bytes": 4_000_000, "peak": 3_000_000}]
    finally:
        db.execute("DELETE FROM traffic_minute WHERE client_name = 'erin'")


def test_events_of_one_client(client):
    db.add_event("note_changed", "dave", "admin", "x")
    db.add_event("note_changed", "alice", "admin", "y")
    rows = client.get("/api/events?name=dave").json()["events"]
    assert rows and {r["client_name"] for r in rows} == {"dave"}
    assert client.get("/api/events?name=../x").status_code in (400, 422)
