"""Stored log lines of OpenVPN, its 2FA check, the relay and 3x-ui, filtered by time (5.6)."""
import time

from app import relay_services, xray
from app.core import collector, db
from app.db import LOG_RETENTION
from app.pki import PkiError
from app.relay_history import store_log as store_relay_log

from .env import TMP


def lines(source):
    return [r["line"] for r in db.logs([source], limit=5000)]


def test_openvpn_lines_are_stored_without_the_polling(client):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(TMP / "log" / "openvpn.log", "a") as fh:
        # The first "\n" ends the half line an earlier test left.
        fh.write(f"\n{stamp} MANAGEMENT: CMD 'status 3'\n{stamp} MANAGEMENT: Client connected from [AF_INET]127.0.0.1:1\n"
                 f"{stamp} MANAGEMENT: CMD 'kill carl'\n{stamp} carl/udp4:203.0.113.9:1 stored line\nhalf a line")
    with open(TMP / "log" / "oath.log", "a") as fh:
        fh.write(f"{stamp} 2FA OK user='alice'\n")
    collector.read_logs()
    collector.read_logs()                       # nothing new: nothing stored twice
    stored = lines("openvpn")
    assert stored[-2:] == [f"{stamp} MANAGEMENT: CMD 'kill carl'", f"{stamp} carl/udp4:203.0.113.9:1 stored line"]
    assert not any("CMD 'status 3'" in s or "Client connected" in s or "half a line" in s for s in stored)
    assert lines("oath")[-1] == f"{stamp} 2FA OK user='alice'"
    row = db.logs(["openvpn"], q="STORED LINE")[-1]           # the search ignores case
    assert row["ts"] == int(time.mktime(time.strptime(stamp, "%Y-%m-%d %H:%M:%S")))   # the line's own time


def test_a_nul_byte_does_not_stop_the_log_reader(client):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with open(TMP / "log" / "openvpn.log", "a") as fh:
        fh.write(f"\n\x00\x00\x00\n{stamp} after\x00 the crash\n")
    collector.read_logs()
    collector.read_logs()
    assert lines("openvpn")[-1] == f"{stamp} after the crash"
    assert db.logs(["openvpn"], q="\x00crash")                # a NUL in the search is ignored too


def test_relay_lines_are_read_once_per_relay_process(client, monkeypatch):
    asked, answers = [], []

    def runtime_log(after):
        asked.append(after)
        return answers.pop(0)
    monkeypatch.setattr(relay_services, "runtime_log", runtime_log)
    db.set_setting("logpos:relay", "")
    answers[:] = [{"instance": "a", "next": 2, "lines": [{"seq": 1, "ts": 100, "line": "r1"}, {"seq": 2, "ts": 101, "line": "r2"}]}]
    store_relay_log(db)
    answers[:] = [{"instance": "a", "next": 3, "lines": [{"seq": 3, "ts": 102, "line": "r3"}]}]
    store_relay_log(db)
    # A new relay process numbers from 1 again: everything it still holds is new.
    answers[:] = [{"instance": "b", "next": 1, "lines": []}, {"instance": "b", "next": 1, "lines": [{"seq": 1, "ts": 103, "line": "b1"}]}]
    store_relay_log(db)
    assert asked == [0, 2, 3, 0]
    assert [(r["ts"], r["line"]) for r in db.logs(["relay"], since=100)] == [(100, "r1"), (101, "r2"), (102, "r3"), (103, "b1")]
    assert db.get_setting("logpos:relay") == "b 1"


def test_xui_lines_are_the_ones_after_the_last_stored(client, monkeypatch):
    log = ["x1", "x2"]
    monkeypatch.setattr(xray, "panel_log", lambda n: "\n".join(log))
    xray.store_log(db)
    log[:] = ["x1", "x2", "x3", "x4"]
    xray.store_log(db)
    xray.store_log(db)                          # nothing new
    log[:] = ["y1"]                             # 3x-ui restarted: the last stored line is gone
    xray.store_log(db)
    assert lines("xui")[-5:] == ["x1", "x2", "x3", "x4", "y1"]

    def down(n):
        raise PkiError("3x-ui is not reachable")
    monkeypatch.setattr(xray, "panel_log", down)
    try:
        xray.store_log(db)
    except PkiError:
        pass


def test_time_range_search_download_and_retention(client):
    with db.tx() as conn:
        db.add_logs(conn, "relay", [(1000 + i, f"range {i}") for i in range(10)])
    get = lambda qs: client.get("/api/logs?source=relay&q=range+&" + qs).json()        # noqa: E731
    assert [r["line"] for r in get("limit=3")][-3:] == ["range 7", "range 8", "range 9"]      # the newest, oldest first
    assert [r["line"] for r in get("since=1002&limit=10")][:2] == ["range 2", "range 3"]
    assert [r["line"] for r in get("since=1002&limit=10")][-1] == "range 9"
    assert [r["line"] for r in get("since=1002&until=1004")] == ["range 2", "range 3", "range 4"]
    assert [r["line"] for r in get("until=1001")] == ["range 0", "range 1"]
    text = client.get("/api/logs.txt?source=relay&q=range+&since=1003&until=1003")
    assert text.headers["content-disposition"].startswith('attachment; filename="relay-log-')
    assert text.text.endswith("  range 3\n") and text.text.count("\n") == 1
    assert client.get("/api/logs?source=relay,secrets").status_code == 400
    assert client.get("/api/logs?source=").status_code == 400
    now = int(time.time())
    with db.tx() as conn:
        db.add_logs(conn, "xui", [(now - LOG_RETENTION - 10, "too old"), (now, "kept")])
    db.rollup(now)
    assert "too old" not in lines("xui") and "kept" in lines("xui") and not db.logs(["relay"], q="range ")


def test_two_logs_without_a_search_are_one_list_by_time(client):
    with db.tx() as conn:
        db.add_logs(conn, "openvpn", [(1_800_000_000 + i, f"vpn {i}") for i in (0, 2, 4)])
        db.add_logs(conn, "oath", [(1_800_000_000 + i, f"otp {i}") for i in (1, 3)])
    try:
        get = lambda qs: [r["line"] for r in client.get("/api/logs?source=openvpn,oath&" + qs).json()]  # noqa: E731
        assert get("since=1800000000&limit=10") == ["vpn 0", "otp 1", "vpn 2", "otp 3", "vpn 4"]
        both = lambda **kw: [r["line"] for r in db.logs(["openvpn", "oath"], **kw)]                   # noqa: E731
        assert both(since=1_800_000_001, limit=2) == ["otp 1", "vpn 2"]               # the first ones from "since"
        assert both(until=1_800_000_004, limit=3) == ["vpn 2", "otp 3", "vpn 4"]      # the newest up to "until"
        assert get("since=1800000001&until=1800000003") == ["otp 1", "vpn 2", "otp 3"]
    finally:
        db.execute("DELETE FROM service_logs WHERE ts BETWEEN 1800000000 AND 1800000004")


def test_logs_need_an_admin_session(client):
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        assert client.get("/api/logs?source=relay").status_code == 401
        assert client.get("/api/logs.txt?source=relay").status_code == 401
    finally:
        client.cookies.update(cookies)
