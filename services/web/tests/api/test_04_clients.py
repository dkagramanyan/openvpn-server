"""OpenVPN and the relay together: sessions, periods, sections, share links."""
import json
import plistlib

from app import relay
from app.core import db

from .env import TMP, H, download, issue, relay_session


def relay_event(identifier, name, session, now, **changes):
    row = dict(id=identifier, seq=identifier, session_id=session, ts=now - 30, kind="closed", client=name, protocol="TCP",
               transport="http3", target=f"site{identifier}.example:443", reason="connection_closed", status=200,
               duration_ms=900, bytes_up=10, bytes_down=20)
    return {**row, **changes}


def test_relay_only_client_is_online_active_and_listed_with_its_sessions(client, monkeypatch):
    import time

    from app import relay_history, relay_services
    from app.core import collector
    issue(TMP / "pki", "carol", "client", "20260101000000Z", "20360101000000Z")
    now = int(time.time())
    relay_history.record(db, dict(ready=True, instance="u1", sessions=[relay_session("u1:1", "carol", now)]), now=now)
    assert relay_history.record_flows(db, "u1", [relay_event(1, "carol", "u1:1", now),
                                                 relay_event(2, "carol", "u1:1", now, kind="denied", reason="destination_denied",
                                                             target="printer.lan:631")], now=now) == 2
    live = dict(client="carol", guest=False, active=2, tcp=1, udp=1, destinations=2, bytes_up=1000, bytes_down=5000,
                rate_up=10.0, rate_down=50.0)
    collector.set_relay([live], True)
    monkeypatch.setattr(relay_services, "runtime_status", lambda client=None, since=None: {
        "ready": True, "active": [{"client": "carol", "target": "open.example:443", "ts": now},
                                  {"client": "alice", "target": "other.example:443", "ts": now}]})
    try:
        rows = {r["name"]: r for r in client.get("/api/clients?range=today").json()["clients"]}
        carol = rows["carol"]
        assert carol["online"] and carol["online_via"] == ["relay"] and carol["relay_live"]["active"] == 2
        assert carol["traffic"] == {"bytes_in": 1000, "bytes_out": 5000, "vpn": {"bytes_in": 0, "bytes_out": 0},
                                    "relay": {"bytes_in": 1000, "bytes_out": 5000}}      # relay up = in, down = out
        assert carol["total"]["sessions"] == 1 and carol["total"]["relay_sessions"] == 1 and carol["total"]["vpn_visits"] == 0
        assert carol["total"]["last_seen"] == now and carol["total"]["bytes_out"] == 5000
        assert not rows["alice"]["online"] and rows["alice"]["online_via"] == []

        data = client.get("/api/overview?range=today").json()
        assert data["live"]["relay"] == [live] and data["live"]["relay_ready"] is True and data["live"]["clients"] == []
        totals = data["totals"]
        assert totals["relay"] == {"bytes_in": 1000, "bytes_out": 5000} and totals["relay_clients"] == 1
        assert totals["clients"] >= 1 and totals["relay_sessions"] == 1
        assert totals["bytes_out"] == totals["vpn"]["bytes_out"] + 5000
        assert {"name": "carol", "bytes_in": 1000, "bytes_out": 5000, "vpn": {"bytes_in": 0, "bytes_out": 0},
                "relay": {"bytes_in": 1000, "bytes_out": 5000}} in data["top"]
        assert sum(p["relay_out"] for p in data["series"]) == 5000 and sum(p["relay_in"] for p in data["hour"]) == 1000
        assert data["start"] < now < data["end"] and data["bucket"] == 600
        series = client.get("/api/traffic?range=today&name=carol").json()
        assert series["totals"]["relay"]["bytes_out"] == 5000 and series["totals"]["vpn"]["bytes_out"] == 0

        only = client.get("/api/sessions?via=relay&name=carol").json()
        assert only["total"] == 1
        session = only["sessions"][0]
        assert (session["via"], session["client_name"], session["transport"], session["state"]) == ("relay", "carol", "http3", "active")
        assert (session["bytes_in"], session["bytes_out"], session["connections"], session["open"], session["denied"]) == (1000, 5000, 5, 2, 1)
        assert client.get("/api/sessions?via=relay&name=alice").json()["total"] == 0
        assert client.get("/api/sessions?via=relay&active=true").json()["total"] == 1
        both = client.get("/api/sessions?via=all&merge=true").json()
        assert both["total"] == client.get("/api/sessions?merge=true").json()["total"] + client.get("/api/sessions?via=relay").json()["total"]
        assert {s["via"] for s in both["sessions"]} == {"vpn", "relay"}
        starts = [s["connected_at"] for s in both["sessions"]]
        assert starts == sorted(starts, reverse=True)
        page = client.get("/api/sessions?via=all&merge=true&limit=1&offset=1").json()["sessions"]
        assert page == both["sessions"][1:2]
        assert client.get("/api/sessions?via=bogus").status_code == 400

        detail = client.get("/api/clients/carol").json()
        assert [s["via"] for s in detail["sessions"]] == ["relay"] and sum(p["relay_out"] for p in detail["daily"]) == 5000
        log = client.get("/api/clients/carol/relay-flows").json()
        assert log["total"] == 2 and log["retention_days"] == 7 and log["ready"] is True
        assert {f["target"] for f in log["flows"]} == {"site1.example:443", "printer.lan:631"}
        assert [f["target"] for f in log["active"]] == ["open.example:443"]          # never another client's
        assert client.get("/api/clients/carol/relay-flows?q=printer").json()["total"] == 1
        assert len(client.get("/api/clients/carol/relay-flows?limit=1&offset=1").json()["flows"]) == 1
        assert client.get("/api/clients/alice/relay-flows").json()["total"] == 0
        assert client.get("/api/clients/bad%20name/relay-flows").status_code == 400
    finally:
        collector.set_relay([], False)


def test_calendar_periods_reach_every_period_endpoint(client):
    for name in ("today", "yesterday", "week", "month", "last_month", "all", "24h", "7d", "30d", "90d"):
        for path in ("/api/overview", "/api/clients", "/api/connections", "/api/traffic"):
            response = client.get(f"{path}?range={name}&tz=10800")
            assert response.status_code == 200, (path, name, response.text)
            data = response.json()
            assert data["range"] == name and data["start"] < data["end"] and data["bucket"] in (600, 3600, 86400)
    custom = client.get("/api/overview?range=custom&from=2026-11-01&to=2026-11-03&tz=10800").json()
    assert custom["end"] - custom["start"] == 3 * 86400 and custom["start"] % 86400 == 86400 - 10800
    assert custom["bucket"] in (3600, 86400) and len(custom["series"]) * custom["bucket"] == 3 * 86400
    assert client.get("/api/overview?range=custom&from=2026-11-03&to=2026-11-01").status_code == 400
    assert client.get("/api/clients?range=custom").status_code == 400
    assert client.get("/api/traffic?range=bogus").status_code == 400


def test_http3_is_in_every_profile_when_the_relay_serves_it_and_installed_profiles_keep_working(client, configured, monkeypatch):
    from app.settings import settings
    monkeypatch.setattr(settings, "relay_transport", "http2")
    before = client.post("/api/clients/alice/relay.mobileconfig", headers=H).content
    profile, token = download(client)
    endpoint = profile["PayloadContent"][0]["Relays"][0]
    assert list(endpoint) == ["HTTP2RelayURL", "AdditionalHTTPHeaderFields"]      # an HTTP/2-only relay: 2.2's profile
    assert client.get("/api/relay/settings").json()["http3"] is False
    # The relay serves both (the default): every profile carries HTTP/3 first, HTTP/2 as the fallback.
    monkeypatch.setattr(settings, "relay_transport", "http2+http3")
    assert client.get("/api/relay/settings").json()["http3"] is True
    dual, dual_token = download(client)
    both = dual["PayloadContent"][0]["Relays"][0]
    assert list(both) == ["HTTP3RelayURL", "HTTP2RelayURL", "AdditionalHTTPHeaderFields"]
    assert both["HTTP3RelayURL"] == both["HTTP2RelayURL"] == endpoint["HTTP2RelayURL"]
    assert dual_token == token                                                     # the installed credential
    for key in ("PayloadIdentifier", "PayloadUUID"):
        assert dual[key] == profile[key] and dual["PayloadContent"][0][key] == profile["PayloadContent"][0][key]
    # The old switch, saved off by 2.3, no longer takes HTTP/3 out.
    db.set_setting("apple_relay", json.dumps({"enabled": True, "url": configured["url"], "http3": False}))
    assert list(download(client)[0]["PayloadContent"][0]["Relays"][0])[0] == "HTTP3RelayURL"
    # The profile installed before still authorizes, and the policy is what it was.
    policy = client.post("/api/relay/authorize", headers={"Authorization": token}).json()
    assert policy["client"] == "alice" and policy["url"] == configured["url"]
    monkeypatch.setattr(settings, "relay_transport", "http2")
    assert client.post("/api/clients/alice/relay.mobileconfig", headers=H).content == before


def test_traffic_by_section_reports_and_router_settings(client, monkeypatch, tmp_path):
    import time

    from app import sections
    now = int(time.time())
    h = now - now % 3600
    with db.tx() as conn:
        for name, source, section, bi, bo in (("alice", "vpn", "youtube", 10, 1000), ("bob", "relay", "youtube", 5, 500),
                                              ("alice", "vpn", "", 1, 100)):
            conn.execute("INSERT INTO section_traffic (ts, client_name, source, section, bytes_in, bytes_out, flows) "
                         "VALUES (?, ?, ?, ?, ?, ?, 1) ON CONFLICT DO NOTHING", (h, name, source, section, bi, bo))
        conn.execute("INSERT INTO section_domains (ts, client_name, source, section, domain, bytes_in, bytes_out, flows) "
                     "VALUES (?, 'alice', 'vpn', 'youtube', 'www.youtube.com', 10, 1000, 1) ON CONFLICT DO NOTHING", (h,))
    every = client.get("/api/sections?range=today&tz=0").json()
    assert {"range", "start", "end", "sections", "unknown_share", "router"} <= set(every)
    youtube = next(s for s in every["sections"] if s["section"] == "youtube")
    assert youtube["bytes_out"] >= 1500 and {c["name"] for c in youtube["clients"]} >= {"alice", "bob"}
    alice = client.get("/api/clients/alice/sections?range=week&tz=0").json()
    yt = next(s for s in alice["sections"] if s["section"] == "youtube")
    assert yt["domains"][0]["domain"] == "www.youtube.com" and "clients" not in yt
    assert all(s["section"] != "" or s["vpn"]["bytes_out"] >= 100 for s in alice["sections"])
    assert client.get("/api/clients/..%2Fx/sections").status_code in (400, 404)

    # Router: an address, a key whose private half never leaves the server, a test call.
    monkeypatch.setattr(sections, "router_dir", lambda: tmp_path / "router")
    assert client.put("/api/router", json={"address": "root@host;reboot"}, headers=H).status_code == 400
    r = client.put("/api/router", json={"address": "171.134.51.1"}, headers=H).json()
    # saving the address makes the key, and the command for the router's terminal is ready
    assert r["address"] == "root@171.134.51.1" and r["key"] is True
    assert r["command"].startswith("sed -i ") and f"echo '{r['line']}' >> /etc/dropbear/authorized_keys" in r["command"]
    r = client.put("/api/router", json={"address": "171.134.51.1"}, headers=H)
    assert r.status_code == 200 and r.json()["line"].startswith('restrict,command="/usr/bin/podkop-agent --sections-only" ssh-ed25519 ')
    assert "PRIVATE" not in r.text
    assert client.post("/api/router/key", json={}, headers=H).status_code == 409
    assert client.post("/api/router/key", json={"replace": True}, headers=H).json()["line"] != r.json()["line"]
    monkeypatch.setattr(sections, "ssh_call", lambda address, request: {"boot_id": "b", "sections": ["youtube", "main"],
                                                                         "subnets": ["1.2.3.0/24"], "domains": {}, "addresses": {}})
    assert client.post("/api/router/test", headers=H).json() == {"ok": True, "agent": None, "sections": ["youtube", "main"], "subnets": 1, "boot_id": True}

    def refuse(address, request):
        raise sections.SectionsUnavailable("router refused the call: Permission denied")
    monkeypatch.setattr(sections, "ssh_call", refuse)
    assert client.post("/api/router/test", headers=H).json() == {"ok": False, "error": "router refused the call: Permission denied"}
    assert client.put("/api/router", json={"address": ""}, headers=H).json()["address"] == ""


def test_relay_share_link_is_single_use(client, configured):
    from app.core import limiter
    assert client.post("/api/clients/alice/share", json={"kind": "other"}, headers=H).status_code == 422
    r = client.post("/api/clients/alice/share", json={"hours": 2, "kind": "relay"}, headers=H)
    assert r.status_code == 200, r.text
    link = r.json()
    assert link["kind"] == "relay" and link["import_url"] == "" and "<svg" in link["qr_svg"]
    path = "/p/" + link["url"].rsplit("/p/", 1)[1]
    cookies = dict(client.cookies)
    client.cookies.clear()
    try:
        page = client.get(path)
        assert page.status_code == 200 and "openvpn://" not in page.text and f'href="{link["url"]}/download"' in page.text
        r = client.get(path + "/download")
        assert r.status_code == 200 and r.headers["content-type"] == "application/x-apple-aspen-config"
        assert 'filename="alice-relay.mobileconfig"' in r.headers["content-disposition"]
        assert plistlib.loads(r.content)["PayloadContent"][0]["Relays"]
        # iOS fetches a profile twice (Safari, then the installer): the same file for a few minutes...
        again = client.get(path + "/download")
        assert again.status_code == 200 and again.content == r.content
        assert client.get(path).status_code == 200
        # ...then the link is dead.
        db.execute("UPDATE share_tokens SET served_until = 1")
        assert client.get(path + "/download").status_code == 404 and client.get(path).status_code == 404
    finally:
        limiter._state.clear()
        client.cookies.update(cookies)


def test_relay_share_link_needs_the_relay_enabled(client):
    old = relay.get_settings(db)
    db.set_setting("apple_relay", json.dumps({**old, "enabled": False}))
    try:
        r = client.post("/api/clients/alice/share", json={"kind": "relay"}, headers=H)
        assert r.status_code == 400 and "relay" in r.json()["detail"]
    finally:
        db.set_setting("apple_relay", json.dumps(old))


def test_share_links_use_the_public_website_hostname(client, monkeypatch):
    from app import network
    from app.settings import settings
    monkeypatch.setattr(settings, "profile_base_url", "")
    monkeypatch.setattr(network, "get_settings", lambda db=None: {"gateway": {"openvpn_host": "openvpn.example.test"}})
    link = client.post("/api/clients/alice/share", json={}, headers=H).json()
    assert link["url"].startswith("https://openvpn.example.test/p/") and link["public"] is True
    monkeypatch.setattr(network, "get_settings", lambda db=None: {"gateway": {"openvpn_host": ""}})
    link = client.post("/api/clients/alice/share", json={}, headers=H).json()
    assert link["url"].startswith("http://testserver/p/") and link["public"] is False
    monkeypatch.setattr(settings, "profile_base_url", "https://vpn.example.test")
    assert client.post("/api/clients/alice/share", json={}, headers=H).json()["url"].startswith("https://vpn.example.test/p/")
