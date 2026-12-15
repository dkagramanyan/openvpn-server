"""Why the relay policy refused a credential (5.4): the reason, the client, the rejections list."""
from app import relay, relay_history
from app.core import db

from .env import H, download


def test_check_names_the_reason_and_only_a_known_client(client, configured):
    _, token = download(client)
    policy, why, name = relay.check(db, token)
    assert policy["client"] == "alice" and (why, name) == ("", "alice")
    assert relay.check(db, "Basic alice") == (None, "malformed", "")
    assert relay.check(db, "Bearer alice") == (None, "malformed", "")
    assert relay.check(db, "Bearer alice:wrong") == (None, "wrong_secret", "alice")
    # A name this server does not know never comes back.
    assert relay.check(db, "Bearer made-up-name:secret") == (None, "unknown_credential", "")
    assert client.put("/api/clients/alice/suspend", json={"suspended": True}, headers=H).status_code == 200
    try:
        assert relay.check(db, token) == (None, "suspended", "alice")
    finally:
        client.put("/api/clients/alice/suspend", json={"suspended": False}, headers=H)
    assert client.put("/api/relay/settings", json={"enabled": False}, headers=H).status_code == 200
    assert relay.check(db, token) == (None, "relay_off", "alice")
    assert relay.authorize(db, token) is None
    response = client.post("/api/relay/authorize", headers={"Authorization": token})
    assert response.status_code == 403
    assert response.json() == {"detail": "Relay access denied", "reason": "relay_off", "client": "alice"}


def test_refusals_join_the_rejections_once(client):
    def event(seq, **fields):
        return {"seq": seq, "id": seq, "ts": 1_900_000_000 + seq, "kind": "denied", "reason": "authorization_denied",
                "remote": "203.0.113.7:51000", **fields}
    events = [event(1, deny_reason="suspended", deny_client="alice"),
              event(2, deny_reason="unknown_credential"),
              event(3, remote="[2001:db8::7]:443", deny_reason="certificate_renewed", deny_client="alice"),
              event(4),                                          # no credential the policy read: a scanner
              {**event(5, deny_reason="suspended"), "kind": "closed"}]
    try:
        db.set_setting("relaydeny", "")
        assert relay_history.record_denials(db, events, "a") == 3
        assert relay_history.record_denials(db, events, "a") == 0          # the next poll, or a restart of this service: nothing new
        assert relay_history.record_denials(db, events[:1], "b") == 1      # another relay process numbers from 1 again
        rows = {(r["client"], r["reason"], r["address"]): r["count"] for r in db.rejections(1_900_000_000, None)}
        assert rows == {("alice", "relay: suspended", "203.0.113.7"): 2,
                        ("", "relay: unknown profile", "203.0.113.7"): 1,
                        ("alice", "relay: profile older than the certificate", "2001:db8::7"): 1}
        assert [r["reason"] for r in db.rejections(1_900_000_000, "alice")] == [
            "relay: profile older than the certificate", "relay: suspended"]
    finally:
        db.execute("DELETE FROM rejections WHERE last_ts >= 1900000000")
