import copy
from pg_fixture import Database
from app import relay_history


def sample(identifier='boot:1', start=1000, last=1010, **changes):
    row = dict(id=identifier, client='alice', credential_id='one', transport='http2', started_at=start,
        last_seen=last, active=1, accepted=3, denied=1, failed=0, bytes_up=100, bytes_down=200, uncounted_flows=0)
    row.update(changes)
    return dict(ready=True, instance=identifier.split(':')[0], sessions=[row])


def test_history_counts_snapshots_once_and_survives_database_reopen():
    db = Database()
    relay_history.record(db, sample(), now=1010)
    relay_history.record(db, sample(), now=1011)
    later = sample(last=1020, accepted=4, bytes_up=140, bytes_down=280, active=0)
    relay_history.record(db, later, now=1020)
    row = relay_history.sessions(db, now=1021)[0]
    assert (row['accepted'], row['bytes_up'], row['bytes_down'], row['state']) == (4, 140, 280, 'idle')
    db._conn().close()
    assert relay_history.sessions(db, now=1400)[0]['state'] == 'ended'
    assert relay_history.sessions(db, now=1400)[0]['ended_at'] == 1020


def test_restart_merges_close_visits_but_keeps_new_credentials_separate():
    db = Database()
    relay_history.record(db, sample(), now=1010)
    relay_history.record(db, sample('reboot:1', 1020, 1030), now=1030)
    rows = relay_history.sessions(db, now=1030)
    assert len(rows) == 1
    assert (rows[0]['active'], rows[0]['accepted'], rows[0]['bytes_up']) == (1, 6, 200)
    relay_history.record(db, sample('reboot:2', 1400, 1410, active=0), now=1410)
    assert len(relay_history.sessions(db, now=1410)) == 2
    relay_history.record(db, sample('reboot:3', 1411, 1412, credential_id='replacement'), now=1412)
    assert len(relay_history.sessions(db, client='alice', credential='replacement', now=1412)) == 1
    assert len(relay_history.sessions(db, client='alice', credential='one', now=1412)) == 2
    assert relay_history.sessions(db, client='bob', now=1412) == []
    assert relay_history.sessions(db, client='alice', credential='', now=1412) == []


def test_stale_live_status_expires_and_missing_backend_preserves_history():
    db = Database()
    relay_history.record(db, sample(), now=1010)
    relay_history.record(db, dict(ready=False), now=1400)
    assert relay_history.sessions(db, now=1400)[0]['active'] == 0
    assert relay_history.sessions(db, now=1400)[0]['state'] == 'ended'
    old = copy.deepcopy(sample())
    old['sessions'][0]['credential_id'] = ''
    relay_history.record(db, old, now=1400)
    assert len(relay_history.sessions(db, now=1400)) == 1


def test_archiving_reused_name_preserves_separate_relay_identity():
    db = Database()
    relay_history.record(db, sample(active=0), now=1010)
    archive = db.archive_client_history('alice')
    assert archive and relay_history.sessions(db, client='alice', now=1010) == []
    # Re-reading the old boot snapshot must not restore its old client name.
    relay_history.record(db, sample(active=0), now=1011)
    assert relay_history.sessions(db, client='alice', now=1011) == []
    assert relay_history.sessions(db, client=archive, now=1011)[0]['accepted'] == 3
    relay_history.record(db, sample('boot:2', 1020, 1030, credential_id='replacement'), now=1030)
    assert relay_history.sessions(db, client='alice', now=1030)[0]['accepted'] == 3


def test_an_unchanged_relay_status_is_not_written_again(monkeypatch):
    from app import relay_services
    db = Database()
    status = sample()
    monkeypatch.setattr(relay_services, 'runtime_status', lambda since=0: {**status, 'events': [], 'clients': []})
    writes, record = [], relay_history.record
    monkeypatch.setattr(relay_history, 'record', lambda db, status, now=None: writes.append(status) or record(db, status, now))
    collector = relay_history.RelayCollector(db)
    collector.poll()
    collector.poll()
    assert len(writes) == 1
    status = sample('reboot:1', 1020, 1030)     # a new relay process: its predecessor's sessions end
    collector.poll()
    collector.poll()
    assert len(writes) == 2
    assert {r['id']: r['active'] for r in db.query('SELECT id, active FROM relay_sessions')} == {'boot:1': 0, 'reboot:1': 1}


def test_old_relay_sessions_go_with_the_hourly_rollup():
    retention = 365 * 86400
    db = Database()
    relay_history.record(db, sample(active=0), now=1010)
    later = 1010 + retention + 100
    relay_history.record(db, sample('boot2:1', later, later), now=later)
    assert len(relay_history.sessions(db, now=later)) == 2      # recording a status never deletes
    db.rollup(later)
    assert [r['id'] for r in relay_history.sessions(db, now=later)] == ['boot2:1']
    assert db.one("SELECT 1 AS x FROM pg_indexes WHERE schemaname = ? AND indexname = 'relay_sessions_last_seen'", (db.schema,))


def test_live_relay_clients_count_their_devices(monkeypatch):
    """A device = a credential with an open flow; an unbound profile (one credential) counts once."""
    from app import relay_services
    db = Database()
    status = sample()
    status['sessions'] += [dict(status['sessions'][0], id='boot:2', credential_id='device:a'),
                           dict(status['sessions'][0], id='boot:3', credential_id='device:b', active=0)]
    status.update(events=[], clients=[{'client': 'alice', 'active': 3, 'bytes_up': 1, 'bytes_down': 2}])
    monkeypatch.setattr(relay_services, 'runtime_status', lambda since=0: status)
    seen = []
    relay_history.RelayCollector(db, lambda clients, ready: seen.append(clients)).poll()
    assert seen[-1][0]['client'] == 'alice' and seen[-1][0]['devices'] == 2


def test_the_poller_applies_the_complete_log_switch_after_a_relay_restart(monkeypatch):
    from app import relay_services
    db = Database()
    status = {**sample(), 'events': [], 'clients': [], 'debug': False}
    monkeypatch.setattr(relay_services, 'runtime_status', lambda since=0: status)
    sent = []
    monkeypatch.setattr(relay_services, 'set_runtime_debug', lambda on: sent.append(on) or True)
    collector = relay_history.RelayCollector(db)
    collector.poll()
    assert sent == []                       # off and off
    db.set_setting('relay_debug', '1')
    collector.poll()
    assert sent == [True]
    status['debug'] = True
    collector.poll()
    assert sent == [True]                   # applied: nothing more to send
    status.update(sample('reboot:1', 1020, 1030), debug=False)   # a new relay starts with it off
    collector.poll()
    assert sent == [True, True]
    del status['debug']                     # an older relay: no switch to apply
    collector.poll()
    assert sent == [True, True]
