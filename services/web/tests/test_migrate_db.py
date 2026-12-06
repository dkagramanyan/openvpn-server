"""pg_dump snapshot and its restore into an empty database."""
import json
import uuid

import psycopg
from psycopg import sql

from app import auth
from app.db import Database as PostgresDatabase, connection_parameters
from app.migrate_db import TABLES, dump_postgres, restore_dump
from pg_fixture import Database


def seeded():
    db = Database()
    db.execute("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
               ("operator", auth.hash_password("existing-password"), 100))
    db.set_setting("relay_client:alice", json.dumps({"serial": "ABCD", "secret": "existing-relay-secret"}))
    db.set_setting("apple_relay", '{"enabled":true,"url":"https://relay.example.com:8443"}')
    db.execute("INSERT INTO clients (name, note, created_at, telegram) VALUES ('alice', ?, 100, 'alice_tg')", ("Дом '50%' ?",))
    db.execute("INSERT INTO vpn_sessions (client_name, real_address, connected_at, last_seen, bytes_in, bytes_out, proto, grp) "
               "VALUES ('alice', 'udp4:203.0.113.1:1234', 100, 120, 4294967297, 8589934593, 'udp', 1)")
    with db.tx() as conn:
        db.add_traffic(conn, 120, "alice", 4294967297, 8589934593)
    db.execute("INSERT INTO share_tokens (token_hash, client_name, created_at, expires_at, kind, label) "
               "VALUES ('share', 'alice', 100, 9000000000, 'relay', 'phone')")
    return db


def test_postgres_dump_can_restore_to_empty_database_and_preserves_data(tmp_path):
    db = seeded()
    from app import relay_history
    relay_history.record(db, {'ready': True, 'sessions': [dict(id='boot:1', client='alice', credential_id='hash',
        transport='http2', started_at=100, last_seen=200, active=0, accepted=30, denied=1, failed=2,
        bytes_up=4294967297, bytes_down=8589934593, uncounted_flows=0)]}, now=200)
    dump = tmp_path / 'snapshot.pgdump'
    dump_postgres(dump, db.dsn, db.schema)
    assert dump.stat().st_mode & 0o777 == 0o600
    # pg_dump records the schema name: use another database with the same schema.
    params = connection_parameters(db.dsn)
    name = 'restore_' + uuid.uuid4().hex
    with psycopg.connect(**params, autocommit=True) as admin:
        admin.execute(sql.SQL('CREATE DATABASE {}').format(sql.Identifier(name)))
    target = None
    try:
        target = PostgresDatabase(psycopg.conninfo.make_conninfo(**{**params, 'dbname': name}), schema=db.schema)
        assert restore_dump(dump, target) == {'restored': True}
        for table in TABLES:
            clause = " WHERE key != 'migration:postgres_dump'" if table == 'settings' else ''
            assert sorted(target.query(f'SELECT * FROM {table}' + clause), key=str) == sorted(db.query(f'SELECT * FROM {table}'), key=str)
        assert restore_dump(dump, target) == {'already_imported': True}
    finally:
        if target: target._conn().close()
        with psycopg.connect(**params, autocommit=True) as admin:
            admin.execute(sql.SQL('DROP DATABASE {} WITH (FORCE)').format(sql.Identifier(name)))


def test_a_database_of_an_earlier_release_loses_the_client_account_columns():
    db = Database()
    db.execute("ALTER TABLE users ADD COLUMN client_name TEXT, ADD COLUMN client_serial TEXT")
    again = PostgresDatabase(db.dsn, schema=db.schema)
    assert not again.query("SELECT 1 FROM information_schema.columns WHERE table_schema = ? AND table_name = 'users' "
                           "AND column_name LIKE 'client_%'", (db.schema,))
