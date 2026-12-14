"""PostgreSQL snapshots: dump the database, and restore a dump into an empty one."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess

import psycopg

from .db import Database, SCHEMA, connection_parameters
from .settings import settings

TABLES = tuple(re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", SCHEMA))


def client_environment(dsn=""):
    env = os.environ.copy()
    params = connection_parameters(dsn)
    for name in ("host", "hostaddr", "port", "dbname", "user", "password", "sslmode", "sslcert", "sslkey", "sslrootcert", "sslcrl", "connect_timeout", "passfile"):
        if name in params:
            env["PG" + ("DATABASE" if name == "dbname" else name.upper())] = str(params[name])
    return env


def dump_postgres(path: Path | None, dsn=None, schema=None):
    args = ["pg_dump", "--format=custom", "--no-owner", "--no-privileges", "--schema", schema or settings.database_schema,
            # log lines are not kept in backups (the table is, empty)
            f"--exclude-table-data={schema or settings.database_schema}.service_logs"]
    if path: args += ["--file", str(path)]
    subprocess.run(args, env=client_environment(settings.database_url if dsn is None else dsn),
                   check=True, stderr=subprocess.PIPE)
    if path: path.chmod(0o600)



def empty_database(db):
    return not any(db.one(f"SELECT 1 FROM {table} LIMIT 1") for table in TABLES)


def restore_dump(path: Path, db: Database):
    if not empty_database(db):
        if db.get_setting("migration:postgres_dump") is not None:
            return {"already_imported": True}
        raise ValueError("PostgreSQL contains application data; restore requires an empty target")
    # Schema is initialized by Database. Restore data and sequence values only.
    subprocess.run(["pg_restore", "--data-only", "--no-owner", "--no-privileges", "--exit-on-error", "--single-transaction",
                    "--dbname", connection_parameters(db.dsn).get("dbname", "openvpn"), str(path)],
                   env=client_environment(db.dsn), check=True, capture_output=True)
    db.set_setting("migration:postgres_dump", "1")
    return {"restored": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("restore", "dump"), default="restore", nargs="?")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "dump":
            if not args.output and not args.stdout: parser.error("dump requires --output or --stdout")
            dump_postgres(args.output)
            if not args.stdout: print("PostgreSQL snapshot created")
            return
        db = Database(settings.database_url, schema=settings.database_schema)
        dump = settings.openvpn_dir / "db/openvpn-ui.pgdump"
        result = restore_dump(dump, db) if dump.exists() else {"fresh_install": True}
        print(json.dumps(result))  # Counts only, never account data or credentials.
    except (OSError, ValueError, psycopg.Error, subprocess.SubprocessError):
        parser.exit(1, "Database restore failed; original state was retained. Check target readiness and use an empty application database.\n")


if __name__ == "__main__":
    main()
