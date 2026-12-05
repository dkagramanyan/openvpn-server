#!/usr/bin/env python3
"""Move the server's state from the checkout root (3.x) into data/ (4.0).

Run it once with the stack stopped, as root (the containers made most of these files):

    docker compose down
    sudo python3 scripts/move-to-data.py

Before 4.0 the containers mounted the whole checkout as /etc/openvpn, so everything in the root
that is not code is state: the PKI, profiles, server.conf, config/, the 3x-ui database, backups,
logs, and fw-rules.sh and config/easy-rsa.vars as edited in the web UI. Each is renamed into
data/ (same file system: nothing is copied, owners and modes stay). A name already in data/ is
never overwritten; the script stops and says which. Run again, it goes on where it stopped.

It also works on a 3.x checkout before git pull: the two tracked files it moves are then deleted
by the pull, which keeps the moved copies.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

# The checkout's own files (4.0 and 3.x names), which stay where they are.
CODE = {".git", ".github", "services", "scripts", "tests", "data", "logs", "docker-compose.yml", "README.md",
        "CHANGELOG.md", "LICENSE", ".gitignore", ".dockerignore", ".env.example",
        "bin", "ui", "relay", "signer", "postgres", "Dockerfile", "docker-entrypoint.sh", "backup.sh",
        "server.conf.example"}
# Folders Compose mounts from data/: made empty when the old root had none.
MOUNTED = ("log", "pki", "guests", "suspended", "xui", "config/network", "config/acme", "relay-tls")


def is_host_file(name: str) -> bool:
    return name == ".env" or name.startswith(".env-") or name.startswith(".env.")    # the checkout's settings


def running(root: Path) -> list[str]:
    try:
        out = subprocess.run(["docker", "compose", "ps", "-q"], cwd=root, capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return []
    return out.stdout.split() if out.returncode == 0 else []


def database_project() -> set[str]:
    """Compose projects that have the database volume (postgres-data) on this host."""
    try:
        out = subprocess.run(["docker", "volume", "ls", "--filter", "label=com.docker.compose.volume=postgres-data",
                              "--format", '{{.Label "com.docker.compose.project"}}'], capture_output=True, text=True, timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return set()
    return set(out.stdout.split()) if out.returncode == 0 else set()


def keep_project_name(env: Path) -> None:
    """3.x had no project name in docker-compose.yml: the folder's name named the database volume.
    4.0 names it openvpn-server; an existing database under another name keeps being used."""
    text = env.read_text() if env.is_file() else ""
    if re.search(r"(?m)^\s*COMPOSE_PROJECT_NAME\s*=", text):
        return
    projects = database_project()
    if not projects or "openvpn-server" in projects:
        return
    if len(projects) > 1:
        raise SystemExit("More than one database volume (" + ", ".join(sorted(projects)) + "): set COMPOSE_PROJECT_NAME "
                         "in .env to the one of this server, then run again")
    with env.open("a") as stream:           # in place: owner and mode stay
        stream.write(("" if not text or text.endswith("\n") else "\n") + f"COMPOSE_PROJECT_NAME={projects.pop()}\n")
    print("COMPOSE_PROJECT_NAME in .env: the database volume keeps its name")


def plan(root: Path) -> list[str]:
    return sorted(entry.name for entry in root.iterdir() if entry.name not in CODE and not is_host_file(entry.name))


def move(root: Path, dry_run: bool = False) -> list[str]:
    data = root / "data"
    done = []
    for name in plan(root):
        source, target = root / name, data / name
        if source.is_symlink():
            raise SystemExit(f"{name} is a symbolic link: move it by hand")
        if name == "config" and target.is_dir():
            # config/ may be half moved: take what is left, one entry at a time.
            for entry in sorted(source.iterdir()):
                if (target / entry.name).exists() or (target / entry.name).is_symlink():
                    raise SystemExit(f"config/{entry.name} is in both the root and data/: compare them, keep one, run again")
                if not dry_run:
                    entry.rename(target / entry.name)
                done.append("config/" + entry.name)
            if not dry_run:
                source.rmdir()
            continue
        if target.exists() or target.is_symlink():
            if source.is_dir() and not any(source.iterdir()):
                if not dry_run:
                    source.rmdir()
                continue
            raise SystemExit(f"{name} is in both the root and data/: compare them, keep one, run again")
        if not dry_run:
            data.mkdir(exist_ok=True)
            source.rename(target)
        done.append(name)
    return done


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1], help="the checkout (default: this one)")
    parser.add_argument("--dry-run", action="store_true", help="only list what would move")
    args = parser.parse_args()
    root = args.repo.resolve()
    if not (root / "docker-compose.yml").is_file():
        raise SystemExit(f"{root} is not the checkout (no docker-compose.yml)")
    if (containers := running(root)) and not args.dry_run:
        raise SystemExit(f"{len(containers)} containers of this stack are running: docker compose down first")
    try:
        for name in move(root, args.dry_run):
            print(("would move " if args.dry_run else "moved ") + name + " -> data/" + name)
    except PermissionError as exc:
        raise SystemExit(f"{exc.filename}: permission denied. Run it with sudo; it stops where it is and goes on when run again")
    if args.dry_run:
        return 0
    data = root / "data"
    # The relay's certificate folder moved with the rest: follow it in .env (only the old default).
    env = root / ".env"
    if env.is_file():
        text = env.read_text()
        moved = re.sub(r"(?m)^APPLE_RELAY_TLS_DIR=(['\"]?)\./relay-tls/?\1[ \t]*$", "APPLE_RELAY_TLS_DIR=./data/relay-tls", text)
        if moved != text:
            with env.open("w") as stream:        # in place: owner and mode stay
                stream.write(moved)
            print("APPLE_RELAY_TLS_DIR in .env -> ./data/relay-tls")
    keep_project_name(env)
    for name in MOUNTED:
        (data / name).mkdir(parents=True, exist_ok=True)
    # data/ itself belongs to the checkout's owner, like the root did; what is inside keeps its owner.
    owner = root.stat()
    if os.geteuid() == 0 and owner.st_uid != 0 and data.stat().st_uid == 0:
        os.chown(data, owner.st_uid, owner.st_gid)
    left = [name for name in ("bin", "ui", "relay", "signer", "postgres") if (root / name).is_dir()]
    if left and (root / "services").is_dir():
        print("Left in place (code folders of 3.x with only untracked files, safe to delete): " + ", ".join(left))
    print("Done. Next: git pull (if not yet), then docker compose up -d --build --remove-orphans")
    return 0


if __name__ == "__main__":
    sys.exit(main())
