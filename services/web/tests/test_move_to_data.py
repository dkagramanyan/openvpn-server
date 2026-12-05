"""scripts/move-to-data.py: the 3.x state in the checkout root moves into data/, code stays."""
import os
from pathlib import Path
import subprocess
import sys

SCRIPT = Path(__file__).resolve().parents[3] / "scripts/move-to-data.py"

OLD_STATE = {
    "pki/private/ca.key": "key", "pki/.gitignore": "*\n", "server.conf": "port 1194\n", "fw-rules.sh": "# mine\n",
    "config/easy-rsa.vars": "set_var EASYRSA_ALGO ec\n", "config/network/settings.conf": "TRUST_SUB=10.8.0.0/24\n",
    "config/management.pw": "pw\n", "clients/alice.ovpn": "client\n", "guests/bob": "", "suspended/carl": "",
    "staticclients/alice": "", "xui/x-ui.db": "db", "relay-tls/fullchain.pem": "cert", "backups/a.tar.gz": "a",
    "log/openvpn.log": "log", "db/openvpn-ui.pgdump": "dump", "ipp.txt": "pool",
}
CODE = {
    "docker-compose.yml": "services: {}\n", "README.md": "readme\n", "bin/genclient.sh": "#!/bin/sh\n",
    "ui/app/main.py": "", "services/web/Dockerfile": "", "scripts/setup-env.py": "", "logs/capture.txt": "mine\n",
    ".env.example": "",
}


def checkout(tmp_path, files):
    root = tmp_path / "checkout"
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return root


def run(root, tmp_path, running=""):
    tools = tmp_path / "tools"
    tools.mkdir(exist_ok=True)
    (tools / "docker").write_text(f"#!/bin/sh\nprintf '{running}'\n")
    (tools / "docker").chmod(0o755)
    return subprocess.run([sys.executable, str(SCRIPT), "--repo", str(root)], capture_output=True, text=True,
                          env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"})


def test_the_state_moves_into_data_and_the_code_stays(tmp_path):
    root = checkout(tmp_path, {**OLD_STATE, **CODE, ".env": "APPLE_RELAY_TLS_DIR=./relay-tls\nOTHER=1\n"})
    (root / ".env").chmod(0o600)
    result = run(root, tmp_path)
    assert result.returncode == 0, result.stderr
    for name, text in OLD_STATE.items():
        assert (root / "data" / name).read_text() == text, name
        assert not (root / name.split("/")[0]).exists(), name
    for name, text in CODE.items():
        assert (root / name).read_text() == text, name
    # The relay's certificate folder followed in .env; the file kept its mode.
    assert (root / ".env").read_text() == "APPLE_RELAY_TLS_DIR=./data/relay-tls\nOTHER=1\n"
    assert (root / ".env").stat().st_mode & 0o777 == 0o600
    # What Compose mounts is there, also when the old root had none of it.
    assert (root / "data/config/acme").is_dir()
    # Again: nothing left to move, nothing changed.
    again = run(root, tmp_path)
    assert again.returncode == 0 and "moved" not in again.stdout
    assert (root / "data/pki/private/ca.key").read_text() == "key"


def test_a_name_in_both_places_stops_it_and_nothing_is_overwritten(tmp_path):
    root = checkout(tmp_path, {**OLD_STATE, **CODE, "data/pki/private/ca.key": "another key"})
    result = run(root, tmp_path)
    assert result.returncode != 0 and "pki is in both" in result.stderr
    assert (root / "data/pki/private/ca.key").read_text() == "another key"
    assert (root / "pki/private/ca.key").read_text() == "key"
    # Resolved by hand, it goes on where it stopped.
    (root / "data/pki/private/ca.key").unlink()
    (root / "data/pki/private").rmdir()
    (root / "data/pki").rmdir()
    assert run(root, tmp_path).returncode == 0
    assert (root / "data/pki/private/ca.key").read_text() == "key" and (root / "data/server.conf").is_file()


def test_a_half_moved_config_folder_is_finished(tmp_path):
    root = checkout(tmp_path, {**CODE, "config/network/settings.conf": "a", "data/config/easy-rsa.vars": "b",
                               "config/management.pw": "c"})
    assert run(root, tmp_path).returncode == 0
    assert (root / "data/config/network/settings.conf").read_text() == "a"
    assert (root / "data/config/management.pw").read_text() == "c" and not (root / "config").exists()


def test_it_waits_for_the_stack_to_stop(tmp_path):
    root = checkout(tmp_path, {**OLD_STATE, **CODE})
    result = run(root, tmp_path, running="abc123\\n")
    assert result.returncode != 0 and "docker compose down" in result.stderr
    assert (root / "pki/private/ca.key").exists() and not (root / "data").exists()
