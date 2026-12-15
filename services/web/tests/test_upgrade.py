"""scripts/upgrade.sh ordering: preserve the live VPN and recover the old UI when the restore fails."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize('failure', ['', 'build', 'restore', 'web'])
def test_upgrade_orders_database_migration_before_recreation_and_recovers(failure, tmp_path):
    (tmp_path / 'scripts').mkdir()
    shutil.copytree(ROOT / 'services/openvpn/defaults', tmp_path / 'services/openvpn/defaults')
    for name in ('setup-env.py', 'upgrade.sh'):
        shutil.copy(ROOT / 'scripts' / name, tmp_path / 'scripts' / name)
    (tmp_path / '.env').write_text("OVPN_PUBLIC_HOST=existing.example.com\nOPENVPN_ADMIN_PASSWORD='keep-this-value'\nOPENVPN_DB_PASSWORD='existing-db-secret'\n")
    tools = tmp_path / 'tools'
    tools.mkdir()
    fake = tools / 'docker'
    fake.write_text('''#!''' + sys.executable + '''
import json, os, sys
args = sys.argv[1:]
with open(os.environ['COMMAND_LOG'], 'a') as out: out.write(json.dumps(args) + '\\n')
if args[:3] == ['compose','ps','-q']:
    print('old-vpn' if args[3:] == ['openvpn'] else 'old-ui\\nold-relay')
if (os.environ['FAIL_STAGE'] == 'build' and args[:2] == ['compose','build']) or (os.environ['FAIL_STAGE'] == 'restore' and args[-1:] == ['restore']) \\
        or (os.environ['FAIL_STAGE'] == 'web' and '--wait' in args and args[-1:] == ['web']):
    sys.exit(1)
''')
    fake.chmod(0o755)
    log = tmp_path / 'commands'
    env = {**os.environ, 'PATH': str(tools) + ':' + os.environ['PATH'], 'COMMAND_LOG': str(log), 'FAIL_STAGE': failure}
    result = subprocess.run(['bash', str(tmp_path / 'scripts/upgrade.sh')], env=env, capture_output=True, text=True)
    commands = [json.loads(row) for row in log.read_text().splitlines()]
    assert result.returncode == (1 if failure else 0)
    assert not any(row[:2] == ['compose', 'down'] for row in commands)
    assert not any(row[:2] == ['compose', 'stop'] and 'openvpn' in row[2:] for row in commands)
    assert not any(row[:2] == ['compose', 'up'] and row[-1:] == ['openvpn'] for row in commands)
    if failure == 'build':
        assert not any(row[:2] == ['compose', 'stop'] for row in commands)
    elif failure == 'restore':
        assert ['start','old-ui','old-relay'] in commands
        assert not any('--force-recreate' in row for row in commands)
    elif failure == 'web':          # the relay is not left stopped behind an unhealthy UI
        assert commands[-1] == ['compose', 'up', '-d', '--no-deps', 'web', 'relay-policy', 'apple-relay']
    else:
        imported = next(i for i,row in enumerate(commands) if row[-1:] == ['restore'])
        recreated = next(i for i,row in enumerate(commands) if '--force-recreate' in row)
        assert imported < recreated
    content = (tmp_path / '.env').read_text()
    assert "OPENVPN_DB_PASSWORD='existing-db-secret'" in content
    assert "OPENVPN_ADMIN_PASSWORD='keep-this-value'" in content
    assert 'OVPN_PUBLIC_HOST=existing.example.com' in content
    assert (tmp_path / '.env').stat().st_mode & 0o777 == 0o600
    assert (tmp_path / 'data/server.conf').is_file()
    assert (tmp_path / 'data/config/client.conf').is_file()
    assert all((tmp_path / 'data' / name).is_dir() for name in ('log', 'pki', 'xui', 'config/network', 'relay-tls'))
    subprocess.run([sys.executable, str(tmp_path / 'scripts/setup-env.py')], check=True, capture_output=True)
    assert (tmp_path / '.env').read_text() == content
    assert 'existing-db-secret' not in result.stdout + result.stderr
