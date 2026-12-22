#!/bin/sh
# Entry point of the xui service (3x-ui). The panel listens on XUI_LISTEN (127.0.0.1 by
# default; the web UI serves it at its path to trusted networks). On the first start it gets a random login and base path (printed once), its
# subscription server is switched off, and an API token for the web UI goes to
# /etc/x-ui/openvpn-ui.json (data/xui/openvpn-ui.json, mode 600). The login goes there too: the web
# UI signs its administrators in to the panel with it (xui_proxy.py).
set -eu
cd /app
./x-ui setting -listenIP "${XUI_LISTEN:-127.0.0.1}" >/dev/null

STATE=/etc/x-ui/openvpn-ui.json
random() { head -c "$1" /dev/urandom | base64 | tr -d '/+=\n'; }
if [ ! -s "$STATE" ]; then
    user="admin-$(random 6)"
    pass="$(random 18)"
    base="/$(random 9)/"
    ./x-ui setting -username "$user" -password "$pass" -webBasePath "$base" >/dev/null
    # The subscription server listens on every address and the web UI does not use it:
    # off at first start (it can be switched on again in the panel).
    python3 -c "
import sqlite3
db = sqlite3.connect('/etc/x-ui/x-ui.db')
if not db.execute(\"UPDATE settings SET value = 'false' WHERE key = 'subEnable'\").rowcount:
    db.execute(\"INSERT INTO settings (key, value) VALUES ('subEnable', 'false')\")
db.commit()"
    token=$(./x-ui setting -tokenName openvpn-ui -getApiToken | sed -n 's/^apiToken: //p')
    if [ -z "$token" ]; then
        echo "xui-start: 3x-ui printed no API token" >&2
        exit 1
    fi
    umask 077
    printf '{"base_path": "%s", "token": "%s", "username": "%s", "password": "%s"}\n' "$base" "$token" "$user" "$pass" > "$STATE.tmp"
    mv "$STATE.tmp" "$STATE"
    echo "3x-ui panel login (shown only now): $user / $pass"
    echo "3x-ui panel path: $base (https://<website hostname>$base through the web UI)"
elif ! grep -q '"password"' "$STATE"; then
    # Made before 5.10: the login was not kept, so the panel gets a new password once. A panel with
    # two-factor login keeps its login and asks for it: "" says so, also when that is turned off later.
    pass="$(random 18)"
    user=$(python3 -c "
import sqlite3
print(sqlite3.connect('/etc/x-ui/x-ui.db').execute('SELECT username FROM users ORDER BY id LIMIT 1').fetchone()[0])")
    if python3 -c "
import sqlite3, sys
sys.exit(not sqlite3.connect('/etc/x-ui/x-ui.db').execute(\"SELECT 1 FROM settings WHERE key = 'twoFactorEnable' AND value = 'true'\").fetchone())"; then
        pass=""
    # 3x-ui says so and exits 0 when it could not: the next start tries again.
    elif ! ./x-ui setting -username "$user" -password "$pass" | grep 'password updated successfully' >/dev/null; then
        echo "xui-start: the panel login was not changed, so the web UI cannot sign in to the panel yet" >&2
        exec /app/DockerEntrypoint.sh
    fi
    (umask 077; XUI_USER="$user" XUI_PASS="$pass" python3 -c "
import json, os
state = json.load(open('$STATE'))
state.update(username=os.environ['XUI_USER'], password=os.environ['XUI_PASS'])
json.dump(state, open('$STATE.tmp', 'w'))")
    mv "$STATE.tmp" "$STATE"
    [ -z "$pass" ] || echo "3x-ui panel login (new password, shown only now): $user / $pass"
fi
exec /app/DockerEntrypoint.sh
