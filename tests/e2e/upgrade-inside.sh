#!/bin/sh
# Runs inside the Docker-in-Docker container started by upgrade.sh. $1: the release to upgrade from.
set -eu
FROM=$1
NET=172.30.0          # clients; the server is reached at its gateway
say()  { printf '\n== %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; (cd /srv/openvpn && docker compose logs --tail 40 2>&1 | sed 's/^/    /') >&2; exit 1; }
has()  { grep "$@" >/dev/null; }
UI=openvpn-ui         # the web UI container: 3.x name, then 4.0's
api()  { docker exec -i "$UI" python - "$@" < /srv/api.py; }
up() {
    docker compose up -d --no-build --remove-orphans 2>&1 | sed 's/^/    /'
    for _ in $(seq 120); do
        wget -qO- http://127.0.0.1:8080/healthz 2>/dev/null | has '"openvpn":true' && return 0
        sleep 1
    done
    fail "OpenVPN or the UI did not come up"
}
# The images Compose runs: 3.x names (built from the old release), then 4.0's.
use_old() { for image in openvpn-server openvpn-ui openvpn-apple-relay; do docker tag "$image:old" "$image:local"; done; }
use_new() { for image in access-openvpn access-web access-relay; do docker tag "$image:e2e" "$image:local"; done; }

# Apple relay profiles: the old UI makes them (unsigned, no signer here) and prints each one's
# Authorization header; relay_check asks the relay policy, as the relay does, what each header gets.
cat > /srv/relay-profiles.py <<'PY'
import http.cookiejar, json, plistlib, sys, urllib.request
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(path, body=None, method=None):
    req = urllib.request.Request("http://127.0.0.1:8080" + path, data=None if body is None else json.dumps(body).encode(), method=method,
                                 headers={"X-Requested-With": "fetch", "Content-Type": "application/json"})
    with opener.open(req, timeout=30) as res:
        return res.read()
call("/api/login", {"username": "admin", "password": "e2e-password"})
call("/api/relay/signing", {"url": "", "required": False}, "PUT")
call("/api/relay/settings", {"enabled": True, "url": "https://" + sys.argv[1] + ":8443"}, "PUT")
for name in sys.argv[2:]:
    profile = plistlib.loads(call(f"/api/clients/{name}/relay.mobileconfig", {}, "POST"))
    print(name, profile["PayloadContent"][0]["Relays"][0]["AdditionalHTTPHeaderFields"]["Authorization"])
PY
cat > /srv/relay-check.py <<'PY'
import json, urllib.error, urllib.request
for line in open("/srv/relay-tokens"):
    name, token = line.split(" ", 1)
    req = urllib.request.Request("http://127.0.0.1:8447/api/relay/authorize", data=b"", method="POST", headers={"Authorization": token.strip()})
    try:
        status, body = 200, json.load(urllib.request.urlopen(req, timeout=5))
    except urllib.error.HTTPError as exc:
        status, body = exc.code, {}
    print(name, status, body.get("client"), body.get("guest"))
PY
relay_check() {
    for _ in $(seq 60); do
        wget -qO- http://127.0.0.1:8446/readyz 2>/dev/null | has '"ok":true' && break
        sleep 1
    done
    python3 /srv/relay-check.py
}

apk add -q --no-cache git python3 >/dev/null
[ -c /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }
git clone -q /srv/repo.bundle /srv/openvpn
cd /srv/openvpn
TARGET=$(git rev-parse HEAD)
git checkout -q -B main "$FROM"
cp tests/e2e/api.py /srv/api.py

say "A $FROM server, its state in the checkout root"
cp server.conf.example server.conf
cp config/client.conf.example config/client.conf
printf 'OPENVPN_ADMIN_PASSWORD=e2e-password\nOVPN_PUBLIC_HOST=%s\nAPPLE_RELAY_TLS_DIR=./relay-tls\n' "$NET.1" > .env
use_old
docker run --rm -v /srv/openvpn:/etc/openvpn --entrypoint python openvpn-ui:local /etc/openvpn/bin/setup-env.py >/dev/null
docker network create --subnet $NET.0/24 e2e >/dev/null
up
api create alice
api profile alice > /srv/alice.ovpn
api create bob guest
api create carol
docker exec -i "$UI" python - "$NET.1" alice bob carol < /srv/relay-profiles.py > /srv/relay-tokens || fail "the $FROM server made no relay profiles"
api suspend carol on
relay_check > /srv/relay-before
printf 'alice 200 alice False\nbob 200 bob True\ncarol 403 None None\n' > /srv/relay-expected
cmp -s /srv/relay-before /srv/relay-expected || { cat /srv/relay-before >&2; fail "the $FROM relay policy does not answer as expected (the test is wrong)"; }
api summary > /srv/before.json
(cd pki && sha256sum ca.crt private/ca.key issued/server.crt) > /srv/ca.sum
echo '# a rule of this server, written in the web UI' >> fw-rules.sh      # a tracked file, changed here
echo '# a line of this server' >> server.conf
mkdir -p relay-tls && echo marker > relay-tls/marker && chown 65532:65532 relay-tls/marker && chmod 600 relay-tls/marker
OLD_PROJECT=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$UI")
echo "    alice, bob (guest) and carol (suspended) made, with relay profiles; Compose project: $OLD_PROJECT"

say "Upgrade as README says"
docker compose down 2>&1 | sed 's/^/    /'
git show "$TARGET:scripts/move-to-data.py" > /srv/move-to-data.py        # the helper of the new release
python3 /srv/move-to-data.py --repo /srv/openvpn | sed 's/^/    /'
git merge -q --ff-only "$TARGET" || fail "git pull did not go through after the move"
[ -z "$(git status --porcelain)" ] || { git status --short >&2; fail "the checkout is not clean after the pull"; }
use_new
UI=access-web
python3 scripts/setup-env.py >/dev/null
up

say "The same server"
for name in pki server.conf clients config fw-rules.sh xui; do [ ! -e "$name" ] || fail "$name is still in the checkout root"; done
(cd data/pki && sha256sum -c /srv/ca.sum >/dev/null) || fail "the CA or the server certificate changed"
has -x 'APPLE_RELAY_TLS_DIR=./data/relay-tls' .env || fail ".env still points the relay to ./relay-tls"
[ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$UI")" = "$OLD_PROJECT" ] \
    || has -x "COMPOSE_PROJECT_NAME=$OLD_PROJECT" .env || fail "the stack moved to another Compose project"
has -x '# a rule of this server, written in the web UI' data/fw-rules.sh || fail "the edited fw-rules.sh was lost"
has -x '# a line of this server' data/server.conf || fail "the edited server.conf was replaced"
[ "$(stat -c '%u %a' data/relay-tls/marker)" = "65532 600" ] || fail "the relay certificate folder lost its owner or mode"
api summary > /srv/after.json
cmp /srv/before.json /srv/after.json || { cat /srv/before.json /srv/after.json; fail "clients or history differ after the upgrade"; }
docker run -d --name alice-phone --network e2e --ip $NET.10 --privileged -v /srv/alice.ovpn:/profile.ovpn:ro \
    --entrypoint sh access-openvpn:local -c \
    'mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200; exec openvpn --config /profile.ovpn' >/dev/null
for _ in $(seq 40); do
    docker exec alice-phone ip -4 addr show tun0 2>/dev/null | has 'inet 10\.8\.0\.' && break
    sleep 0.5
done
docker exec alice-phone ip -4 addr show tun0 2>/dev/null | has 'inet 10\.8\.0\.' \
    || { docker logs alice-phone 2>&1 | tail -20 >&2; fail "alice's $FROM profile does not connect"; }
relay_check > /srv/relay-after
cmp -s /srv/relay-after /srv/relay-expected || { cat /srv/relay-after >&2; fail "relay profiles made by $FROM get another answer after the upgrade"; }
echo "    CA, clients, history, server.conf, fw-rules.sh, relay-tls and the Compose project kept; alice's old profile connects; the old relay profiles get the same access (full, guest, suspended)"

printf '\nUPGRADE TEST PASSED\n'
