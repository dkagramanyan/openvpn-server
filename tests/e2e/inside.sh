#!/bin/sh
# Runs inside the Docker-in-Docker container started by run.sh.
set -euo pipefail
cd /srv/openvpn

say()  { printf '\n== %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; docker compose logs --tail 40 2>&1 | sed 's/^/    /' >&2; exit 1; }
api()  { docker exec -i openvpn-ui python - "$@" < tests/e2e/api.py; }

NET=172.30.0          # clients; the server is reached at its gateway
[ -c /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }
docker tag openvpn-server:e2e openvpn-server:local
docker tag openvpn-ui:e2e openvpn-ui:local
docker tag openvpn-apple-relay:e2e openvpn-apple-relay:local
docker network create --subnet $NET.0/24 e2e >/dev/null

# No relay TLS files: the default HTTP/2 backend must start without them.

printf 'OPENVPN_ADMIN_PASSWORD=e2e-password\nOVPN_PUBLIC_HOST=%s\n' "$NET.1" > .env
setup_env() { docker run --rm -v /srv/openvpn:/etc/openvpn --entrypoint python openvpn-ui:local /etc/openvpn/scripts/setup-env.py; }

say "The state lives in data/; without it nothing starts"
setup_env >/dev/null           # passwords in .env, and data/ with the folders Compose mounts
mv data /srv/data-away
docker compose up -d --no-build >/srv/no-data.log 2>&1 && fail "the stack started without data/"
[ ! -e data ] || fail "starting without data/ made a data/ folder"
docker compose down >/dev/null 2>&1
mv /srv/data-away data
# The 3.x layout (state in the checkout root) is refused, not mixed with a new data/.
mv data /srv/data-away && mkdir pki
setup_env >/dev/null 2>&1 && fail "setup-env made a new data/ next to a 3.x state"
rmdir pki && mv /srv/data-away data
echo "    no data/: refused; a 3.x root: refused"

# Test settings: a short keepalive so a vanished client times out quickly, and
# OpenVPN's own mssfix off so that the firewall's clamp is what gets measured.
sed -i 's/^keepalive .*/keepalive 2 6/' data/server.conf
echo 'mssfix 0' >> data/server.conf
# Synthetic test networks; production configuration is entered through the UI.
sed -i 's/1.1.1.1/192.0.2.1/g' data/server.conf
printf 'push "route 192.0.2.0 255.255.255.0"\npush "route 203.0.113.0 255.255.255.0"\npush "route 198.51.100.4 255.255.255.255"\n' >> data/server.conf

# grep -q leaves at the first match; the command before it in the pipeline can then fail on its
# closed output, and with pipefail the whole check fails although the line is there
has() { grep "$@" >/dev/null; }

up() {
    docker compose up -d --no-build 2>&1 | sed 's/^/    /'
    for _ in $(seq 90); do
        if wget -qO- http://127.0.0.1:8080/healthz 2>/dev/null | has '"openvpn":true' \
            && docker compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/readyz 2>/dev/null | has '"ok":true'; then
            return 0
        fi
        sleep 1
    done
    fail "OpenVPN, UI or Apple relay did not come up"
}

# client NAME IP PROFILE [openvpn options]: an OpenVPN client in its own container
client() {
    name=$1 ip=$2 profile=$3; shift 3
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" --network e2e --ip "$ip" --privileged -v "/srv/e2e/$profile:/profile.ovpn:ro" \
        --entrypoint sh openvpn-server:local -c \
        'mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200; exec openvpn --config /profile.ovpn --mssfix 0 "$@"' \
        sh "$@" >/dev/null
    for _ in $(seq 40); do
        docker exec "$name" ip -4 addr show tun0 2>/dev/null | has 'inet 10\.8\.0\.' && return 0
        sleep 0.5
    done
    docker logs "$name" 2>&1 | tail -20 >&2
    fail "client $name did not connect"
}
# turned_away NAME IP PROFILE: the same client, which the server has to refuse
turned_away() {
    docker rm -f "$1" >/dev/null 2>&1 || true
    docker run -d --name "$1" --network e2e --ip "$2" --privileged -v "/srv/e2e/$3:/profile.ovpn:ro" \
        --entrypoint sh openvpn-server:local -c \
        'mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200; exec openvpn --config /profile.ovpn' >/dev/null
    for _ in $(seq 40); do
        docker exec "$1" ip -4 addr show tun0 2>/dev/null | has 'inet 10\.8\.0\.' && fail "client $1 was let in"
        docker logs "$1" 2>&1 | has AUTH_FAILED && return 0
        sleep 0.5
    done
    docker logs "$1" 2>&1 | tail -20 >&2
    fail "client $1 was neither let in nor refused"
}
vpn_ip()   { docker exec "$1" ip -4 -o addr show tun0 | awk '{print $4}' | cut -d/ -f1; }
reaches()  { docker exec "$1" wget -qO /dev/null -T 4 "http://$2/" 2>/dev/null; }
fw()       { docker exec openvpn iptables "$@"; }

say "Migrate an existing SQLite deployment to PostgreSQL"
docker run --rm -i -v /srv/openvpn/data:/etc/openvpn -v /srv/openvpn/services/web/tests:/tests:ro -e PYTHONPATH=/tests --entrypoint python openvpn-ui:local - <<'PYCODE'
import sqlite3
from pathlib import Path
from app.auth import hash_password
LEGACY = Path('/tests/fixtures/legacy.sql').read_text()
path = Path('/etc/openvpn/db/openvpn-ui.db')
path.parent.mkdir(exist_ok=True)
with sqlite3.connect(path) as db:
    db.executescript(LEGACY)
    db.execute('INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)', ('admin', hash_password('e2e-password'), 100))
    db.execute("INSERT INTO settings VALUES('legacy-preserved','yes')")
PYCODE
LEGACY_HASH=$(sha256sum data/db/openvpn-ui.db)
docker compose up -d --wait postgres
docker compose run --rm --no-deps --entrypoint python openvpn-ui -m app.migrate_db import
[ "$LEGACY_HASH" = "$(sha256sum data/db/openvpn-ui.db)" ] || fail "migration modified the legacy source"

say "Start the service"
# Connection accounting is a host setting: here the Docker-in-Docker container is the host.
sysctl -q -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp=1
up
docker exec openvpn-ui python -c "from app.core import db; assert db.get_setting('legacy-preserved') == 'yes'; assert db.get_setting('migration:legacy_sqlite')"
docker exec openvpn iptables -t mangle -S OVPN-MSS | has 'set-mss 1320' || fail "no MSS clamp in the firewall"

say "Create clients"
mkdir -p /srv/e2e
api create alice
api create bob
api profile alice > /srv/e2e/alice.ovpn
api profile bob > /srv/e2e/bob.ovpn
grep -v ' udp$' /srv/e2e/alice.ovpn > /srv/e2e/alice-tcp.ovpn      # the TCP fallback only
grep -c '^remote ' /srv/e2e/alice.ovpn | has -x 2 || fail "the profile should list a UDP and a TCP remote"

# A web server behind a published port: reached through the tunnel, its traffic is forwarded.
docker run -d --name web -p 8000:8000 --entrypoint python openvpn-ui:local -m http.server 8000 >/dev/null
TARGET=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)

say "alice over UDP: traffic through the tunnel, then a clean exit"
client alice-phone $NET.10 alice.ovpn --explicit-exit-notify 1
docker exec alice-phone wget -qO /dev/null -T 10 "http://$TARGET:8000/" || fail "no traffic through the tunnel"
docker exec alice-phone wget -qO- -T 10 http://10.8.0.1:8080/healthz | has ok || fail "the server is not reachable through the tunnel"
sleep 12
docker stop -t 10 alice-phone >/dev/null

say "The firewall clamped the TCP segment size in both directions"
docker exec openvpn iptables -t mangle -L OVPN-MSS -v -n -x | sed 's/^/    /'
docker exec openvpn iptables -t mangle -L OVPN-MSS -v -n -x | awk '/TCPMSS/ && $1 > 0 {n++} END {exit n != 2}' \
    || fail "the MSS rules matched no packets"

say "alice over TCP from the same address"
sleep 6                                 # the server keeps a client that said goodbye for 5 s
client alice-phone $NET.10 alice-tcp.ovpn
docker exec alice-phone wget -qO /dev/null -T 10 "http://$TARGET:8000/" || fail "no traffic over TCP"
sleep 12
docker stop -t 10 alice-phone >/dev/null

say "bob vanishes without a word"
client bob-laptop $NET.20 bob.ovpn
sleep 12
docker kill bob-laptop >/dev/null

say "alice reconnects three times, a few seconds each"
for _ in 1 2 3; do
    client alice-phone $NET.10 alice.ovpn --explicit-exit-notify 1
    docker stop -t 10 alice-phone >/dev/null
done

say "Wait for the timeout and the collector"
sleep 30
api check || fail "the UI does not match what happened"

say "A guest reaches the internet, not the LAN; a full client reaches everything"
# Two networks behind the server, each with a web server: the home LAN and a network server.conf
# pushes a route to. "nat-unprotected" makes Docker route into them like a plain LAN instead of
# dropping what comes from elsewhere.
for net in home:192.0.2 routed:203.0.113; do
    docker network create -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected \
        --subnet "${net#*:}.0/24" "${net%%:*}" >/dev/null
    docker run -d --name "web-${net%%:*}" --network "${net%%:*}" --ip "${net#*:}.10" --entrypoint python \
        openvpn-ui:local -m http.server 8000 >/dev/null
done
# The internet: a public address behind a router on the home LAN, so not one of the server's own networks.
docker run -d --name web-inet --network home --ip 192.0.2.11 --cap-add NET_ADMIN --entrypoint sh openvpn-ui:local \
    -c 'ip addr add 198.51.100.10/32 dev eth0 && { python -m http.server 443 & exec python -m http.server 8000; }' >/dev/null
ip route add 198.51.100.0/24 via 192.0.2.11
iptables -S DOCKER-USER | sed -n 2p | has OVPN-FORWARD || fail "the guest rules do not run first"
api create gina guest
api profile gina > /srv/e2e/gina.ovpn
api static alice 10.8.0.100
client alice-phone $NET.10 alice.ovpn --explicit-exit-notify 1
client gina-phone $NET.30 gina.ovpn --explicit-exit-notify 1
[ "$(vpn_ip alice-phone)" = 10.8.0.100 ] || fail "alice did not get her static address"
GUEST_IP='^10\.8\.0\.(1[3-9][0-9]|12[89]|2[0-4][0-9]|25[0-4])$'
vpn_ip gina-phone | has -E "$GUEST_IP" || fail "the guest got $(vpn_ip gina-phone), outside the guest range"
for target in 192.0.2.10:8000 203.0.113.10:8000 198.51.100.10:8000 10.8.0.1:8080 192.0.2.1:8080; do
    reaches alice-phone $target || fail "alice (full access) cannot reach $target"
done
# The internet ...
for target in 198.51.100.10:8000 198.51.100.10:443; do
    reaches gina-phone $target || fail "the guest cannot reach $target"
done
# ... but nothing local: not the home networks, not the server host (its tunnel
# address or another one of its addresses), not a published port
for target in 192.0.2.10:8000 192.0.2.10:443 203.0.113.10:8000 10.8.0.1:8080 192.0.2.1:8080 "$TARGET:8000"; do
    reaches gina-phone $target && fail "the guest reaches $target"
done
docker exec gina-phone ping -c 1 -W 2 10.8.0.100 >/dev/null 2>&1 && fail "the guest can ping another client"
docker exec openvpn ip6tables -S OVPN-INPUT | has -- '-s fd00:8::/64 -i tun+ -j DROP' || fail "no IPv6 rule for the tunnel"
echo "    guest $(vpn_ip gina-phone): the internet, no LAN"

say "One certificate on two devices: the second gets an address of its own"
client alice-laptop $NET.11 alice.ovpn --explicit-exit-notify 1
vpn_ip alice-laptop | has -E '^10\.8\.0\.([2-9]|[1-9][0-9])$' || fail "the second device got $(vpn_ip alice-laptop), not a pool address"
reaches alice-laptop 198.51.100.10:8000 && reaches alice-phone 198.51.100.10:8000 || fail "two devices of one client do not both work"
api live alice 2

say "A change of access applies at once: the connected device reconnects into the other range"
api create carl
api profile carl > /srv/e2e/carl.ovpn
client carl-pc $NET.40 carl.ovpn
reaches carl-pc 192.0.2.10:8000 || fail "carl (full access) cannot reach the LAN"
api access carl guest
for _ in $(seq 40); do vpn_ip carl-pc 2>/dev/null | has -E "$GUEST_IP" && break; sleep 1; done
vpn_ip carl-pc | has -E "$GUEST_IP" || fail "carl, now a guest, still has $(vpn_ip carl-pc)"
reaches carl-pc 198.51.100.10:8000 || fail "carl as a guest has no internet"
reaches carl-pc 192.0.2.10:8000 && fail "carl as a guest still reaches the LAN"
api access carl full
for _ in $(seq 40); do reaches carl-pc 192.0.2.10:8000 && break; sleep 1; done
reaches carl-pc 192.0.2.10:8000 || fail "carl with full access again does not reach the LAN"
echo "    carl: full, guest, full again without touching the device"

say "A suspended client is cut off and refused; resumed, the same profile works again"
api suspend carl on
for _ in $(seq 30); do reaches carl-pc 198.51.100.10:8000 || break; sleep 1; done
reaches carl-pc 198.51.100.10:8000 && fail "the suspended client still has traffic"
api rejected carl "suspended"
docker exec carl-pc ip -4 addr show tun0 2>/dev/null | has 'inet ' && fail "the suspended client was let in again"
api suspend carl off
docker restart carl-pc >/dev/null        # the client gives up after a refusal; a new attempt, the same profile
for _ in $(seq 40); do reaches carl-pc 198.51.100.10:8000 && break; sleep 1; done
reaches carl-pc 198.51.100.10:8000 || fail "carl, resumed, does not connect again"
echo "    carl: suspended, refused, resumed"

say "A revoked client is cut off and cannot come back"
api revoke carl
for _ in $(seq 30); do reaches carl-pc 198.51.100.10:8000 || break; sleep 1; done
reaches carl-pc 198.51.100.10:8000 && fail "the revoked client still has traffic"
docker restart carl-pc >/dev/null        # a fresh attempt with the revoked certificate
api rejected carl "certificate revoked"
docker exec carl-pc ip -4 addr show tun0 2>/dev/null | has 'inet ' && fail "the revoked client was let in"

say "The firewall follows server.conf when OpenVPN is restarted from the UI"
fw -S OVPN-FORWARD | has -- '-d 192.0.2.1/32 .*--dport 53 -j ACCEPT' || fail "no DNS rule for guests"
api dns 192.0.2.1 198.51.100.53
for _ in $(seq 30); do fw -S OVPN-FORWARD | has 198.51.100.53 && break; sleep 1; done    # 2 s pause, then the restart
fw -S OVPN-FORWARD | has -- '-d 198.51.100.53/32 .*--dport 53 -j ACCEPT' || fail "the guest DNS rule did not follow server.conf"
fw -S OVPN-FORWARD | has -- '-d 192.0.2.1/32 .*--dport 53' && fail "the old guest DNS rule is still there"
fw -S OVPN-FORWARD | has -- '-s 10.8.0.128/25 -d 10.0.0.0/8 -j DROP' || fail "guests are not blocked from private ranges"
fw -S OVPN-FORWARD | has -- '-s 10.8.0.128/25 -d 203.0.113.0/24 -j DROP' || fail "guests are not blocked from the pushed routes"

say "Rules removed behind its back and a lease nobody holds are repaired within a minute"
for _ in $(seq 40); do [ -n "$(docker exec openvpn ls /tmp/openvpn-leases)" ] && break; sleep 1; done    # the clients are back
fw -F OVPN-INPUT
fw -t nat -F OVPN-NAT
docker exec openvpn sh -c 'echo "ghost 192.0.2.1 9" > /tmp/openvpn-leases/10.8.0.200 && touch -d @1000000000 /tmp/openvpn-leases/10.8.0.200'
for _ in $(seq 80); do
    fw -S OVPN-INPUT | has DROP && fw -t nat -S OVPN-NAT | has MASQUERADE \
        && ! docker exec openvpn test -e /tmp/openvpn-leases/10.8.0.200 && break
    sleep 1
done
fw -S OVPN-INPUT | has DROP && fw -t nat -S OVPN-NAT | has MASQUERADE || fail "the firewall was not restored"
docker exec openvpn test -e /tmp/openvpn-leases/10.8.0.200 && fail "the stale lease was not released"
docker exec openvpn test -e /tmp/openvpn-leases/10.8.0.100 || fail "the lease of a connected client was released"
[ "$(docker inspect -f '{{.RestartCount}}' openvpn-ui)" = 0 ] || fail "the UI restarted itself"

say "The ends of the clients' connections are recorded with their bytes"
# A closed TCP connection is forgotten (and reported) after TIME_WAIT, up to two minutes.
for _ in $(seq 180); do
    grep -qE 'src=10\.8\.0\.[0-9]+ dst=[0-9.]+ sport=[0-9]+ dport=8000 packets=[0-9]+ bytes=[1-9]' data/log/flows.log 2>/dev/null && break
    sleep 1
done
grep -qE 'src=10\.8\.0\.[0-9]+ dst=[0-9.]+ sport=[0-9]+ dport=8000 packets=[0-9]+ bytes=[1-9]' data/log/flows.log \
    || fail "no connection of a VPN client in data/log/flows.log"
! grep -qvE 'src=10\.8\.0\.' data/log/flows.log || fail "data/log/flows.log holds connections that are not VPN clients'"

say "At most OVPN_MAX_DEVICES connections per certificate"
docker rm -f alice-phone alice-laptop gina-phone carl-pc >/dev/null
sed -i 's/# OVPN_MAX_DEVICES: "10"/OVPN_MAX_DEVICES: "2"/' docker-compose.yml
grep -q '^ *OVPN_MAX_DEVICES: "2"' docker-compose.yml || fail "docker-compose.yml has no OVPN_MAX_DEVICES line to set"
up
client alice-phone $NET.10 alice.ovpn --explicit-exit-notify 1
client alice-laptop $NET.11 alice.ovpn --explicit-exit-notify 1
turned_away alice-tablet $NET.12 alice.ovpn
api rejected alice "too many devices"
docker stop -t 10 alice-phone alice-laptop >/dev/null
sleep 15                                # every session closed and recorded before the backup

say "Backups: the UI's archive and the script's directory copy"
api backup
ARCHIVE=data/$(cd data && ls backups/openvpn-backup-*.tar.gz | tail -1)     # the first one was written by the daily task
[ "$(ls data/backups | wc -l)" -ge 2 ] || fail "the daily backup task wrote no archive"
docker exec -i openvpn-ui bash -s -- -y -b /etc/openvpn /etc/openvpn/.test-directory-backup < scripts/backup.sh | sed 's/^/    /'
docker cp openvpn-ui:/etc/openvpn/.test-directory-backup /srv/copy
rm -rf data/.test-directory-backup
[ -s /srv/copy/db/openvpn-ui.pgdump ] || fail "the directory backup has no clean database copy"
[ -f /srv/copy/pki/private/ca.key ] && [ -d /srv/copy/guests ] || fail "the directory backup is incomplete"
api summary > /srv/e2e/before.json

say "Lose everything, restore from the archive"
docker stop -t 30 openvpn >/dev/null
docker logs --tail 5 openvpn 2>&1 | has 'OpenVPN stopped (exit code 0)' && [ "$(docker inspect -f '{{.State.ExitCode}}' openvpn)" = 0 ] \
    || fail "a stop signal did not shut OpenVPN down cleanly"
docker compose down -v 2>&1 | sed 's/^/    /'
rm -rf data/pki/* data/clients/* data/staticclients/* data/guests data/db/openvpn-ui.db* data/config/management.pw .env
restore() { docker run --rm -v /srv:/srv --entrypoint bash openvpn-server:local /srv/openvpn/scripts/backup.sh -y -r /srv/openvpn "$1" | sed 's/^/    /'; }
restore /srv/openvpn/no-such-backup && fail "a restore from nothing must not succeed"
restore "/srv/openvpn/$ARCHIVE"
[ -f .env ] && [ -f data/pki/private/ca.key ] && [ -d data/guests ] || fail "the restore left files missing"
docker compose up -d --wait postgres
docker compose run --rm --no-deps --entrypoint python openvpn-ui -m app.migrate_db import
up
api summary > /srv/e2e/after.json
cmp /srv/e2e/before.json /srv/e2e/after.json || { cat /srv/e2e/before.json /srv/e2e/after.json; fail "clients or history differ after the restore"; }

say "alice's old profile still connects"
client alice-phone $NET.10 alice.ovpn --explicit-exit-notify 1
docker exec alice-phone wget -qO- -T 10 http://10.8.0.1:8080/healthz | has ok || fail "no traffic after the restore"
docker stop -t 10 alice-phone >/dev/null

say "Encrypted backups"
docker run --rm -v /srv/e2e:/k --entrypoint age-keygen openvpn-ui:local -o /k/backup-key.txt 2>/dev/null
echo "OVPN_BACKUP_RECIPIENT=$(grep -o 'age1[a-z0-9]*' /srv/e2e/backup-key.txt)" >> .env
up
api backup
SEALED=data/$(cd data && ls backups/openvpn-backup-*.tar.gz.age | tail -1)
gzip -t "$SEALED" 2>/dev/null && fail "the archive is not encrypted"
restore_to() { docker run --rm -v /srv:/srv --entrypoint bash openvpn-ui:local /srv/openvpn/scripts/backup.sh -y "$@" 2>&1 | sed 's/^/    /'; }
restore_to -r /srv/unsealed "/srv/openvpn/$SEALED" && fail "an encrypted archive must not open without the key"
mkdir -p /srv/unsealed
restore_to -i /srv/e2e/backup-key.txt -r /srv/unsealed "/srv/openvpn/$SEALED"
cmp data/pki/private/ca.key /srv/unsealed/pki/private/ca.key || fail "the decrypted archive does not hold the CA key"
[ -s /srv/unsealed/db/openvpn-ui.pgdump ] || fail "the decrypted archive has no database"

say "A first start that was interrupted after the CA was built"
docker compose down 2>&1 | sed 's/^/    /'
rm -rf data/pki/* data/config/management.pw
docker run --rm -v /srv/openvpn/data:/etc/openvpn -w /etc/openvpn --entrypoint bash openvpn-server:local -c '
    export EASYRSA_BATCH=1
    EASYRSA_PKI=/tmp/pki /usr/share/easy-rsa/easyrsa init-pki >/dev/null && cp -a /tmp/pki/. pki/ && cp config/easy-rsa.vars pki/vars
    EASYRSA_PKI=/etc/openvpn/pki /usr/share/easy-rsa/easyrsa build-ca nopass >/dev/null 2>&1'
[ -f data/pki/ca.crt ] && [ ! -e data/pki/issued/server.crt ] || fail "could not prepare a PKI with only a CA"
up
[ -f data/pki/issued/server.crt ] || fail "the server certificate was not built"

printf '\nEND-TO-END TEST PASSED\n'
