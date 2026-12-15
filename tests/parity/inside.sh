#!/bin/sh
# Runs inside the Docker-in-Docker container started by run.sh: inside.sh RUN-DIRECTORY
# (the repository is in RUN-DIRECTORY/src).
#
#   clients 172.30.0.0/24    where the devices are; the server is its gateway (.1)
#   home    192.168.77.0/24  the server's LAN (IPv6 fd00:77::/64): a LAN device (.10),
#           + fd00:77::/64   the LAN DNS server the VPN pushes (.53), and two routers:
#     inet   (.11)  the internet: 198.51.100.10 and 2001:db8:51::10 behind it
#     fakeip (.12)  the LAN router's proxy range 198.18.0.0/15: TCP only, UDP is dropped
#     meta   (.13)  198.51.100.20: a server's real address (TLS and QUIC on 443); the
#                   router proxies its name meta.test (FakeIP 198.18.0.5)
#     banner (.14)  198.51.100.21: TCP 443 where the server speaks first
# The LAN DNS server also answers DNS to 8.8.8.8, as the LAN router does for any address.
# The server has no route to 2001:db8:dead::/64 (a host without IPv6 internet).
set -euo pipefail
SRC=${PARITY_SRC:-$1/src} WORK=$1/openvpn OUT=$1/parity
LAN=192.168.77 NET=172.30.0 DNS=192.168.77.53
RELAY_URL=https://relay.test:8443

say()  { printf '\n== %s\n' "$*"; }
fail() { printf '\nFAILED: %s\n' "$*" >&2; (cd $WORK && docker compose logs --tail 30 2>&1 | sed 's/^/    /' >&2); exit 1; }
has()  { grep "$@" >/dev/null; }
retry() { for _ in 1 2 3 4 5; do "$@" && return 0; sleep 5; done; return 1; }   # registries drop out at times

say "Build the images"
# A kept container (PARITY_KEEP) is reused for its image cache only: the previous run's
# containers, networks (with their routes) and test DNS go first.
docker ps -aq | xargs -r docker rm -f -v >/dev/null
docker volume prune -af >/dev/null
docker network prune -f >/dev/null
[ -f /srv/resolv.conf ] || cp /etc/resolv.conf /srv/resolv.conf
cat /srv/resolv.conf > /etc/resolv.conf
retry docker build -q -t access-openvpn:local -f "$SRC/services/openvpn/Dockerfile" "$SRC" >/dev/null
retry docker build -q -t access-web:local -f "$SRC/services/web/Dockerfile" "$SRC" >/dev/null
retry docker build -q -t access-relay:local -f "$SRC/services/relay/Dockerfile" "$SRC" >/dev/null
retry docker build -q -t openvpn-relay-client:parity "$SRC/tests/relay-client" >/dev/null
docker image inspect postgres:18.7-alpine >/dev/null 2>&1 || retry docker pull -q postgres:18.7-alpine >/dev/null
[ -z "${PARITY_MOBILE:-}" ] || retry docker build -q -t parity-carrier:local -f "$SRC/tests/parity/carrier.Dockerfile" "$SRC/tests/parity" >/dev/null

say "Networks and destinations"
mkdir -p $WORK $OUT/out
cp -a $SRC/. $WORK/
cd $WORK
mkdir -p data/config
cp services/openvpn/defaults/server.conf data/server.conf
cp services/openvpn/defaults/client.conf data/config/client.conf
cp tests/parity/report.py $OUT/
# "@HOST@": an address of the server that is neither its LAN's nor its tunnel's.
sed "s/@HOST@/$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)/" tests/parity/cases.json > $OUT/cases.json
[ -c /dev/net/tun ] || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }
sysctl -q -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.all.forwarding=1

docker network create --subnet $NET.0/24 clients >/dev/null
# "nat-unprotected": Docker routes into the network like a plain LAN.
docker network create --ipv6 --subnet $LAN.0/24 --subnet fd00:77::/64 \
    -o com.docker.network.bridge.gateway_mode_ipv4=nat-unprotected \
    -o com.docker.network.bridge.gateway_mode_ipv6=nat-unprotected home >/dev/null
# target NAME HOST-NUMBER "EXTRA ADDRESSES" FLAGS...
target() {
    name=$1 host=$2 extra=$3; shift 3
    docker run -d --name "$name" --network home --ip $LAN.$host --ip6 fd00:77::$host --cap-add NET_ADMIN \
        --sysctl net.ipv6.conf.all.accept_dad=0 --sysctl net.ipv6.conf.default.accept_dad=0 \
        --entrypoint sh openvpn-relay-client:parity -c \
        'for a in $0; do ip addr add $a dev eth0; done; sleep 2; exec relay-client target "$@"' "$extra" "$@" >/dev/null
}
target inet 11 "198.51.100.10/32 2001:db8:51::10/128" -tcp-ports 443,80,5222,8080,25 -tls-ports 8443 -udp-ports 443,3478,50000
target fakeip 12 "198.18.0.5/32" -tcp-ports 443,5222 -udp-silent 443
target meta 13 "198.51.100.20/32" -tcp-ports 443 -quic-ports 443
target banner 14 "198.51.100.21/32" -banner-ports 443
target lan 10 "" -tcp-ports 443 -tls-ports 8443 -udp-ports 3478
target dns 53 "8.8.8.8/32" -records "inet.test=198.51.100.10,dual.test=198.51.100.10,dual.test=2001:db8:51::10,\
halfdead.test=198.51.100.10,halfdead.test=2001:db8:dead::10,v6only.test=2001:db8:51::10,\
fake.test=198.18.0.5,nas.home.test=$LAN.10,meta.test=198.18.0.5,meta-direct.test=198.51.100.20,\
web.test=198.18.0.6,web-direct.test=198.51.100.30"
ip route add 198.51.100.0/24 via $LAN.11
ip route add 198.51.100.20/32 via $LAN.13
ip route add 198.51.100.21/32 via $LAN.14
ip route add 198.18.0.0/15 via $LAN.12
ip route add 8.8.8.8/32 via $LAN.53
ip -6 route add 2001:db8:51::/64 via fd00:77::11
for _ in $(seq 30); do nslookup inet.test $DNS >/dev/null 2>&1 && break; sleep 0.5; done
nslookup inet.test $DNS >/dev/null 2>&1 || fail "the test DNS server does not answer"

say "Start the service"
# The relay resolves names with its host's resolver; in production that is the LAN DNS
# server, the one the VPN pushes to its clients.
sed -i "s/1\.1\.1\.1/$DNS/g" data/server.conf
printf 'OPENVPN_ADMIN_PASSWORD=e2e-password\nOVPN_PUBLIC_HOST=%s\n' "$NET.1" > .env
# PARITY_RELAY_ENV="APPLE_RELAY_QUIC_MAX_PACKET=1280 ...": more settings for the relay.
for setting in ${PARITY_RELAY_ENV:-}; do echo "$setting" >> .env; done
docker run --rm -v $WORK:/etc/openvpn --entrypoint python access-web:local /etc/openvpn/scripts/setup-env.py
# The relay's own certificate: HTTP/2 and HTTP/3 straight from the devices on :8443.
mkdir -p data/relay-tls
docker run --rm -v $WORK/data/relay-tls:/tls --entrypoint openssl access-openvpn:local req -x509 -newkey ec \
    -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=relay.test -addext subjectAltName=DNS:relay.test \
    -keyout /tls/privkey.pem -out /tls/fullchain.pem 2>/dev/null
chmod 644 data/relay-tls/*.pem
echo "nameserver $DNS" > /etc/resolv.conf
# Only what the test uses: OpenVPN, the UI, the relay and its policy service, PostgreSQL.
docker compose up -d --no-build openvpn apple-relay 2>&1 | sed 's/^/    /'
for _ in $(seq 120); do
    if wget -qO- http://127.0.0.1:8080/healthz 2>/dev/null | has '"openvpn":true' \
        && docker compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/readyz 2>/dev/null | has '"ok":true'; then
        up=1; break
    fi
    sleep 1
done
[ -n "${up:-}" ] || fail "OpenVPN, UI or Apple relay did not come up"

say "A full-access client and a guest, each with an OpenVPN profile and a relay credential"
api() { docker exec -i access-web python - "$@" < tests/e2e/api.py; }
api create fiona
api create gina guest
api profile fiona > $OUT/fiona.ovpn
api profile gina > $OUT/gina.ovpn
docker exec -i -e PARITY_MOBILE="${PARITY_MOBILE:-}" access-web python - "$RELAY_URL" > $OUT/tokens <<'PYCODE'
import json, os, secrets, sys
from app.core import db
from app import relay, relay_services
relay.save_settings(db, relay.RelaySettings(enabled=True, url=sys.argv[1]))
if os.environ.get("PARITY_MOBILE"):     # the mobile-path comparison reads every flow's line in the relay's log
    db.set_setting("relay_debug", "1")
    assert relay_services.set_runtime_debug(True), "the relay did not take the complete log"
for name in ("fiona", "gina"):      # what downloading a relay profile stores (relay.profile)
    grant = {"serial": relay.eligible(name)["serial"], "secret": secrets.token_urlsafe(32)}
    db.set_setting("relay_client:" + name, json.dumps(grant))
    print(name, "Bearer " + name + ":" + grant["secret"])
PYCODE
docker create --name prober openvpn-relay-client:parity >/dev/null
docker cp prober:/usr/local/bin/relay-client $OUT/relay-client
docker rm prober >/dev/null
for name in fiona gina; do
    docker run -d --name "$name-vpn" --network clients --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        -v $OUT:/parity:ro --entrypoint sh access-openvpn:local -c \
        'mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200; exec openvpn --config /parity/$0.ovpn' "$name" >/dev/null
done
for name in fiona gina; do
    for _ in $(seq 40); do
        docker exec "$name-vpn" ip -4 addr show tun0 2>/dev/null | has 'inet 10\.8\.0\.' && continue 2
        sleep 0.5
    done
    docker logs "$name-vpn" 2>&1 | tail -20 >&2
    fail "OpenVPN client $name did not connect"
done
docker exec gina-vpn ip -4 -o addr show tun0 | has -E 'inet 10\.8\.0\.(1[3-9][0-9]|12[89]|2[0-4][0-9]|25[0-4])/' \
    || fail "the guest is not in the guest range"

# PARITY_MOBILE=1: after the cases, a web site over paths like a phone's (mobile.sh);
# PARITY_MOBILE=only: without the cases.
if [ "${PARITY_MOBILE:-}" = only ]; then
    . "$SRC/tests/parity/mobile.sh"
    docker run --rm -v $OUT:/parity:ro --entrypoint python access-web:local /parity/mobile_report.py /parity/mobile
    exit
fi

say "The same cases over OpenVPN, the relay over HTTP/2 and the relay over HTTP/3"
for role in full:fiona guest:gina; do
    name=${role#*:} role=${role%%:*}
    token=$(sed -n "s/^$name //p" $OUT/tokens)
    docker exec "$name-vpn" /parity/relay-client probe -via direct -dns $DNS:53 -cases /parity/cases.json \
        > $OUT/out/vpn-$role.jsonl 2> $OUT/out/vpn-$role.log &
    for via in h2 h3; do
        docker run --rm --network clients -v $OUT:/parity:ro -e RELAY_TOKEN="$token" openvpn-relay-client:parity probe -via $via \
            -proxy $RELAY_URL -dial $NET.1:8443 -cases /parity/cases.json > $OUT/out/$via-$role.jsonl 2> $OUT/out/$via-$role.log &
    done
done
wait
cat $OUT/out/*.log >&2
docker compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/status > $OUT/out/relay-status.json 2>/dev/null || true
cases=0
docker run --rm -v $OUT:/parity:ro --entrypoint python access-web:local /parity/report.py /parity/out || cases=$?
if [ -n "${PARITY_MOBILE:-}" ]; then
    . "$SRC/tests/parity/mobile.sh"
    docker run --rm -v $OUT:/parity:ro --entrypoint python access-web:local /parity/mobile_report.py /parity/mobile || cases=$?
fi
exit $cases
