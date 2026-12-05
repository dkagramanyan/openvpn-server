#!/bin/sh
# relay-capture.sh [SINCE]: one text file with what is needed to debug the
# relay from a distance - versions, the relay's counters, its recent flow and
# connection log (SINCE as for "docker compose logs --since", default 10m) and
# the host's network facts. Run on the server host, from anywhere; with
# "--sudo-docker" first when docker needs sudo. Reads no secrets (never .env);
# the log holds client names, destinations and client addresses, so the file
# is for the owner, not for a public place.
#
# For a complete log set APPLE_RELAY_DEBUG=1 in .env and recreate the relay
# (docker compose up -d apple-relay) before reproducing the problem.
cd "$(dirname "$0")/.." || exit 1
DOCKER=docker
if [ "${1:-}" = --sudo-docker ]; then DOCKER="sudo docker"; shift; fi
since=${1:-10m}
out=$PWD/relay-capture-$(date -u +%Y%m%dT%H%M%SZ).txt

section() { printf '\n===== %s =====\n' "$1"; }
# Every command is optional: one that is missing or fails leaves a note.
run() { section "$*"; "$@" 2>&1 || echo "(failed: $?)"; }

{
    echo "relay capture, log since $since"
    run date -u
    run git describe --tags --always --dirty
    run $DOCKER compose images apple-relay
    run $DOCKER compose ps apple-relay relay-policy
    section "relay settings (names of APPLE_RELAY_* in the container, no values of secrets: none are passed to it)"
    $DOCKER compose exec -T apple-relay env 2>&1 | grep '^RELAY_' | grep -v -i 'token\|secret\|password' || echo "(failed)"
    run $DOCKER compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/metrics
    run ip -br addr
    run ip -4 route show default
    run ip -6 route show default
    run sysctl net.core.rmem_max net.core.wmem_max net.core.rmem_default net.core.wmem_default net.ipv4.tcp_congestion_control net.ipv4.tcp_mtu_probing
    section "resolv.conf nameservers"
    grep '^nameserver' /etc/resolv.conf 2>&1 || echo "(none)"
    section "sockets on the relay's ports (ss -uanp, ss -tlnp)"
    { ss -uanp; ss -tlnp; } 2>&1 | grep -E ':(8443|8444|8446)\b' || echo "(none, or ss is missing)"
    run $DOCKER compose logs --no-color --since "$since" apple-relay
} > "$out"
echo "$out"
