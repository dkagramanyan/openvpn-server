#!/bin/sh
# Relay speed baseline (manual, not in CI): HTTP/2 vs HTTP/3, TCP CONNECT vs
# CONNECT-UDP, at 0 / 0.1 / 1 % loss each way and 25 ms delay each way.
#
#   tests/relay-speed/run.sh                      # this checkout's relay
#   RELAY_VARIANTS="old:/path/a new:/path/b" tests/relay-speed/run.sh
#
# Everything runs inside one docker:dind container that the script starts (and
# removes): the relay, a stub policy (allows everything), a destination and the
# client (tests/relay-client) on a network of that container; netem shapes only
# the client's link there. The host's networks are never touched. Variants are
# repository roots whose services/relay/Dockerfile is built; runs are interleaved.
# Environment: REPEAT (3), SECONDS_PER_RUN (5), LOSSES ("0 0.1 1"), DELAY_MS (25),
# CPUSET (cores for the container, e.g. 0-3; default all), MEMORY (8g). Prints a markdown table; raw JSON lines go to
# $OUT (default ${TMPDIR:-/tmp}/relay-speed-<time>.jsonl).
set -eu
REPEAT=${REPEAT:-3} SECONDS_PER_RUN=${SECONDS_PER_RUN:-5} LOSSES=${LOSSES:-"0 0.1 1"} DELAY_MS=${DELAY_MS:-25}

if [ -z "${RELAY_SPEED_INSIDE:-}" ]; then
    root=$(cd "$(dirname "$0")/../.." && pwd)
    variants=${RELAY_VARIANTS:-"current:$root"}
    mounts="-v $root:/src:ro"
    inner=""
    i=0
    for v in $variants; do
        i=$((i + 1))
        mounts="$mounts -v ${v#*:}:/variant$i:ro"
        inner="$inner ${v%%:*}:/variant$i"
    done
    out=${OUT:-${TMPDIR:-/tmp}/relay-speed-$(date -u +%Y%m%dT%H%M%S).jsonl}
    name=relay-speed-$$
    # shellcheck disable=SC2086
    docker run -d --privileged --name "$name" ${CPUSET:+--cpuset-cpus="$CPUSET"} --memory="${MEMORY:-8g}" $mounts docker:dind >/dev/null
    trap 'docker rm -f "$name" >/dev/null 2>&1' EXIT
    for _ in $(seq 60); do docker exec "$name" docker info >/dev/null 2>&1 && break; sleep 1; done
    # Base images from this host when present (Docker Hub drops out at times).
    for image in golang:1.26.11-alpine alpine:3.24.4; do
        if docker image inspect "$image" >/dev/null 2>&1; then docker save "$image" | docker exec -i "$name" docker load >/dev/null; fi
    done
    # Not per network namespace: the host's values apply to the relay's QUIC socket.
    echo "host net.core.rmem_max=$(cat /proc/sys/net/core/rmem_max) wmem_max=$(cat /proc/sys/net/core/wmem_max)" >&2
    docker exec -e RELAY_SPEED_INSIDE=1 -e RELAY_VARIANTS="$inner" -e REPEAT="$REPEAT" -e SECONDS_PER_RUN="$SECONDS_PER_RUN" \
        -e LOSSES="$LOSSES" -e DELAY_MS="$DELAY_MS" "$name" sh /src/tests/relay-speed/run.sh > "$out.log"
    grep '^{' "$out.log" > "$out" || true
    grep -v '^{' "$out.log"
    rm -f "$out.log"
    echo "raw results: $out"
    exit 0
fi

# --- inside the dind container ---------------------------------------------
apk add --no-cache openssl iproute2 ethtool util-linux-misc >/dev/null
docker build -q -t relay-speed-client /src/tests/relay-client >/dev/null
docker network create relay-speed >/dev/null
names=""
for v in $RELAY_VARIANTS; do
    name=${v%%:*} dir=${v#*:}
    names="$names $name"
    docker build -q -f "$dir/services/relay/Dockerfile" -t "relay-speed-$name" "$dir" >/dev/null
done
tls=$(mktemp -d) san=""
chmod 0755 "$tls"
for name in $names; do san="$san,DNS:relay-$name"; done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=relay \
    -addext "subjectAltName=${san#,}" -keyout "$tls/privkey.pem" -out "$tls/fullchain.pem" 2>/dev/null
chmod 0644 "$tls/privkey.pem" "$tls/fullchain.pem"
docker run -d --name target --network relay-speed relay-speed-client serve -tcp :9000 -udp-listen :9001 >/dev/null
for name in $names; do
    docker run -d --name "policy-$name" --network relay-speed relay-speed-client policy -listen :8447 -url "https://relay-$name:8443" >/dev/null
    docker run -d --name "relay-$name" --network relay-speed -v "$tls:/tls:ro" -e RELAY_TRANSPORT=http2+http3 \
        -e RELAY_HTTP2_TLS_BIND=:8443 -e RELAY_AUTH_URL="http://policy-$name:8447/api/relay/authorize" "relay-speed-$name" >/dev/null
done
docker run -d --name client --network relay-speed --entrypoint sleep relay-speed-client 1000000 >/dev/null
docker cp "$tls/fullchain.pem" client:/ca.pem
for name in $names; do
    for _ in $(seq 60); do docker exec "relay-$name" wget -qO- http://127.0.0.1:8446/readyz >/dev/null 2>&1 && break; sleep 1; done
done
target=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' target)

# The client's link: netem on both ends of its veth, offloads off so that TCP
# loses packets, not 64 KB super-segments.
pid=$(docker inspect -f '{{.State.Pid}}' client)
peer=$(nsenter -t "$pid" -n ip -o link show eth0 | sed -n 's/^[0-9]*: eth0@if\([0-9]*\):.*/\1/p')
host_if=$(ip -o link | awk -F': ' -v i="$peer" '$1 == i {sub(/@.*/, "", $2); print $2}')
nsenter -t "$pid" -n ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1 || true
ethtool -K "$host_if" tso off gso off gro off >/dev/null 2>&1 || true
shape() {
    nsenter -t "$pid" -n tc qdisc replace dev eth0 root netem delay "${DELAY_MS}ms" loss "$1%" limit 10000
    tc qdisc replace dev "$host_if" root netem delay "${DELAY_MS}ms" loss "$1%" limit 10000
}

echo "delay ${DELAY_MS} ms and loss each way, ${SECONDS_PER_RUN} s per run, $REPEAT runs per cell" >&2
for rep in $(seq "$REPEAT"); do
    for loss in $LOSSES; do
        shape "$loss"
        for name in $names; do
            for via in h2 h3; do
                for proto in tcp udp; do
                    port=9000 udp=""
                    [ "$proto" = udp ] && port=9001 udp=-udp
                    line=$(docker exec client relay-client bench -proxy "https://relay-$name:8443" -via "$via" $udp \
                        -target "$target:$port" -token "Bearer speed:test" -ca /ca.pem -seconds "$SECONDS_PER_RUN" 2>&1 | tail -1)
                    case "$line" in
                    '{'*) echo "{\"variant\":\"$name\",\"loss\":$loss,\"run\":$rep,${line#\{}" ;;
                    *) echo "{\"variant\":\"$name\",\"loss\":$loss,\"run\":$rep,\"via\":\"$via\",\"protocol\":\"$proto\",\"error\":\"$(echo "$line" | tr -d '"\\')\"}" ;;
                    esac
                done
            done
        done
    done
done | tee /tmp/results.jsonl

# Median (min-max) per cell.
{
    echo "| variant | loss % | transport | protocol | Mbit/s median (min-max) | first byte ms median (min-max) | errors |"
    echo "|---|---|---|---|---|---|---|"
    awk '
    function field(line, key,    i, rest) { i = index(line, "\"" key "\":"); if (!i) return ""
      rest = substr(line, i + length(key) + 3)
      if (substr(rest, 1, 1) == "\"") { rest = substr(rest, 2); return substr(rest, 1, index(rest, "\"") - 1) }
      match(rest, /[,}]/); return substr(rest, 1, RSTART - 1) }
    { key = field($0, "variant") SUBSEP field($0, "loss") SUBSEP field($0, "via") SUBSEP field($0, "protocol")
      if (!(key in seen)) { seen[key] = 1; order[++n] = key }
      if (field($0, "error") != "") { errors[key]++; next }
      mbps[key] = mbps[key] " " field($0, "mbps"); first[key] = first[key] " " field($0, "first_byte_ms") }
    function stats(list,    a, c, i, j, t) { c = split(list, a, " "); if (c == 0) return "-"
      for (i = 1; i <= c; i++) for (j = i + 1; j <= c; j++) if (a[j] + 0 < a[i] + 0) { t = a[i]; a[i] = a[j]; a[j] = t }
      return sprintf("%.1f (%.1f-%.1f)", (c % 2) ? a[(c + 1) / 2] : (a[c / 2] + a[c / 2 + 1]) / 2, a[1], a[c]) }
    END { for (i = 1; i <= n; i++) { split(order[i], k, SUBSEP)
      printf "| %s | %s | %s | %s | %s | %s | %d |\n", k[1], k[2], k[3], k[4], stats(mbps[order[i]]), stats(first[order[i]]), errors[order[i]] } }
    ' /tmp/results.jsonl | sort -t '|' -k3,3n -k5,5 -k4,4 -k2,2
} >&2
