#!/bin/bash
# Parity test: one list of destinations (cases.json) through three access paths -
# a real OpenVPN client, the relay over HTTP/2 and the relay over HTTP/3 - for a
# full-access client and for a guest. It fails when the relay and OpenVPN differ
# for the same role, except for the intended differences listed in report.py, and
# when the relay takes long to refuse.
#
#   tests/parity/run.sh               build, run, print the table, remove the container
#   PARITY_MOBILE=1 tests/parity/run.sh  also a web site visited over paths like a phone's:
#                                     delay and loss, small MTU, NAT rebinding, UDP blocked,
#                                     lossy or slow (mobile.sh; about ten minutes more);
#                                     PARITY_MOBILE=only: without the cases
#   PARITY_KEEP=1 tests/parity/run.sh keep the container (and its image cache): the next
#                                     run reuses it; remove with: docker rm -f -v ovpn-parity
#
# Everything (images, networks, tun devices, firewall rules, the server, the
# clients and the destinations) lives inside one Docker-in-Docker container; the
# machine that runs the test is not touched. CPUSET (e.g. 0-3) and MEMORY limit it.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NAME=${PARITY_NAME:-ovpn-parity}

if ! docker exec "$NAME" docker info >/dev/null 2>&1; then
    docker rm -f -v "$NAME" >/dev/null 2>&1 || true
    docker run -d --privileged --name "$NAME" ${CPUSET:+--cpuset-cpus="$CPUSET"} ${MEMORY:+--memory="$MEMORY"} \
        -e DOCKER_TLS_CERTDIR= docker:dind >/dev/null
    for _ in $(seq 60); do docker exec "$NAME" docker info >/dev/null 2>&1 && break; sleep 1; done
    # Base images from this machine when it has them (registries drop out at times).
    for image in golang:1.26.11-alpine alpine:3.24.4 python:3.14-alpine3.24 postgres:18.7-alpine; do
        if docker image inspect "$image" >/dev/null 2>&1; then docker save "$image" | docker exec -i "$NAME" docker load >/dev/null; fi
    done
fi
[[ -n ${PARITY_KEEP:-} ]] || trap 'docker rm -f -v "$NAME" >/dev/null' EXIT

# The repository as git sees it: none of a real deployment's keys, database or .env.
RUN=/srv/run-$(date +%s)
git -C "$ROOT" ls-files -co --exclude-standard -z | tar -C "$ROOT" --ignore-failed-read --null -T - -cf - \
    | docker exec -i "$NAME" sh -c "mkdir -p $RUN/src && tar -C $RUN/src -xf -"

docker exec -e PARITY_MOBILE="${PARITY_MOBILE:-}" -e PARITY_PROFILES="${PARITY_PROFILES:-}" -e PARITY_RELAY_ENV="${PARITY_RELAY_ENV:-}" "$NAME" sh $RUN/src/tests/parity/inside.sh $RUN
