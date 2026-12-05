#!/bin/bash
# 3.x -> 4.0 on a real stack: a server set up with the 3.0.0 layout (its state in the checkout
# root) keeps its CA, clients, history and edited files through the steps of README, Upgrading
# to 4.0: docker compose down, scripts/move-to-data.py, git pull, docker compose up.
# Upgrades to the commit checked out (HEAD); like run.sh, it all runs in Docker-in-Docker.
#
#   tests/e2e/upgrade.sh                 # from v3.0.0
#   UPGRADE_FROM=v2.13.3 tests/e2e/upgrade.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FROM=${UPGRADE_FROM:-v3.0.0}
NAME=${E2E_NAME:-ovpn-upgrade}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

git -C "$ROOT" archive "$FROM" | tar -x -C "$WORK"
docker build -q -t openvpn-server:old "$WORK" >/dev/null
docker build -q -t openvpn-ui:old -f "$WORK/ui/Dockerfile" "$WORK" >/dev/null
docker build -q -t openvpn-apple-relay:old -f "$WORK/relay/Dockerfile" "$WORK" >/dev/null
docker build -q -t openvpn-server:e2e -f "$ROOT/services/openvpn/Dockerfile" "$ROOT" >/dev/null
docker build -q -t openvpn-ui:e2e -f "$ROOT/services/web/Dockerfile" "$ROOT" >/dev/null
docker build -q -t openvpn-apple-relay:e2e -f "$ROOT/services/relay/Dockerfile" "$ROOT" >/dev/null
docker pull postgres:18.7-alpine >/dev/null
docker pull goacme/lego:v5.6.0 >/dev/null
# The repository as git has it: the old release, and HEAD to upgrade to.
git -C "$ROOT" bundle create "$WORK/repo.bundle" "$FROM" HEAD 2>/dev/null

docker rm -f -v "$NAME" >/dev/null 2>&1 || true
docker run -d --privileged --name "$NAME" -e DOCKER_TLS_CERTDIR= docker:dind >/dev/null
[[ -n ${E2E_KEEP:-} ]] || trap 'rm -rf "$WORK"; docker rm -f -v "$NAME" >/dev/null' EXIT
for _ in $(seq 60); do docker exec "$NAME" docker info >/dev/null 2>&1 && break; sleep 1; done
docker save openvpn-server:old openvpn-ui:old openvpn-apple-relay:old openvpn-server:e2e openvpn-ui:e2e \
    openvpn-apple-relay:e2e postgres:18.7-alpine goacme/lego:v5.6.0 | docker exec -i "$NAME" docker load >/dev/null
docker cp "$WORK/repo.bundle" "$NAME:/srv/repo.bundle"
docker exec -i "$NAME" sh -s "$FROM" < "$ROOT/tests/e2e/upgrade-inside.sh"
