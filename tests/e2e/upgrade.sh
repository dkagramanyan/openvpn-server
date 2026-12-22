#!/bin/bash
# An update on a real stack: a server of an earlier release keeps its CA, clients, history and
# edited files through the steps of README, Updating (git pull, setup-env.py, docker compose up),
# and the OpenVPN and Apple relay profiles it made keep working. Updates to the commit checked out
# (HEAD); like run.sh, it all runs in Docker-in-Docker.
#
#   tests/e2e/upgrade.sh                 # from v4.1.0, the oldest release this one updates
#   UPGRADE_FROM=v4.2.0 tests/e2e/upgrade.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FROM=${UPGRADE_FROM:-v4.1.0}
NAME=${E2E_NAME:-ovpn-upgrade}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

git -C "$ROOT" archive "$FROM" | tar -x -C "$WORK"
for image in openvpn web relay signer; do
    docker build -q -t "access-$image:old" -f "$WORK/services/$image/Dockerfile" "$WORK" >/dev/null
done
docker build -q -t access-openvpn:e2e -f "$ROOT/services/openvpn/Dockerfile" "$ROOT" >/dev/null
docker build -q -t access-web:e2e -f "$ROOT/services/web/Dockerfile" "$ROOT" >/dev/null
docker build -q -t access-relay:e2e -f "$ROOT/services/relay/Dockerfile" "$ROOT" >/dev/null
docker build -q -t access-signer:e2e -f "$ROOT/services/signer/Dockerfile" "$ROOT" >/dev/null
docker pull postgres:18.7-alpine >/dev/null
docker pull goacme/lego:v5.6.0 >/dev/null     # of the old version
docker pull goacme/lego:v5.10.3 >/dev/null
# The repository as git has it: the old release, and HEAD to upgrade to.
git -C "$ROOT" bundle create "$WORK/repo.bundle" "$FROM" HEAD 2>/dev/null

docker rm -f -v "$NAME" >/dev/null 2>&1 || true
docker run -d --privileged --name "$NAME" -e DOCKER_TLS_CERTDIR= docker:dind >/dev/null
[[ -n ${E2E_KEEP:-} ]] || trap 'rm -rf "$WORK"; docker rm -f -v "$NAME" >/dev/null' EXIT
for _ in $(seq 60); do docker exec "$NAME" docker info >/dev/null 2>&1 && break; sleep 1; done
docker save access-openvpn:old access-web:old access-relay:old access-signer:old access-openvpn:e2e access-web:e2e \
    access-relay:e2e access-signer:e2e postgres:18.7-alpine goacme/lego:v5.6.0 goacme/lego:v5.10.3 | docker exec -i "$NAME" docker load >/dev/null
docker cp "$WORK/repo.bundle" "$NAME:/srv/repo.bundle"
docker exec -i "$NAME" sh -s "$FROM" < "$ROOT/tests/e2e/upgrade-inside.sh"
