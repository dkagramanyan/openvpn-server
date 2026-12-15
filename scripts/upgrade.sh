#!/bin/bash
# Rebuild and restart the web UI, the relay policy and the relay, restoring a database snapshot
# (data/db/openvpn-ui.pgdump, after scripts/backup.sh -r) into an empty database; OpenVPN keeps running.
set -euo pipefail
cd "$(dirname "$0")/.."
DOCKER=(docker)
if [[ ${1:-} == --sudo-docker ]]; then DOCKER=(sudo docker); shift; fi
[[ $# == 0 ]] || { echo "Usage: scripts/upgrade.sh [--sudo-docker]" >&2; exit 2; }
python3 scripts/setup-env.py
"${DOCKER[@]}" compose config --quiet
# Build before the old UI is stopped. No database is removed or recreated here.
"${DOCKER[@]}" compose build web apple-relay
"${DOCKER[@]}" compose up -d --wait --wait-timeout 120 postgres
# Keep the old containers available until the restore has committed.
mapfile -t previous < <("${DOCKER[@]}" compose ps -q web relay-policy apple-relay)
"${DOCKER[@]}" compose stop web relay-policy apple-relay
# The restore commits as a single PostgreSQL transaction; with no snapshot it does nothing.
if ! "${DOCKER[@]}" compose run --rm --no-deps --entrypoint python web -m app.migrate_db restore; then
    echo 'Restore failed. Restarting the previous containers; the snapshot was not changed.' >&2
    if ((${#previous[@]})); then "${DOCKER[@]}" start "${previous[@]}"; fi
    exit 1
fi
# A fresh installation or restored host may not have a running VPN container.
if [[ -z $("${DOCKER[@]}" compose ps -q openvpn) ]]; then
    "${DOCKER[@]}" compose up -d --no-deps openvpn
fi
# A service that does not become healthy must not leave the others stopped: the relay and its
# policy keep working without a healthy UI.
recreate() {
    if ! "${DOCKER[@]}" compose up -d --no-deps --force-recreate --wait --wait-timeout "$2" "$1"; then
        echo "$1 did not become healthy; starting the other services anyway. See: docker compose logs $1" >&2
        "${DOCKER[@]}" compose up -d --no-deps web relay-policy apple-relay || true
        exit 1
    fi
}
recreate web 120
recreate relay-policy 60
recreate apple-relay 60
"${DOCKER[@]}" compose exec -T apple-relay wget -qO- http://127.0.0.1:8446/readyz
printf '\nRelay upgrade completed. Existing profiles remain valid; OpenVPN was not restarted.\n'
