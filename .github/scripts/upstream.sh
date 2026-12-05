#!/bin/bash
# Compare the versions pinned in the Dockerfile and in services/web/requirements.in with
# the newest upstream releases and open an issue when one is behind.
# DRY_RUN=1 only prints.
set -euo pipefail

pinned() { sed -n "s/^ARG $1=//p" services/openvpn/Dockerfile | head -1; }
# Newest x.y.z release of a GitHub repository (release candidates have other tag names).
newest() {
    gh api "repos/$1/releases?per_page=100" --jq '.[] | select(.draft or .prerelease | not) | .tag_name' \
        | sed 's/^v//' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
}

behind=()
check() {   # check NAME PINNED NEWEST URL
    echo "$1: pinned $2, newest $3"
    [[ -n $3 ]] || { echo "could not find the newest $1 release" >&2; exit 1; }
    [[ $(printf '%s\n%s\n' "$2" "$3" | sort -V | tail -1) == "$2" ]] || behind+=("- **$1** $2 -> $3 ($4)")
}

check OpenVPN "$(pinned OPENVPN_VERSION)" "$(newest OpenVPN/openvpn)" https://github.com/OpenVPN/openvpn/releases
check easy-rsa "$(pinned EASYRSA_VERSION)" "$(newest OpenVPN/easy-rsa)" https://github.com/OpenVPN/easy-rsa/releases
check Alpine "$(pinned ALPINE_VERSION)" \
    "$(curl -fsSL https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml | sed -n 's/^ *version: *//p' | head -1)" \
    https://alpinelinux.org/releases/
for pkg in $(sed -n 's/==.*//p' services/web/requirements.in); do
    project=${pkg%%[*}      # PyPI knows psycopg, not psycopg[binary]
    check "$pkg" "$(awk -F'==' -v p="$pkg" '$1 == p { print $2 }' services/web/requirements.in)" \
        "$(curl -fsSL "https://pypi.org/pypi/$project/json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["info"]["version"])')" \
        "https://pypi.org/project/$project/"
done

(( ${#behind[@]} )) || { echo "Everything is current."; exit 0; }

title="Upstream releases: $(printf '%s\n' "${behind[@]}" | sed 's/^- \*\*\(.*\)\*\* .* -> \([^ ]*\) .*/\1 \2/' | paste -sd, | sed 's/,/, /g')"
body="Newer releases than the ones pinned in \`services/openvpn/Dockerfile\`, \`services/web/Dockerfile\` and \`services/web/requirements.in\`:

$(printf '%s\n' "${behind[@]}")

For OpenVPN and easy-rsa, verify the tarball's OpenPGP signature before pinning its SHA-256 (the keys are named at the top of \`services/openvpn/Dockerfile\`). A new Alpine minor release also changes \`PYTHON_IMAGE\` in \`services/web/Dockerfile\`. After changing \`services/web/requirements.in\`, regenerate \`services/web/requirements.txt\` with the command at its top. Run \`tests/e2e/run.sh\` before releasing."
echo "$title"
if [[ -n ${DRY_RUN:-} ]]; then
    echo "$body"
elif [[ -z $(gh issue list --state open --search "in:title \"$title\"" --json number --jq '.[].number') ]]; then
    gh issue create --title "$title" --body "$body"
fi
