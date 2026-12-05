#!/bin/bash
# Sourced by the entrypoint: what guests may reach.
#
# Guests get the internet through this host's default route (so the filtering
# of your LAN router applies) and the pushed DNS servers. Nothing local: no LAN,
# no private ranges, no network the server pushes a route to, no other VPN
# client, no ping, and nothing on this host (OVPN-INPUT).

# Never reachable for guests, besides this host's own networks and the pushed routes.
GUEST_BLOCK='10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16'

guest_rules() {   # SERVER_CONF: the pushed DNS servers and routes
    local dns p net
    for dns in $(sed -n -e 's/^[[:space:]]*push[[:space:]]\+"dhcp-option DNS \([0-9.]\+\)".*/\1/p' \
                        -e 's/^[[:space:]]*push[[:space:]]\+"dns server [0-9]\+ address \([0-9.]\+\)".*/\1/p' "$1" | sort -u); do
        for p in udp tcp; do iptables -A OVPN-FORWARD -s "$GUEST_SUB" -d "$dns" -p $p --dport 53 -j ACCEPT; done
    done
    iptables -A OVPN-FORWARD -s "$GUEST_SUB" -p icmp --icmp-type echo-request -j DROP
    for net in $GUEST_BLOCK $(ip -4 -o route show scope link 2>/dev/null | awk '$1 ~ /^[0-9.]+(\/[0-9]+)?$/ {print $1}' | sort -u); do
        iptables -A OVPN-FORWARD -s "$GUEST_SUB" -d "$net" -j DROP
    done
    # push "route NET [MASK]": a host route without a mask; not the default routes, which would
    # cut guests off the internet. A mistyped route must not keep the server from starting.
    for net in $(sed -n 's/^[[:space:]]*push[[:space:]]\+"route[[:space:]]\+\([0-9.]\+\)[[:space:]"]\+\([0-9.]*\).*/\1\/\2/p' "$1" \
                 | sed 's|/$|/255.255.255.255|' | grep -vE '/(0|128)\.0\.0\.0$' || true); do
        iptables -A OVPN-FORWARD -s "$GUEST_SUB" -d "$net" -j DROP 2>/dev/null \
            || warn "Cannot block guests from the pushed route '$net' - check that line in server.conf"
    done
}
