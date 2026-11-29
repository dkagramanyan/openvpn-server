# The mobile-path comparison (PARITY_MOBILE=1), sourced by inside.sh after the
# service is up: a web site visited as a browser does (relay-client visit: a 2 MB
# page with an upload of the same size on an HTTP/2 connection, 30 objects on five
# HTTP/1.1 connections, then a second visit that resumes the TLS sessions) over
# OpenVPN, the relay over HTTP/2 and over HTTP/3, by a full-access client and a
# guest, on paths like a phone's.
#
#   phones 172.31.0.0/24 -- carrier (.2 | 172.30.0.200, NAT) -- clients 172.30.0.0/24 -- the server
#
# The phones reach the server only through the carrier, a router of its own that
# translates their addresses, as a mobile network does. Every profile below is set
# on the carrier (and the phone's interface MTU on the phone, which knows its own):
# nothing outside this Docker-in-Docker container is touched.
MOB=172.31.0
SITE=web.test:443            # proxied by the LAN router (FakeIP 198.18.0.6)
SITE_DIRECT=web-direct.test:443
M=$OUT/mobile
mkdir -p $M

say "Mobile paths: the web site, the carrier and two phones"
target web 15 "198.51.100.30/32 198.18.0.6/32" -web-ports 443
ip route add 198.51.100.30/32 via $LAN.15
ip route add 198.18.0.6/32 via $LAN.15
docker rm -f fiona-vpn gina-vpn >/dev/null 2>&1 || true
docker network create --subnet $MOB.0/24 mobile >/dev/null
docker run -d --name carrier --network clients --ip $NET.200 --privileged --sysctl net.ipv4.ip_forward=1 \
    parity-carrier:local sleep infinity >/dev/null
docker network connect --ip $MOB.2 mobile carrier
car() { docker exec carrier "$@"; }
CI=$(car ip -o -4 addr show | awk -v a="$NET.200/" 'index($4, a) == 1 {print $2}')   # towards the server
MI=$(car ip -o -4 addr show | awk -v a="$MOB.2/" 'index($4, a) == 1 {print $2}')     # towards the phones
[ -n "$CI" ] && [ -n "$MI" ] || fail "the carrier's interfaces were not found"
car ip addr add $NET.201/24 dev $CI
car iptables -t nat -A POSTROUTING -o $CI -j SNAT --to-source $NET.200
for name in fiona gina; do
    docker run -d --name "phone-$name" --network mobile --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 \
        -v $OUT:/parity:ro --entrypoint sh openvpn-server:local -c \
        'ip route replace default via '$MOB.2'; mkdir -p /dev/net; [ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
         exec openvpn --config /parity/$0.ovpn' "$name" >/dev/null
done
for name in fiona gina; do
    for _ in $(seq 60); do
        docker exec "phone-$name" ip -4 addr show tun0 2>/dev/null | has 'inet 10\.8\.0\.' && continue 2
        sleep 0.5
    done
    docker logs "phone-$name" 2>&1 | tail -20 >&2
    fail "the phone of $name did not connect to OpenVPN through the carrier"
done
for _ in $(seq 40); do nc -z -w 1 198.18.0.6 443 2>/dev/null && nslookup web.test $DNS >/dev/null 2>&1 && break; sleep 0.5; done
nc -z -w 1 198.18.0.6 443 || fail "the web site does not listen"

# ---- the path between a phone and the server ----------------------------------
clean_path() {
    car sh -c "tc qdisc del dev $CI root 2>/dev/null; tc qdisc del dev $MI root 2>/dev/null
               ip link set $MI mtu 1500; iptables -F FORWARD; iptables -F OUTPUT; true"
    for name in fiona gina; do docker exec "phone-$name" ip link set eth0 mtu 1500; done
}
# netem ARGS: on both of the carrier's interfaces, so each direction gets them once.
netem() { car tc qdisc replace dev $CI root netem "$@"; car tc qdisc replace dev $MI root netem "$@"; }
# small_mtu N: the phone's link takes packets up to N bytes; the phone knows (its
# interface says so), the server does not: what the carrier cannot pass on is
# dropped and the ICMP "fragmentation needed" never leaves the carrier.
small_mtu() {
    car ip link set $MI mtu "$1"
    car iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP
    for name in fiona gina; do docker exec "phone-$name" ip link set eth0 mtu "$1"; done
}
# mid_mtu N: the same limit further along the path (the phone's own interface
# says 1500), as behind a translator (NAT64) or a tunnel of the carrier's.
mid_mtu() {
    car ip link set $MI mtu "$1"
    car iptables -A OUTPUT -p icmp --icmp-type fragmentation-needed -j DROP
}
# rebind: the carrier's NAT forgets its mappings and uses its other address: every
# connection of the phones arrives at the server from a new address and port.
rebind() {
    now=$(car iptables -t nat -S POSTROUTING | sed -n 's/.*--to-source //p')
    next=$NET.201; [ "$now" = "$NET.201" ] && next=$NET.200
    car iptables -t nat -R POSTROUTING 1 -o $CI -j SNAT --to-source $next
    car conntrack -F >/dev/null 2>&1
}
# udp RULE...: an iptables match-and-drop for the UDP between phones and server.
udp() { car iptables -A FORWARD -p udp "$@" -j DROP; }

# PARITY_PROFILES="mtu1300 shrink1400": only these profiles (default: all).
wanted() { case " ${PARITY_PROFILES:-$1} " in *" $1 "*) return 0 ;; esac; return 1; }

# ---- visits --------------------------------------------------------------------
# one PROFILE SITE NAME ROLE VIA FLAGS...: one path's visits; a line per visit.
one() {
    profile=$1 site=$2 name=$3 role=$4 via=$5; shift 5
    token=$(sed -n "s/^$name //p" $OUT/tokens)
    out=$M/$profile+${site%%.*}+$via+$role.jsonl
    if [ $via = vpn ]; then
        docker exec "phone-$name" /parity/relay-client visit -via direct -dns $DNS:53 -site $site "$@" > $out 2>> $M/probe.log || true
    else
        docker exec -e RELAY_TOKEN="$token" "phone-$name" /parity/relay-client visit -via $via -proxy $RELAY_URL \
            -dial $NET.1:8443 -site $site "$@" > $out 2>> $M/probe.log || true
    fi
}
# visits PROFILE SITE [FLAGS...]: the two roles side by side, each role's three
# paths one after another (their times compare). MID=seconds with THEN=command:
# the command runs that long into every path's visits (the full-access client only). TOGETHER=1: the paths side by side.
visits() {
    profile=$1 site=$2; shift 2
    wanted "$profile" || return 0
    printf '   %s %s\n' "$profile" "$site"
    for role in full:fiona guest:gina; do
        [ -z "${MID:-}" ] || [ $role = full:fiona ] || continue   # one clock for the path's change
        (
            name=${role#*:} role=${role%%:*}
            for via in vpn h2 h3; do
                [ -z "${MID:-}" ] || { ${BEFORE:-true}; sleep "$MID"; $THEN; } &
                [ -z "${BEFORE:-}" ] || sleep 0.5
                if [ -n "${TOGETHER:-}" ]; then
                    one "$profile" "$site" "$name" "$role" $via "$@" &
                else
                    one "$profile" "$site" "$name" "$role" $via "$@"
                    wait
                fi
            done
            wait
        ) &
    done
    wait
}

say "Mobile paths: visits"
started=$(date +%s)
clean_path

# A path that takes packets up to a size and drops larger ones without the ICMP
# message that would say so (a PMTU black hole), from 1500 down. The relay's QUIC
# packets start at 1280 bytes of UDP payload, 1308 as an IPv4 packet; OpenVPN's
# carry a TCP segment of up to OVPN_MSS (1320) plus the tunnel's and IP's headers.
for mtu in 1500 1400 1358 1300 1280 1272 1252; do
    small_mtu $mtu
    visits mtu$mtu $SITE -limit 12
    clean_path
done
# The same when the limit is beyond the phone's own link (a carrier's NAT64 or
# tunnel: an IPv6-only phone's IPv4 packets grow by 20 bytes there, so a relay
# packet of 1308 bytes needs an IPv6 path of 1328). A translator itself is not
# part of this test: the relay sees IPv4 either way.
for mtu in 1400 1300 1272; do
    mid_mtu $mtu
    visits mid$mtu $SITE -limit 12
    clean_path
done
# The path gets smaller while the connection is in use (the phone's address stays):
# the first visit at 1500, then 1400 before the second.
MID=4 BEFORE=clean_path THEN="mid_mtu 1400"
visits shrink1400 $SITE -idle 8 -limit 20
MID= BEFORE= THEN=
clean_path

# An operator that polices the relay's UDP (OpenVPN's passes): every packet after
# the first 30 of a connection is dropped; and 40 packets a second, the rest dropped.
if car iptables -A FORWARD -p udp --dport 8443 -m connbytes --connbytes 30: --connbytes-dir both --connbytes-mode packets -j DROP 2>/dev/null; then
    car iptables -A FORWARD -p udp --sport 8443 -m connbytes --connbytes 30: --connbytes-dir both --connbytes-mode packets -j DROP
    visits udp-after30 $SITE -limit 12
else
    echo "   udp-after30: skipped, this kernel has no connbytes match"
fi
clean_path
for port in "--dport 8443" "--sport 8443"; do
    car iptables -A FORWARD -p udp $port -m limit --limit 40/second --limit-burst 40 -j ACCEPT
    car iptables -A FORWARD -p udp $port -j DROP
done
visits udp-police $SITE -page 300000 -limit 40
clean_path

visits clean $SITE
visits clean $SITE_DIRECT

# A mobile path: 60 ms round trip with 20 ms of jitter and 1% loss.
netem delay 30ms 10ms loss 0.5%
visits mobile $SITE
clean_path

# NAT rebinding in the middle of a load: 4 Mbit/s, so the page takes seconds.
netem rate 4mbit
MID=3 THEN=rebind
visits rebind-load $SITE
MID= THEN=
clean_path

# NAT rebinding while nothing is sent: 40 s between the two visits, the rebinding
# 20 s after the start.
if wanted rebind-idle; then
    ( sleep 20; rebind ) &
    TOGETHER=1
    visits rebind-idle $SITE -idle 40
    TOGETHER=
    wait
fi

# UDP to the relay's port does not pass: the phone uses HTTP/2.
udp --dport 8443
visits udp-blocked $SITE -limit 12
clean_path

# A fifth of all UDP packets is lost, each way (OpenVPN's too).
udp -m statistic --mode random --probability 0.2
visits udp-lossy $SITE -limit 60
clean_path

# UDP at about 200 kbit/s each way (20 packets a second pass); a light page.
for dir in "-i $MI" "-i $CI"; do
    car iptables -A FORWARD $dir -p udp -m limit --limit 20/second --limit-burst 30 -j ACCEPT
    car iptables -A FORWARD $dir -p udp -j DROP
done
visits udp-200k $SITE -page 100000 -limit 60
clean_path

(cd $WORK && docker compose logs --no-color --since "$started" apple-relay) > $M/relay.log 2>&1 || true
cp $SRC/tests/parity/mobile_report.py $OUT/
