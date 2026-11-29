# The phones' carrier in the mobile-path comparison (mobile.sh): a router with tc
# (netem), iptables and conntrack between the phones and the server.
FROM alpine:3.24.4
RUN apk add --no-cache iproute2 iptables conntrack-tools
