package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// DNS as over OpenVPN. A phone on the VPN asks the DNS server it was given (or
// any other: the LAN router answers port 53 itself), and gets the router's
// answers, FakeIP for every name the router proxies, so its apps' connections
// follow the router's rules for those names. An app that asks a public server
// through the relay (Instagram: 8.8.8.8, 2001:4860:4860::8888) would get real
// addresses instead. So a flow to port 53 at any address, UDP or TCP, goes to
// this host's resolver; the client's messages and the answers pass unchanged.
// Guests get DNS too, as on the VPN. It is still a flow like any other: the
// client's own limits, UDP's idle timeout and datagram size limit; a TCP one
// is closed after dnsIdle without a byte either way.
var resolvConf = "/etc/resolv.conf"

var dnsIdle = udpIdle

// closeIdle closes a TCP DNS flow once no byte has passed for dnsIdle.
func closeIdle(ctx context.Context, flow *flowLog, conn net.Conn) {
	if flow == nil {
		return
	}
	idle := dnsIdle
	go func() {
		for last := int64(-1); ; {
			select {
			case <-ctx.Done():
				return
			case <-time.After(idle):
			}
			passed := flow.up.Load() + flow.down.Load()
			if passed == last {
				flow.end("relay", "idle")
				conn.Close()
				return
			}
			last = passed
		}
	}()
}

// dnsServer is this host's resolver as Go's resolver finds it: the first
// nameserver in resolv.conf, 127.0.0.1 without one. In production that is
// systemd's stub (127.0.0.53, network_mode: host), which asks the LAN router.
var dnsServer = func() netip.AddrPort {
	data, _ := os.ReadFile(resolvConf)
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "nameserver" {
			if addr, err := netip.ParseAddr(fields[1]); err == nil {
				return netip.AddrPortFrom(addr.Unmap(), 53)
			}
		}
	}
	return netip.MustParseAddrPort("127.0.0.1:53")
}

func dnsTarget(target string) bool {
	_, port, err := net.SplitHostPort(target)
	return err == nil && port == "53"
}

type dnsFlowKey struct{}

// dnsFlow: the flow goes to this host's resolver, which no policy lists; the
// policy is checked for the client only.
func dnsFlow(ctx context.Context) bool {
	local, _ := ctx.Value(dnsFlowKey{}).(bool)
	return local
}
