package main

import (
	"context"
	"net/netip"
	"sync"
	"testing"
)

// The relay asks the DNS server OpenVPN gives its clients (the policy's first
// one): the phone's DNS over HTTPS and DNS to port 53 (dnsAt) and the relay's
// own lookups (upstream). Without one, this host's resolver, as before.
func TestLookupsFollowOpenVPNsDNSServers(t *testing.T) {
	if got := (policy{DNSServers: []string{"192.0.2.53", "198.51.100.53"}}).upstream(); got != netip.MustParseAddrPort("192.0.2.53:53") {
		t.Fatalf("upstream = %v, want the first server on port 53", got)
	}
	if got := (policy{DNSServers: []string{"junk", "::ffff:192.0.2.54"}}).upstream(); got != netip.MustParseAddrPort("192.0.2.54:53") {
		t.Fatalf("upstream = %v, want the first usable server", got)
	}
	none := policy{}
	if none.upstream().IsValid() || none.dnsAt() != dnsServer() {
		t.Fatalf("without DNS servers: upstream %v, dnsAt %v; want this host's resolver", none.upstream(), none.dnsAt())
	}

	stub := stubResolver(t) // answers 198.18.0.9 to everything
	p := policy{DNSServers: []string{stub.String()}}
	if p.dnsAt() != stub {
		t.Fatalf("dnsAt = %v, want %v", p.dnsAt(), stub)
	}
	answer, err := dnsExchange(dnsQuery(t, 7, "example.test."), p.dnsAt())
	if err != nil || fakeAddress(answer, 7) != "198.18.0.9" {
		t.Fatalf("DNS message to the policy's server: %v %q", err, fakeAddress(answer, 7))
	}
	cache := &dnsCache{query: lookup.query}
	addrs, err := cache.resolve(context.Background(), p.upstream(), "example.test")
	if err != nil || len(addrs) != 1 || addrs[0] != netip.MustParseAddr("198.18.0.9") {
		t.Fatalf("lookup through the policy's server: %v %v", addrs, err)
	}

	// One name asked of two servers is two answers, not one cached for both.
	var mu sync.Mutex
	asked := map[netip.AddrPort]int{}
	cache = &dnsCache{query: func(_ context.Context, server netip.AddrPort, _ string) ([]netip.Addr, error) {
		mu.Lock()
		asked[server]++
		mu.Unlock()
		return []netip.Addr{netip.MustParseAddr("203.0.113.1")}, nil
	}}
	for _, server := range []netip.AddrPort{{}, stub, {}, stub} {
		if _, err := cache.resolve(context.Background(), server, "example.test"); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 2 || asked[stub] != 1 || asked[netip.AddrPort{}] != 1 {
		t.Fatalf("queries per server = %v, want one each", asked)
	}
}
