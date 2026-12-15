package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

// The relay asks the DNS servers OpenVPN gives its clients, in their order:
// the phone's DNS over HTTPS and DNS to port 53 (dnsAt) and the relay's own
// lookups (upstreams). Without one, this host's resolver, as before.
func TestLookupsFollowOpenVPNsDNSServers(t *testing.T) {
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53"), netip.MustParseAddrPort("198.51.100.53:53")}
	if got := (policy{DNSServers: []string{"192.0.2.53", "198.51.100.53", "192.0.2.53"}}).upstreams(); !slices.Equal(got, want) {
		t.Fatalf("upstreams = %v, want %v: each server once, in order, on port 53", got, want)
	}
	if got := (policy{DNSServers: []string{"junk", "::ffff:192.0.2.54"}}).upstreams(); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort("192.0.2.54:53")}) {
		t.Fatalf("upstreams = %v, want the usable server only", got)
	}
	none := policy{}
	if len(none.upstreams()) != 0 || none.dnsAt() != dnsServer() {
		t.Fatalf("without DNS servers: upstreams %v, dnsAt %v; want this host's resolver", none.upstreams(), none.dnsAt())
	}

	stub := stubResolver(t) // answers 198.18.0.9 to everything
	p := policy{DNSServers: []string{stub.String()}}
	if p.dnsAt() != stub {
		t.Fatalf("dnsAt = %v, want %v", p.dnsAt(), stub)
	}
	answer, err := lookup.exchange(dnsQuery(t, 7, "example.test."), p.upstreams())
	if err != nil || fakeAddress(answer, 7) != "198.18.0.9" {
		t.Fatalf("DNS message to the policy's server: %v %q", err, fakeAddress(answer, 7))
	}
	cache := &dnsCache{query: lookup.query}
	addrs, err := cache.resolve(context.Background(), p.upstreams(), "example.test")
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
	for _, servers := range [][]netip.AddrPort{nil, {stub}, nil, {stub}} {
		if _, err := cache.resolve(context.Background(), servers, "example.test"); err != nil {
			t.Fatal(err)
		}
	}
	if len(asked) != 2 || asked[stub] != 1 || asked[netip.AddrPort{}] != 1 {
		t.Fatalf("queries per server = %v, want one each", asked)
	}
}

// A first server that does not answer: the second one does, as on OpenVPN.
// After dnsStrikes lookups in a row without an answer the silent one is asked
// last, until dnsDown has passed. One name it does not answer is not enough to
// move every lookup elsewhere. "No such name" is an answer: the next server is
// not asked.
func TestTheNextDNSServerAnswersWhenOneIsDown(t *testing.T) {
	try := dnsTry
	dnsTry = 100 * time.Millisecond
	t.Cleanup(func() { dnsTry = try })
	first, second := netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53")
	var mu sync.Mutex
	var asked []netip.AddrPort
	dead := false
	cache := &dnsCache{query: func(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error) {
		mu.Lock()
		asked = append(asked, server)
		silent := server == first && (dead || host == "slow.test")
		mu.Unlock()
		if host == "missing.test" {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		if silent {
			<-ctx.Done() // no answer until the caller gives up on it
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
	}}
	servers := []netip.AddrPort{first, second}
	firstAsked := func(host string) netip.AddrPort {
		t.Helper()
		mu.Lock()
		asked = nil
		mu.Unlock()
		if addrs, err := cache.resolve(context.Background(), servers, host); err != nil || len(addrs) != 1 {
			t.Fatalf("%s: %v %v", host, addrs, err)
		}
		mu.Lock()
		defer mu.Unlock()
		return asked[0]
	}
	// One name the first server does not answer: the second answers it, and
	// the next name still goes to the first.
	if got := firstAsked("slow.test"); got != first {
		t.Fatalf("slow.test asked %v first", got)
	}
	if got := firstAsked("other.test"); got != first {
		t.Fatalf("after one silent name, %v was asked first, want %v", got, first)
	}
	// The first server goes silent: after dnsStrikes lookups it is asked last.
	mu.Lock()
	dead = true
	mu.Unlock()
	for i := range dnsStrikes {
		if got := firstAsked(fmt.Sprintf("n%d.test", i)); got != first {
			t.Fatalf("lookup %d: %v asked first", i, got)
		}
	}
	if got := firstAsked("after.test"); got != second {
		t.Fatalf("after %d silent lookups, %v was asked first, want %v", dnsStrikes, got, second)
	}
	mu.Lock()
	asked = nil
	mu.Unlock()
	var dnsErr *net.DNSError
	if _, err := cache.resolve(context.Background(), servers, "missing.test"); !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("missing name: %v", err)
	}
	if len(asked) != 1 || asked[0] != second {
		t.Fatalf("asked %v for a missing name, want only the first answering server", asked)
	}
	// Once dnsDown has passed, the configured order is back.
	cache.mu.Lock()
	cache.silent[first].last = time.Now().Add(-dnsDown)
	cache.mu.Unlock()
	if got := cache.order(servers); !slices.Equal(got, servers) {
		t.Fatalf("order = %v after dnsDown, want %v", got, servers)
	}
}
