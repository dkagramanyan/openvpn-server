package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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

// scriptedDNS is a DNS server that answers with what script says: the answer's
// code and addresses; answered false: silence.
func scriptedDNS(t *testing.T, script func(name string, kind dnsmessage.Type, times int) (code dnsmessage.RCode, addrs []string, answered bool)) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		b, asked := make([]byte, 2048), map[dnsmessage.Question]int{}
		for {
			n, peer, err := conn.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil {
				continue
			}
			q := m.Questions[0]
			asked[q]++
			code, addrs, answered := script(q.Name.String(), q.Type, asked[q])
			if !answered {
				continue
			}
			m.Response, m.RCode, m.Additionals = true, code, nil
			m.RecursionAvailable = q.Name.String() != "lame.test."
			alias := dnsmessage.MustNewName("alias.test.")
			if len(addrs) > 0 { // the address is behind a CNAME, as at most large sites
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class}, Body: &dnsmessage.CNAMEResource{CNAME: alias}})
			}
			for _, a := range addrs {
				m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: alias, Class: q.Class}, Body: &dnsmessage.UnknownResource{Type: q.Type, Data: netip.MustParseAddr(a).AsSlice()}})
			}
			answer, err := m.Pack()
			if err != nil {
				continue
			}
			conn.WriteTo(answer, peer)
		}
	}()
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}

func TestOneDNSServer(t *testing.T) {
	var mu sync.Mutex
	names := map[string]bool{}
	server := scriptedDNS(t, func(name string, kind dnsmessage.Type, times int) (dnsmessage.RCode, []string, bool) {
		mu.Lock()
		names[name] = true
		mu.Unlock()
		four, six := []string{"203.0.113.5", "203.0.113.6"}, []string{"2001:db8::5"}
		if kind == dnsmessage.TypeAAAA {
			four = six
		}
		switch name {
		case "both.test.":
			return 0, four, true
		case "lost.test.": // the first packet of each question is lost
			return 0, four, times > 1
		case "no-aaaa-answer.test.":
			return 0, four, kind == dnsmessage.TypeA
		case "six.test.":
			if kind == dnsmessage.TypeA {
				return 0, nil, true
			}
			return 0, six, true
		case "aaaa-fails.test.":
			if kind == dnsmessage.TypeA {
				return 0, four, true
			}
			return dnsmessage.RCodeServerFailure, nil, true
		case "empty.test.":
			return 0, nil, true
		case "lame.test.": // a server that does not look other zones up
			return 0, nil, true
		case "refused.test.":
			return dnsmessage.RCodeRefused, nil, true
		}
		return dnsmessage.RCodeNameError, nil, true
	})
	for _, c := range []struct {
		host         string
		want         string
		missing      bool
		least, below time.Duration
	}{
		{"both.test", "[203.0.113.5 203.0.113.6 2001:db8::5]", false, 0, dnsRetry},
		{"Both.Test.", "[203.0.113.5 203.0.113.6 2001:db8::5]", false, 0, dnsRetry},
		{"lost.test", "[203.0.113.5 203.0.113.6 2001:db8::5]", false, dnsRetry, 2 * dnsRetry},
		{"no-aaaa-answer.test", "[203.0.113.5 203.0.113.6]", false, dnsIPv6Wait, dnsRetry},
		{"six.test", "[2001:db8::5]", false, 0, dnsRetry},
		{"aaaa-fails.test", "[203.0.113.5 203.0.113.6]", false, 0, dnsRetry},
		{"empty.test", "[]", true, 0, dnsRetry},
		{"missing.test", "[]", true, 0, dnsRetry}, // and no search domain is tried
		{"refused.test", "[]", false, 0, dnsRetry},
		{"lame.test", "[]", false, 0, dnsRetry},
		{strings.Repeat("x", 64) + ".test", "[]", true, 0, dnsRetry},
	} {
		started := time.Now()
		addrs, err := lookup.query(context.Background(), server, c.host)
		var dnsErr *net.DNSError
		missing := errors.As(err, &dnsErr) && dnsErr.IsNotFound
		if fmt.Sprint(addrs) != c.want || missing != c.missing || (err == nil) != (len(addrs) > 0) {
			t.Errorf("%s: %v %v", c.host, addrs, err)
		}
		if took := time.Since(started); took < c.least || took > c.below {
			t.Errorf("%s took %v", c.host, took)
		}
		if err != nil && noAnswer(err) {
			t.Errorf("%s: an answer counts as silence: %v", c.host, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for name := range names {
		if !strings.HasSuffix(name, ".test.") {
			t.Errorf("the server was asked for %q", name)
		}
	}
}

// A server that answers only the IPv6 question has not answered: the next one is
// asked, or a client without IPv6 could not reach the name.
func TestDNSServerSilentOnIPv4(t *testing.T) {
	answer := func(ipv4 string, silent bool) netip.AddrPort {
		return scriptedDNS(t, func(_ string, kind dnsmessage.Type, _ int) (dnsmessage.RCode, []string, bool) {
			if kind == dnsmessage.TypeAAAA {
				return 0, []string{"2001:db8::5"}, true
			}
			return 0, []string{ipv4}, !silent
		})
	}
	first, second := answer("203.0.113.1", true), answer("203.0.113.2", false)
	cache := &dnsCache{query: lookup.query}
	addrs, err := cache.resolve(context.Background(), []netip.AddrPort{first, second}, "half.test")
	if err != nil || fmt.Sprint(addrs) != "[203.0.113.2 2001:db8::5]" {
		t.Fatalf("%v %v", addrs, err)
	}
}

// The phone's own DNS message: sent again when it is lost, passed to the next
// server when the first one answers with a failure, and answered with the
// truncated answer when the server has no DNS over TCP.
func TestPhonesDNSMessage(t *testing.T) {
	good := scriptedDNS(t, func(_ string, _ dnsmessage.Type, times int) (dnsmessage.RCode, []string, bool) {
		return 0, []string{"203.0.113.5"}, times > 1
	})
	bad := scriptedDNS(t, func(string, dnsmessage.Type, int) (dnsmessage.RCode, []string, bool) {
		return dnsmessage.RCodeServerFailure, nil, true
	})
	cache := &dnsCache{}
	started := time.Now()
	answer, err := cache.exchange(dnsQuery(t, 9, "example.test."), []netip.AddrPort{bad, good})
	if err != nil || answer[3]&0x0f != 0 || time.Since(started) < dnsRetry {
		t.Fatalf("answer %x: %v after %v", answer, err, time.Since(started))
	}
	if answer, err = cache.exchange(dnsQuery(t, 9, "example.test."), []netip.AddrPort{bad}); err != nil || answer[3]&0x0f != byte(dnsmessage.RCodeServerFailure) {
		t.Fatalf("the only server's failure: %x %v", answer, err)
	}
	if cache.silent[bad] != nil {
		t.Fatal("a server that answers with a failure counts as silent")
	}
	truncating, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}) // nothing listens on TCP
	if err != nil {
		t.Fatal(err)
	}
	defer truncating.Close()
	go func() {
		b := make([]byte, 2048)
		n, peer, _ := truncating.ReadFrom(b)
		answer := fakeAnswer(b[:n])
		answer[2] |= 0x02
		truncating.WriteTo([]byte("\xff\xffnot this query's"), peer) // ignored: another ID
		truncating.WriteTo(answer, peer)
	}()
	answer, err = cache.exchange(dnsQuery(t, 9, "example.test."), []netip.AddrPort{netip.MustParseAddrPort(truncating.LocalAddr().String())})
	if err != nil || fakeAddress(answer, 9) != "198.18.0.9" {
		t.Fatalf("truncated: %x %v", answer, err)
	}
}

// Names looked up at the same moment are one silence; and with many dead
// servers the last one is still asked.
func TestDNSServersUnderOneBurst(t *testing.T) {
	try := dnsTry
	dnsTry = 200 * time.Millisecond
	t.Cleanup(func() { dnsTry = try })
	dead := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53"), netip.MustParseAddrPort("192.0.2.2:53"), netip.MustParseAddrPort("192.0.2.3:53")}
	servers := append(slices.Clone(dead), netip.MustParseAddrPort("192.0.2.4:53"))
	cache := &dnsCache{query: func(ctx context.Context, server netip.AddrPort, _ string) ([]netip.Addr, error) {
		if server != servers[3] {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.5")}, nil
	}}
	var burst sync.WaitGroup
	for i := range 10 {
		burst.Go(func() {
			if _, err := cache.resolve(context.Background(), servers, fmt.Sprintf("n%d.test", i)); err != nil {
				t.Error(err)
			}
		})
	}
	burst.Wait()
	if got := cache.order(servers); !slices.Equal(got, servers) {
		t.Fatalf("one burst changed the order to %v", got)
	}
	dnsTry = time.Hour // each server's share of the time decides
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	if addrs, err := cache.ask(ctx, servers, "example.test"); err != nil || len(addrs) != 1 {
		t.Fatalf("the fourth server was not asked in time: %v %v", addrs, err)
	}
}
