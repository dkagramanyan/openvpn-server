package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"
)

// An app that connects to an IPv6 address it resolved itself gets nowhere when
// this host has no IPv6 route, or its policy carries none (a guest's), and some
// apps (Instagram's realtime channel) keep retrying that address instead of
// using IPv4. Over OpenVPN the phone has no IPv6 at all, so the app never tries.
// For such a TCP flow the relay answers 200, reads the TLS ClientHello, and
// connects to the server name in it exactly as a CONNECT to that name would:
// same lookup, same policy. A flow without a usable name is closed.
var helloWait = 2 * time.Second

const helloLimit = 16 << 10

// Only on ports where the client's TLS hello comes first: on any other (22, 80)
// the 200 would promise a connection that cannot be made, and the app would
// not try IPv4.
var tlsPorts = []string{"443", "465", "853", "993", "995", "5223", "8443"}

func ipv6Literal(target string) bool {
	host, port, _ := net.SplitHostPort(target)
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6() && !addr.Is4In6() && slices.Contains(tlsPorts, port)
}

// With "Phones look up names through the relay" in its profile a phone answers
// its apps' lookups itself, with made-up addresses from these ranges
// (SYNTHETIC_DNS in relay.py), and asks the relay for the name. Apps that open
// their own sockets (Meta's) still arrive with the made-up address. Nothing is
// there, and the app has no other address to try: TCP goes by the TLS server
// name on every port, whatever range the name is in, and UDP is refused at
// once. Both ranges are for documentation (RFC 5737, RFC 3849), so no real
// destination is in them.
var syntheticRanges = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}

// syntheticWait is longer than the other waits: there is no address to fall back to.
var syntheticWait = 5 * time.Second

var errSynthetic = errors.New("made-up address of the phone's own DNS")

func syntheticTarget(target string) bool {
	host, _, _ := net.SplitHostPort(target)
	addr, err := netip.ParseAddr(host)
	return err == nil && slices.ContainsFunc(syntheticRanges, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) })
}

// helloConn lets crypto/tls parse the client's first bytes and keeps them for
// the destination. Nothing is ever written back.
type helloConn struct {
	net.Conn
	reader io.Reader
	seen   []byte
}

func (c *helloConn) Read(b []byte) (int, error) {
	n, err := c.reader.Read(b)
	c.seen = append(c.seen, b[:n]...)
	return n, err
}
func (c *helloConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c *helloConn) Close() error                     { return nil }
func (c *helloConn) SetDeadline(time.Time) error      { return nil }
func (c *helloConn) SetReadDeadline(time.Time) error  { return nil }
func (c *helloConn) SetWriteDeadline(time.Time) error { return nil }

// clientHello reads a TLS ClientHello (at most helloLimit bytes) and returns
// its server name, "" when there is none, and every byte it read.
func clientHello(reader io.Reader) (name string, seen []byte) {
	info, seen := helloInfo(reader)
	if info != nil {
		name = info.ServerName
	}
	return name, seen
}

// helloInfo is the ClientHello as crypto/tls reads it, nil without one.
func helloInfo(reader io.Reader) (info *tls.ClientHelloInfo, seen []byte) {
	c := &helloConn{reader: io.LimitReader(reader, helloLimit)}
	_ = tls.Server(c, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		info = hello
		return nil, io.EOF // the hello is all that is wanted: stop the handshake
	}}).Handshake()
	return info, c.seen
}

// connectByName dials name:port for this client like a CONNECT to it.
func (s *relayServer) connectByName(ctx context.Context, name, port string, p policy) (context.Context, net.Conn, netip.AddrPort, error) {
	if _, err := netip.ParseAddr(name); name == "" || err == nil {
		return ctx, nil, netip.AddrPort{}, errNoIPv6
	}
	flow, started := flowFrom(ctx), time.Now()
	addresses, err := resolveAll(ctx, net.JoinHostPort(name, port), p)
	flow.took(stepDNS, started)
	if err != nil {
		return ctx, nil, netip.AddrPort{}, err
	}
	started = time.Now()
	conn, addr, err := s.connectTCP(ctx, addresses)
	flow.took(stepConnect, started)
	return ctx, conn, addr, err
}

// An app that resolves names itself (Meta's apps; on a relay phone apps resolve
// with the carrier's DNS, not through the relay) connects to real addresses,
// where an OpenVPN phone would have connected to the router's FakeIP for the
// name, and the router would have carried the flow by its name rules. So TCP
// to an IPv4 address on 443 is answered 200 first; when the TLS ClientHello
// names a server that this host's resolver puts in the router-proxied range,
// the flow goes by that name, as a CONNECT to it would (same policy). Anything
// else - another name, no name, not TLS, a server that speaks first (nothing
// arrives within literalWait) - is carried to the address as asked, with the
// bytes read so far. The wait includes a round trip to the phone, which sends
// its hello only after the 200: a slow mobile path takes most of a second.
var literalWait = time.Second

var literalPort = "443"

func (s *relayServer) inProxied(addr netip.Addr) bool {
	return slices.ContainsFunc(s.proxied, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) })
}

// literalByName: the target is an IPv4 address on the TLS port outside the
// proxied range (an address in it is the router's already).
func (s *relayServer) literalByName(target string) bool {
	host, port, _ := net.SplitHostPort(target)
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4() && port == literalPort && len(s.proxied) > 0 && !s.inProxied(addr)
}

// proxiedName reports whether the client's DNS servers (policy.upstreams)
// answers the name with an address in the proxied range.
func (s *relayServer) proxiedName(ctx context.Context, p policy, name string) bool {
	if _, err := netip.ParseAddr(name); name == "" || err == nil || len(s.proxied) == 0 {
		return false
	}
	// Long enough for the second DNS server when the first one is silent.
	ctx, cancel := context.WithTimeout(ctx, dnsTry+time.Second)
	defer cancel()
	addrs, err := lookup.resolve(ctx, p.upstreams(), name)
	return err == nil && slices.ContainsFunc(addrs, s.inProxied)
}

// refusal is the answer a CONNECT by name that failed this way would have had.
func refusal(err error) (status int, reason, proxyError string) {
	switch {
	case errors.Is(err, errDestinationDenied):
		return 403, "destination_denied", "destination_ip_prohibited"
	case errors.Is(err, errDNSFailed):
		return 502, "dns_failed", "dns_error"
	case errors.Is(err, errNoIPv6):
		return 502, "ipv6_unavailable", "destination_ip_unroutable"
	case errors.Is(err, errInvalidTarget):
		return 400, "invalid_target", "http_request_error"
	}
	return 502, "destination_unreachable", connectionError(err)
}

type helloResult struct {
	name string
	seen []byte
}

// helloWithin is clientHello for at most wait, on a stream that stays usable
// (an HTTP/2 read deadline would end the request body for good): upload
// yields every byte the client sends, in order, the ones read here first.
func helloWithin(reader io.Reader, wait time.Duration) (name string, upload io.Reader) {
	stop := new(atomic.Bool)
	done := make(chan helloResult, 1)
	go func() {
		name, seen := clientHello(stoppable{reader, stop})
		done <- helloResult{name, seen}
	}()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.name, io.MultiReader(bytes.NewReader(r.seen), reader)
	case <-timer.C:
		// A read under way finishes when the client sends or ends; its bytes come first.
		stop.Store(true)
		return "", &lateHello{done: done, reader: reader}
	}
}

// stoppable ends the hello reader once the wait is over.
type stoppable struct {
	io.Reader
	stop *atomic.Bool
}

func (s stoppable) Read(b []byte) (int, error) {
	if s.stop.Load() {
		return 0, io.EOF
	}
	return s.Reader.Read(b)
}

type lateHello struct {
	done   chan helloResult
	reader io.Reader
	rest   io.Reader
}

func (l *lateHello) Read(b []byte) (int, error) {
	if l.rest == nil {
		r := <-l.done
		l.rest = io.MultiReader(bytes.NewReader(r.seen), l.reader)
	}
	return l.rest.Read(b)
}
