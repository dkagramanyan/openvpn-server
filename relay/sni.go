package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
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

func ipv6Literal(target string) bool {
	host, _, _ := net.SplitHostPort(target)
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is6() && !addr.Is4In6()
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
	c := &helloConn{reader: io.LimitReader(reader, helloLimit)}
	_ = tls.Server(c, &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		name = hello.ServerName
		return nil, io.EOF // the name is all that is wanted: stop the handshake
	}}).Handshake()
	return name, c.seen
}

// connectByName dials name:port for this client like a CONNECT to it.
func (s *relayServer) connectByName(ctx context.Context, name, port string, p policy) (context.Context, net.Conn, netip.AddrPort, error) {
	if _, err := netip.ParseAddr(name); name == "" || err == nil {
		return ctx, nil, netip.AddrPort{}, errNoIPv6
	}
	ctx, addresses, err := s.resolveDestination(ctx, net.JoinHostPort(name, port), p, true)
	if err != nil {
		return ctx, nil, netip.AddrPort{}, err
	}
	conn, addr, err := s.connectTCP(ctx, addresses)
	return ctx, conn, addr, err
}
