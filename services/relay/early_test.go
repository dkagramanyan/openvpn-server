package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// Bytes a client sends right after its ClientHello (TLS early data, or the
// rest of a pipelined handshake) reach the destination complete and in order,
// and its answer comes back, on every way a TCP flow can start: a name, an
// IPv4 address carried by the hello's name or as asked, an IPv6 address
// carried by name; over HTTP/2 and HTTP/3; in one write,
// in two, split inside the hello, and with the client's end of data right
// after them.
func TestBytesAfterTheClientHelloArrive(t *testing.T) {
	savedLookup, savedPort, savedPorts := lookup, literalPort, tlsPorts
	t.Cleanup(func() { lookup, literalPort, tlsPorts = savedLookup, savedPort, savedPorts })
	ip := localIP(t)
	lookup = &dnsCache{query: func(_ context.Context, _ netip.AddrPort, host string) ([]netip.Addr, error) {
		switch host {
		case "proxied.test", "echo.test":
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		case "normal.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}}
	target := destination(t, func(c net.Conn) {
		io.Copy(c, c)
		c.(*net.TCPConn).CloseWrite()
		time.Sleep(100 * time.Millisecond)
	})
	_, port, _ := net.SplitHostPort(target)
	literalPort, tlsPorts = port, []string{port} // before the relays start: their handlers read them
	open := func(proxied string) *relayFixture {
		fx := newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix(proxied)} })
		fx.setPolicy(func(r *http.Request) (int, policy) { // no IPv6, as a guest's or a host without it
			return 200, policy{Client: "full", URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
		})
		return fx
	}
	byName, asAsked := open(ip+"/32"), open("198.18.0.0/15")
	early := append([]byte{23, 3, 3, 1, 0}, bytes.Repeat([]byte("0-RTT "), 43)[:256]...) // an application data record
	for _, c := range []struct {
		name, target, sni, logged string
		fx                        *relayFixture
	}{
		{"name", net.JoinHostPort("echo.test", port), "echo.test", "", byName},
		{"IPv4 by name", net.JoinHostPort("192.0.2.1", port), "proxied.test", "sni=proxied.test", byName},
		{"IPv4 as asked", target, "normal.test", "", asAsked},
		{"IPv6 by name", net.JoinHostPort("2001:db8::1", port), "echo.test", "sni=echo.test", byName},
	} {
		hello := helloBytes(t, c.sni)
		for _, path := range []string{"h2", "h3"} {
			for _, w := range []struct {
				name   string
				pieces [][]byte
				pause  time.Duration
			}{
				{"one write", [][]byte{append(bytes.Clone(hello), early...)}, 0},
				{"two writes", [][]byte{hello, early}, 0},
				{"two writes, 20 ms apart", [][]byte{hello, early}, 20 * time.Millisecond},
				{"split in the hello", [][]byte{hello[:900], append(bytes.Clone(hello[900:]), early...)}, 0},
			} {
				for _, half := range []bool{false, true} {
					name := c.name + "/" + path + "/" + w.name
					if half {
						name += ", then the end"
					}
					t.Run(name, func(t *testing.T) {
						flow := c.fx.connect(path, c.target, false, "Bearer full:secret", nil)
						defer flow.close()
						if flow.status != 200 {
							t.Fatalf("status %d", flow.status)
						}
						var sent []byte
						for _, piece := range w.pieces {
							if err := flow.send(piece); err != nil {
								t.Fatal(err)
							}
							sent = append(sent, piece...)
							time.Sleep(w.pause)
						}
						if half {
							flow.half()
						}
						if half { // everything, then the destination's end (a read may bring both)
							var got []byte
							for b := make([]byte, 32768); ; {
								n, err := flow.readWithin(b, 2*time.Second)
								got = append(got, b[:n]...)
								if err == io.EOF {
									break
								} else if err != nil {
									t.Fatalf("after %d of %d bytes: %v", len(got), len(sent), err)
								}
							}
							if !bytes.Equal(got, sent) {
								t.Fatalf("%d of %d bytes came back before the end", len(got), len(sent))
							}
						} else if err := returned(flow, sent); err != nil {
							t.Fatal(err)
						} else if flow.echo([]byte("and the rest of the handshake"), 2*time.Second) != nil {
							t.Fatal("no echo after the early bytes")
						}
						flow.close()
						e := c.fx.finished(func(e flowEvent) bool { return e.Target == c.target && e.Transport == transportOf[path] })
						if e.UpstreamError != c.logged || e.Address != target || e.TLS == nil || e.TLS.SNI != c.sni || e.TLSServer != "handshake" {
							t.Errorf("event %+v, hello %+v", e, e.TLS)
						}
						if e.BytesUp < int64(len(sent)) || e.BytesDown != e.BytesUp || e.DownSent != e.BytesDown {
							t.Errorf("bytes: up %d, down %d, passed on %d; sent %d", e.BytesUp, e.BytesDown, e.DownSent, len(sent))
						}
					})
				}
			}
		}
	}

	// A hello that arrives after the wait for it (literalWait: a slow path to
	// the client) is not read: the flow goes to the address as asked, where the
	// router would have carried it by name. The log shows it: the whole wait in
	// hello_ms, the hello's name in tls.sni, and no sni= in upstream_error.
	for _, path := range []string{"h2", "h3"} {
		t.Run("late hello/"+path, func(t *testing.T) {
			hello := helloBytes(t, "proxied.test")
			started := time.Now()
			flow := asAsked.connect(path, target, false, "Bearer full:secret", nil)
			defer flow.close()
			time.Sleep(literalWait + 100*time.Millisecond)
			if flow.send(hello) != nil || returned(flow, hello) != nil {
				t.Fatal("the late hello did not reach the address")
			}
			flow.close()
			e := asAsked.finished(func(e flowEvent) bool {
				return e.Target == target && e.Transport == transportOf[path] && e.Time >= started.Unix() && e.Hello >= literalWait.Milliseconds()
			})
			if e.UpstreamError != "" || e.TLS == nil || e.TLS.SNI != "proxied.test" || strings.HasPrefix(e.UpstreamError, "sni=") {
				t.Errorf("event %+v", e)
			}
		})
	}
}
