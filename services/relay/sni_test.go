package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// helloBytes is the ClientHello crypto/tls sends for a server name ("" = none);
// with the post-quantum key share it is larger than one packet.
func helloBytes(t *testing.T, name string) []byte {
	t.Helper()
	return helloFrom(t, &tls.Config{ServerName: name, InsecureSkipVerify: true})
}

func helloFrom(t *testing.T, config *tls.Config) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		tls.Client(client, config).Handshake()
		client.Close()
	}()
	b := make([]byte, 16384)
	n, err := server.Read(b)
	if err != nil || n < 200 {
		t.Fatalf("no ClientHello: %d bytes, %v", n, err)
	}
	return b[:n]
}

// returned waits for the echo server to send back what reached it: every byte
// the client sent, once, in order.
func returned(flow *tunnel, sent []byte) error {
	got := make([]byte, 0, len(sent))
	for len(got) < len(sent) {
		b := make([]byte, 32768)
		n, err := flow.readWithin(b, 2*time.Second)
		if err != nil {
			return fmt.Errorf("after %d of %d bytes: %w", len(got), len(sent), err)
		}
		got = append(got, b[:n]...)
	}
	if !bytes.Equal(got, sent) {
		return errors.New("the destination did not get the client's bytes as sent")
	}
	return nil
}

// TCP to an IPv6 literal the relay cannot use is carried to the TLS server name
// instead, under the same policy as a CONNECT to that name; without a usable
// name the flow is closed and logged as the refusal it would have been.
func TestIPv6LiteralGoesByServerName(t *testing.T) {
	savedWait, savedLookup, savedPorts := helloWait, lookup, tlsPorts
	t.Cleanup(func() { helloWait, lookup, tlsPorts = savedWait, savedLookup, savedPorts }) // after the relay below has stopped
	helloWait = 400 * time.Millisecond
	fx := newRelayFixture(t, nil)
	echoIP, echoPort, _ := net.SplitHostPort(fx.tcp)
	tlsPorts = []string{echoPort}
	lookup = &dnsCache{query: func(_ context.Context, _ netip.AddrPort, host string) ([]netip.Addr, error) {
		switch host {
		case "echo.test":
			return []netip.Addr{netip.MustParseAddr(echoIP)}, nil
		case "six.test":
			return []netip.Addr{netip.MustParseAddr("2001:db8::2")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}}
	// Neither role's policy carries IPv6 here; the echo server is on this host's
	// own network, so local for the guest.
	fx.setPolicy(func(r *http.Request) (int, policy) {
		name, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return 200, policy{Client: name, URL: fx.origin, Guest: name == "guest:secret", CIDRs: []string{"0.0.0.0/0"}}
	})
	literal := net.JoinHostPort("3fff::1", echoPort)
	// A port where TLS does not come first: refused at once, so the app takes IPv4.
	for _, path := range []string{"h2", "h3"} {
		flow := fx.connect(path, "[3fff::1]:22", false, "Bearer full:secret", nil)
		flow.close()
		if flow.status != 502 {
			t.Fatalf("%s: IPv6 on port 22 gets %d", path, flow.status)
		}
	}
	hello := helloBytes(t, "echo.test")
	if len(hello) < 1300 {
		t.Fatalf("ClientHello of %d bytes: expected one larger than a packet", len(hello))
	}
	for _, path := range []string{"h2", "h3"} {
		for _, c := range []struct {
			name, role string
			pieces     [][]byte
			carried    bool
		}{
			{"whole hello", "full", [][]byte{hello}, true},
			{"hello in pieces", "full", [][]byte{hello[:3], hello[3:700], hello[700:]}, true},
			{"hello and more at once", "full", [][]byte{append(bytes.Clone(hello), "next bytes"...)}, true},
			{"no server name", "full", [][]byte{helloBytes(t, "")}, false},
			{"not TLS", "full", [][]byte{[]byte("GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n")}, false},
			{"nothing sent", "full", nil, false},
			{"half a hello", "full", [][]byte{hello[:600]}, false},
			{"name with IPv6 only", "full", [][]byte{helloBytes(t, "six.test")}, false},
			{"name not in DNS", "full", [][]byte{helloBytes(t, "missing.test")}, false},
			{"guest, local name", "guest", [][]byte{hello}, false},
		} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				started := time.Now()
				flow := fx.connect(path, literal, false, "Bearer "+c.role+":secret", nil)
				defer flow.close()
				if flow.status != 200 {
					t.Fatalf("status %d", flow.status)
				}
				var sent []byte
				for _, piece := range c.pieces {
					if err := flow.send(piece); err != nil {
						t.Fatal(err)
					}
					sent = append(sent, piece...)
					time.Sleep(30 * time.Millisecond)
				}
				if !c.carried {
					if !flow.endsWithin(helloWait + time.Second) {
						t.Fatal("the flow stays open")
					}
					e := fx.finished(func(e flowEvent) bool { return e.Target == literal && e.Time >= started.Unix() && e.Kind == "failed" })
					if e.Status != 502 || e.Reason != "ipv6_unavailable" || e.UpstreamError != "destination_ip_unroutable" || e.Address != "" {
						t.Fatalf("event %+v", e)
					}
					return
				}
				if err := returned(flow, sent); err != nil {
					t.Fatal(err)
				}
				if flow.echo([]byte("after the hello"), 2*time.Second) != nil {
					t.Fatal("no echo after the hello")
				}
				flow.close()
				e := fx.finished(func(e flowEvent) bool { return e.Target == literal && e.Kind == "closed" && e.UpstreamError != "" })
				if e.UpstreamError != "sni=echo.test" || e.Address != fx.tcp || e.Status != 200 {
					t.Fatalf("event %+v", e)
				}
			})
		}
	}
	// A policy with IPv6 on a host without an IPv6 route: the dial fails at once
	// and the flow goes by name too.
	if probe, err := net.Dial("udp", "[3fff::1]:9"); err == nil {
		probe.Close()
		t.Log("this host has an IPv6 route: the no-route case is not tested")
		return
	}
	fx.allow(false, "full")
	flow := fx.connect("h3", literal, false, "Bearer full:secret", nil)
	defer flow.close()
	if flow.status != 200 || flow.send(hello) != nil || returned(flow, hello) != nil {
		t.Fatalf("status %d or no echo", flow.status)
	}
	silent := fx.connect("h2", literal, false, "Bearer full:secret", nil)
	defer silent.close()
	if !silent.endsWithin(helloWait + time.Second) {
		t.Fatal("the flow stays open")
	}
	fx.finished(func(e flowEvent) bool {
		return e.Target == literal && e.Reason == "destination_unreachable" && e.Status == 502
	})
}

// TCP to an IPv4 address on 443 goes by the TLS server name when this host's
// resolver puts the name in the router-proxied range, as an OpenVPN phone's
// connection to the router's FakeIP would; anything else goes to the address.
func TestIPv4LiteralGoesByProxiedName(t *testing.T) {
	savedLookup, savedPort := lookup, literalPort
	t.Cleanup(func() { lookup, literalPort = savedLookup, savedPort }) // after the relays below have stopped
	ip := localIP(t)
	lookup = &dnsCache{query: func(_ context.Context, _ netip.AddrPort, host string) ([]netip.Addr, error) {
		switch host {
		case "proxied.test":
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		case "normal.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}}
	byName := func(t *testing.T, fx *relayFixture) {
		fx.setPolicy(func(r *http.Request) (int, policy) {
			name, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			return 200, policy{Client: name, URL: fx.origin, Guest: name == "guest:secret", CIDRs: []string{"0.0.0.0/0"}}
		})
	}
	echo, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	_, echoPort, _ := net.SplitHostPort(echo.Addr().String())
	// The proxied range is this host's address: the name's address is the echo
	// server, and local for a guest. The literal itself leads nowhere.
	literalPort = echoPort // before the relay starts: its handlers read it
	fx := newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix(ip + "/32")} })
	byName(t, fx)
	literal := net.JoinHostPort("203.0.113.1", echoPort)
	hello := helloBytes(t, "proxied.test")
	for _, path := range []string{"h2", "h3"} {
		t.Run(path+"/proxied name", func(t *testing.T) {
			flow := fx.connect(path, literal, false, "Bearer full:secret", nil)
			defer flow.close()
			if flow.status != 200 || flow.send(hello) != nil {
				t.Fatalf("status %d", flow.status)
			}
			if err := returned(flow, hello); err != nil {
				t.Fatal(err)
			}
			if flow.echo([]byte("after the hello"), 2*time.Second) != nil {
				t.Fatal("no echo after the hello")
			}
			flow.close()
			e := fx.finished(func(e flowEvent) bool { return e.Target == literal && e.Kind == "closed" })
			if e.UpstreamError != "sni=proxied.test" || e.Address != echo.Addr().String() {
				t.Fatalf("event %+v", e)
			}
		})
		t.Run(path+"/guest, name of a local address", func(t *testing.T) {
			started := time.Now()
			flow := fx.connect(path, literal, false, "Bearer guest:secret", nil)
			defer flow.close()
			if flow.status != 200 || flow.send(hello) != nil {
				t.Fatalf("status %d", flow.status)
			}
			if !flow.endsWithin(time.Second) {
				t.Fatal("the flow stays open")
			}
			e := fx.finished(func(e flowEvent) bool {
				return e.Target == literal && e.Guest && e.Time >= started.Unix() && e.Kind == "denied"
			})
			if e.Status != 403 || e.Reason != "destination_denied" || e.Address != "" {
				t.Fatalf("event %+v", e)
			}
		})
	}

	// The router's range elsewhere: the address as asked, at once or after the wait.
	elsewhere := func(port string) *relayFixture {
		literalPort = port // before the relay starts: its handlers read it
		fx := newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")} })
		byName(t, fx)
		return fx
	}
	fx = elsewhere(echoPort)
	direct := echo.Addr().String()
	for _, path := range []string{"h2", "h3"} {
		for _, c := range []struct {
			name    string
			payload []byte
		}{{"another name", helloBytes(t, "normal.test")}, {"no name", helloBytes(t, "")}, {"not TLS", []byte("echo\n")}} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				flow := fx.connect(path, direct, false, "Bearer full:secret", nil)
				defer flow.close()
				started := time.Now() // the relay's own wait, not the connection to it
				if flow.status != 200 || flow.send(c.payload) != nil {
					t.Fatalf("status %d", flow.status)
				}
				if err := returned(flow, c.payload); err != nil {
					t.Fatal(err)
				}
				if took := time.Since(started); took > literalWait {
					t.Fatalf("%v until the echo: the relay waited", took)
				}
			})
		}
	}
	e := fx.finished(func(e flowEvent) bool { return e.Target == direct && e.Kind == "closed" })
	if e.UpstreamError != "" || e.Address != direct {
		t.Fatalf("event %+v", e)
	}
	banner, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer banner.Close()
	go func() {
		for {
			c, err := banner.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.WriteString(c, "220 ready\r\n"); io.Copy(c, c) }()
		}
	}()
	_, port, _ := net.SplitHostPort(banner.Addr().String())
	fx = elsewhere(port)
	for _, path := range []string{"h2", "h3"} {
		t.Run(path+"/server speaks first", func(t *testing.T) {
			started := time.Now()
			flow := fx.connect(path, banner.Addr().String(), false, "Bearer full:secret", nil)
			defer flow.close()
			b := make([]byte, 64)
			n, err := flow.readWithin(b, literalWait+time.Second)
			if err != nil || string(b[:n]) != "220 ready\r\n" {
				t.Fatalf("banner %q: %v", b[:n], err)
			}
			if took := time.Since(started); took < literalWait || took > literalWait+time.Second {
				t.Fatalf("banner after %v", took)
			}
			if flow.echo([]byte("EHLO relay\r\n"), 2*time.Second) != nil {
				t.Fatal("no echo after the banner")
			}
		})
	}
}

// An address the phone's own DNS made up (syntheticRanges) is never dialled:
// TCP goes by the TLS server name on any port, also a name the router does not
// proxy, and UDP is refused at once.
func TestSyntheticAddressGoesByServerName(t *testing.T) {
	savedWait, savedLookup := syntheticWait, lookup
	t.Cleanup(func() { syntheticWait, lookup = savedWait, savedLookup }) // after the relay below has stopped
	syntheticWait = 400 * time.Millisecond
	fx := newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")} })
	echoIP, echoPort, _ := net.SplitHostPort(fx.tcp)
	lookup = &dnsCache{query: func(_ context.Context, _ netip.AddrPort, host string) ([]netip.Addr, error) {
		if host == "echo.test" {
			return []netip.Addr{netip.MustParseAddr(echoIP)}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}}
	fx.setPolicy(func(r *http.Request) (int, policy) {
		name, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return 200, policy{Client: name, URL: fx.origin, Guest: name == "guest:secret", CIDRs: []string{"0.0.0.0/0", "::/0"}}
	})
	hello := helloBytes(t, "echo.test")
	var last uint64 // the events of earlier flows look the same
	for _, path := range []string{"h2", "h3"} {
		for _, host := range []string{"192.0.2.87", "2001:db8:a23a::c666"} {
			target := net.JoinHostPort(host, echoPort)
			t.Run(path+"/"+host, func(t *testing.T) {
				flow := fx.connect(path, target, false, "Bearer full:secret", nil)
				defer flow.close()
				if flow.status != 200 || flow.send(hello) != nil {
					t.Fatalf("status %d", flow.status)
				}
				if err := returned(flow, hello); err != nil {
					t.Fatal(err)
				}
				flow.close()
				e := fx.finished(func(e flowEvent) bool { return e.ID > last && e.Target == target && e.Kind == "closed" })
				last = e.ID
				if e.UpstreamError != "sni=echo.test" || e.Address != fx.tcp {
					t.Fatalf("event %+v", e)
				}
			})
			for _, c := range []struct {
				name, role string
				payload    []byte
				status     int
				reason     string
			}{
				{"nothing sent", "full", nil, 502, "destination_unreachable"},
				{"not TLS", "full", []byte("SSH-2.0-client\r\n"), 502, "destination_unreachable"},
				{"no name", "full", helloBytes(t, ""), 502, "destination_unreachable"},
				{"name not in DNS", "full", helloBytes(t, "missing.test"), 502, "dns_failed"},
				{"guest, local name", "guest", hello, 403, "destination_denied"},
			} {
				t.Run(path+"/"+host+"/"+c.name, func(t *testing.T) {
					flow := fx.connect(path, target, false, "Bearer "+c.role+":secret", nil)
					defer flow.close()
					if flow.status != 200 || c.payload != nil && flow.send(c.payload) != nil {
						t.Fatalf("status %d", flow.status)
					}
					if !flow.endsWithin(syntheticWait + time.Second) {
						t.Fatal("the flow stays open")
					}
					e := fx.finished(func(e flowEvent) bool {
						return e.ID > last && e.Target == target && e.Guest == (c.role == "guest") && e.Status == c.status && e.Reason == c.reason
					})
					last = e.ID
					if e.Address != "" {
						t.Fatalf("event %+v", e)
					}
				})
			}
			t.Run(path+"/"+host+"/UDP", func(t *testing.T) {
				flow := fx.connect(path, target, true, "Bearer full:secret", nil)
				flow.close()
				if flow.status != 502 {
					t.Fatalf("status %d", flow.status)
				}
				last = fx.finished(func(e flowEvent) bool {
					return e.ID > last && e.Target == target && e.Protocol == "UDP" && e.Reason == "udp_unavailable"
				}).ID
			})
		}
	}
}
