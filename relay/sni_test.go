package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake()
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
	defer func(wait time.Duration, cache *dnsCache) { helloWait, lookup = wait, cache }(helloWait, lookup)
	helloWait = 400 * time.Millisecond
	fx := newRelayFixture(t, nil)
	echoIP, echoPort, _ := net.SplitHostPort(fx.tcp)
	lookup = &dnsCache{query: func(_ context.Context, host string) ([]netip.Addr, error) {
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
	literal := net.JoinHostPort("2001:db8::1", echoPort)
	hello := helloBytes(t, "echo.test")
	if len(hello) < 1300 {
		t.Fatalf("ClientHello of %d bytes: expected one larger than a packet", len(hello))
	}
	for _, path := range []string{"gateway", "h2", "h3"} {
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
	if probe, err := net.Dial("udp", "[2001:db8::1]:9"); err == nil {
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
