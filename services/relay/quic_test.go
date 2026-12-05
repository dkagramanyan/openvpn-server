package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// capturePacketConn keeps what a QUIC client sends and never answers.
type capturePacketConn struct {
	mu     sync.Mutex
	sent   [][]byte
	closed chan struct{}
}

func (c *capturePacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, bytes.Clone(b))
	return len(b), nil
}
func (c *capturePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *capturePacketConn) Close() error { return nil }
func (c *capturePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}
func (c *capturePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *capturePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *capturePacketConn) SetWriteDeadline(time.Time) error { return nil }

// clientInitials are the first datagrams quic-go sends for a server name (""
// for none): its ClientHello, with a post-quantum key share, spans two.
func clientInitials(t *testing.T, name string, version quic.Version) [][]byte {
	t.Helper()
	conn := &capturePacketConn{closed: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	tr := &quic.Transport{Conn: conn}
	defer func() { close(conn.closed); tr.Close() }()
	_, _ = tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443},
		&tls.Config{ServerName: name, NextProtos: []string{"h3"}, InsecureSkipVerify: true}, &quic.Config{Versions: []quic.Version{version}})
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.sent) < 2 {
		t.Fatalf("%d datagrams: expected a ClientHello in two", len(conn.sent))
	}
	return conn.sent[:2] // the first flight; later ones are retransmissions
}

func TestQUICInitialServerName(t *testing.T) {
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		initials := clientInitials(t, "i.instagram.com", version)
		for _, order := range [][]int{{0, 1}, {1, 0}} {
			var h quicHello
			name, done := h.add(initials[order[0]])
			if done {
				t.Fatalf("%v %v: decided on half a ClientHello (%q)", version, order, name)
			}
			if name, done = h.add(initials[order[1]]); !done || name != "i.instagram.com" {
				t.Fatalf("%v %v: %q %v", version, order, name, done)
			}
		}
		var h quicHello
		for _, d := range clientInitials(t, "", version) {
			if name, done := h.add(d); done && name != "" {
				t.Fatalf("no server name: %q", name)
			}
		}
		if _, done := h.hello(); !done {
			t.Fatal("a hello without a server name is not decided")
		}
	}
	// Not decided: forward at once.
	tampered := bytes.Clone(clientInitials(t, "i.instagram.com", quic.Version1)[0])
	tampered[len(tampered)-1] ^= 1
	for what, datagram := range map[string][]byte{
		"STUN":            append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...),
		"short header":    append([]byte{0x40}, make([]byte, 40)...),
		"unknown version": append([]byte{0xc0, 0xff, 0, 0, 0x1d, 8}, make([]byte, 1200)...),
		"tampered":        tampered,
		"empty":           nil,
	} {
		var h quicHello
		if name, done := h.add(datagram); !done || name != "" {
			t.Errorf("%s: %q %v", what, name, done)
		}
	}
}

// sealInitial builds a client Initial (QUIC v1) holding the given frames, as a
// client that splits and reorders its ClientHello (Chrome does) sends it.
func sealInitial(dcid []byte, pn byte, frames []byte) []byte {
	v := quicVersions[1]
	aead, iv, hp := initialKeys(v, dcid)
	frames = append(frames, make([]byte, max(0, 1100-len(frames)))...) // PADDING
	header := append([]byte{0xc0, 0, 0, 0, 1, byte(len(dcid))}, dcid...)
	header = append(header, 0, 0) // no source connection ID, no token
	header = quicvarint.Append(header, uint64(1+len(frames)+16))
	pnOffset := len(header)
	header = append(header, pn)
	nonce := slices.Clone(iv)
	nonce[11] ^= pn
	packet := aead.Seal(header, nonce, frames, header)
	mask := make([]byte, 16)
	hp.Encrypt(mask, packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	packet[pnOffset] ^= mask[1]
	return packet
}

func cryptoFrame(offset int, data []byte) []byte {
	frame := quicvarint.Append([]byte{0x06}, uint64(offset))
	return append(quicvarint.Append(frame, uint64(len(data))), data...)
}

func TestQUICHelloInThreePacketsOutOfOrder(t *testing.T) {
	record := helloBytes(t, "graph.instagram.com")
	message := record[5 : 5+int(binary.BigEndian.Uint16(record[3:5]))] // the handshake message, as QUIC carries it
	dcid := make([]byte, 8)
	rand.Read(dcid)
	third := len(message) / 3
	parts := [][]byte{message[:third], message[third : 2*third], message[2*third:]}
	ack := []byte{0x02, 0, 0, 0, 0}
	packets := [][]byte{
		sealInitial(dcid, 0, append(cryptoFrame(2*third, parts[2]), cryptoFrame(0, parts[0][:10])...)),
		sealInitial(dcid, 1, append(append([]byte{0x01}, ack...), cryptoFrame(third, parts[1])...)),
		sealInitial(dcid, 2, cryptoFrame(0, parts[0])),
	}
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0}} {
		var h quicHello
		for i, p := range order {
			name, done := h.add(packets[p])
			if i < 2 && done || i == 2 && (!done || name != "graph.instagram.com") {
				t.Fatalf("order %v, packet %d: %q %v", order, i, name, done)
			}
		}
	}
	// Two packets in one datagram (coalesced).
	var h quicHello
	h.add(packets[0])
	if name, done := h.add(append(slices.Clone(packets[1]), packets[2]...)); !done || name != "graph.instagram.com" {
		t.Fatalf("coalesced: %q %v", name, done)
	}
}

// tunnelPacketConn lets a QUIC client run over a relay flow.
type tunnelPacketConn struct {
	capturePacketConn
	flow *tunnel
}

func (c *tunnelPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), c.flow.send(b) }
func (c *tunnelPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.flow.recv(b)
	return n, c.LocalAddr(), err
}

// QUIC to an IPv4 address on 443 is refused when its server name is one the
// router proxies (a client sees it at once and can go to TCP), and carried
// unchanged otherwise.
func TestQUICToLiteralByServerName(t *testing.T) {
	ip := localIP(t)
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	var mu sync.Mutex
	var received [][]byte // what reached the destination, in order
	reached := func(d []byte) int {
		mu.Lock()
		defer mu.Unlock()
		return slices.IndexFunc(received, func(r []byte) bool { return bytes.Equal(r, d) })
	}
	go func() {
		b := make([]byte, 65536)
		for {
			n, peer, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			mu.Lock()
			received = append(received, bytes.Clone(b[:n]))
			mu.Unlock()
			echo.WriteToUDP(b[:n], peer)
		}
	}()
	savedLookup, savedPort := lookup, literalPort
	t.Cleanup(func() { lookup, literalPort = savedLookup, savedPort }) // after the relays below have stopped
	lookup = &dnsCache{query: func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "i.instagram.com":
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		case "normal.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.7")}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}}
	_, literalPort, _ = net.SplitHostPort(echo.LocalAddr().String())
	proxied := clientInitials(t, "i.instagram.com", quic.Version1)
	normal := clientInitials(t, "normal.test", quic.Version1)

	// This host's address is the proxied range.
	fx := newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix(ip + "/32")} })
	fx.allow(false, "full")
	literal := net.JoinHostPort("192.0.2.1", literalPort)
	for _, path := range []string{"gateway", "h2", "h3"} {
		t.Run(path+"/proxied name", func(t *testing.T) {
			started := time.Now()
			flow := fx.connect(path, literal, true, "Bearer full:secret", nil)
			defer flow.close()
			if flow.status != 200 {
				t.Fatalf("status %d", flow.status)
			}
			for _, d := range proxied {
				flow.send(d)
			}
			if !flow.endsWithin(time.Second) {
				t.Fatal("the flow stays open")
			}
			e := fx.finished(func(e flowEvent) bool {
				return e.Target == literal && e.Time >= started.Unix() && e.Reason == "udp_unavailable"
			})
			if e.Status != 502 || e.UpstreamError != "sni=i.instagram.com" || e.BytesDown != 0 {
				t.Fatalf("event %+v", e)
			}
		})
		t.Run(path+"/a QUIC client fails at once", func(t *testing.T) {
			flow := fx.connect(path, literal, true, "Bearer full:secret", nil)
			defer flow.close()
			conn := &tunnelPacketConn{capturePacketConn{closed: make(chan struct{})}, flow}
			tr := &quic.Transport{Conn: conn}
			defer tr.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			started := time.Now()
			_, err := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443},
				&tls.Config{ServerName: "i.instagram.com", NextProtos: []string{"h3"}}, &quic.Config{})
			if err == nil || time.Since(started) > time.Second {
				t.Fatalf("dial: %v after %v", err, time.Since(started))
			}
			t.Logf("dial: %v after %v", err, time.Since(started))
		})
	}
	for _, d := range proxied {
		if reached(d) >= 0 {
			t.Fatal("a refused flow's datagram reached the destination")
		}
	}

	// The proxied range elsewhere: the datagrams go on, in order, unchanged.
	fx = newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")} })
	fx.allow(false, "full")
	direct := echo.LocalAddr().String()
	last := uint64(0)
	for _, path := range []string{"gateway", "h2", "h3"} {
		for _, c := range []struct {
			name      string
			datagrams [][]byte
			wait      bool // held until quicWait
			note      string
		}{
			{"another name", normal, false, "quic_sni=normal.test"},
			{"half a hello", proxied[:1], true, "quic_unread=0x1"}, // forwarded once the wait is over
			{"not QUIC", [][]byte{[]byte("STUN-ish payload")}, false, ""},
		} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				mu.Lock()
				received = nil
				mu.Unlock()
				flow := fx.connect(path, direct, true, "Bearer full:secret", nil)
				defer flow.close()
				started := time.Now() // the relay's own wait, not the connection to it
				for _, d := range c.datagrams {
					flow.send(d)
				}
				// What reached the destination (an echo of a full-size QUIC packet
				// does not fit an HTTP/3 datagram back).
				for slices.ContainsFunc(c.datagrams, func(d []byte) bool { return reached(d) < 0 }) && time.Since(started) < 2*time.Second {
					time.Sleep(5 * time.Millisecond)
				}
				if took := time.Since(started); took > quicWait+time.Second || c.wait != (took >= quicWait) {
					t.Fatalf("at the destination after %v", took)
				}
				for i := range c.datagrams[1:] {
					if reached(c.datagrams[i]) > reached(c.datagrams[i+1]) {
						t.Fatal("out of order")
					}
				}
				// The flow goes on (earlier echoes may come first).
				if flow.send([]byte("later")) != nil {
					t.Fatal("send")
				}
				for b := make([]byte, 2048); ; {
					n, err := flow.readWithin(b, 2*time.Second)
					if err != nil {
						t.Fatalf("no echo later: %v", err)
					}
					if string(b[:n]) == "later" {
						break
					}
				}
				flow.close()
				e := fx.finished(func(e flowEvent) bool { return e.Target == direct && e.Kind == "closed" && e.ID > last })
				last = e.ID
				if e.UpstreamError != c.note || e.Status != 200 {
					t.Fatalf("event %+v", e)
				}
			})
		}
	}
}
