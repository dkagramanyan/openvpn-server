package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"net"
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
