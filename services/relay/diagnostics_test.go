package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crypto/tls"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// destination runs a TCP server on the host's LAN address with one behaviour.
func destination(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(localIP(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	// A port the kernel hands out again would match an earlier flow's event.
	for _, used := destinations.LoadOrStore(l.Addr().String(), true); used; _, used = destinations.LoadOrStore(l.Addr().String(), true) {
		again, err := net.Listen("tcp", net.JoinHostPort(localIP(t), "0"))
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
		l = again
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return l.Addr().String()
}

var destinations sync.Map

var transportOf = map[string]string{"gateway": "http2", "h2": "http2", "h3": "http3"}

// closedFlow is the final event of the flow to a destination used once.
func closedFlow(fx *relayFixture, target string) flowEvent {
	return fx.finished(func(e flowEvent) bool { return e.Target == target })
}

// A flow's line says which side ended it and how, when the destination first
// answered, when the last byte passed each way, and which connection of the
// client carried it.
func TestFlowLineSaysWhoEndedTheFlow(t *testing.T) {
	savedServer, savedIdle := dnsServer, dnsIdle
	t.Cleanup(func() { dnsServer, dnsIdle = savedServer, savedIdle })
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	dnsIdle = 200 * time.Millisecond
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full", "leaving")
	echo := func(c net.Conn) { io.Copy(c, c) }
	for _, path := range []string{"gateway", "h2", "h3"} {
		t.Run(path+"/client", func(t *testing.T) {
			target := destination(t, echo)
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			if flow.status != 200 || flow.echo([]byte("twelve bytes"), 2*time.Second) != nil {
				t.Fatalf("status %d or no echo", flow.status)
			}
			flow.close()
			e := closedFlow(fx, target)
			if e.ClosedBy != "client" || !strings.Contains("eof cancel reset", e.Close) || e.Close == "" {
				t.Errorf("closed by %q %q", e.ClosedBy, e.Close)
			}
			if e.FirstByte == nil || e.UpLast == nil || e.DownLast == nil || *e.DownLast < *e.FirstByte || *e.DownLast > e.Duration {
				t.Errorf("times: %+v", e)
			}
			if e.BytesUp != 12 || e.BytesDown != 12 || e.DownSent != 12 {
				t.Errorf("bytes: up %d down %d sent %d", e.BytesUp, e.BytesDown, e.DownSent)
			}
			if e.Conn == "" || e.Remote == "" || e.Transport != transportOf[path] || (e.Conn[0] == 'q') != (path == "h3") {
				t.Errorf("connection %q remote %q", e.Conn, e.Remote)
			}
			if e.TLS != nil || e.TLSServer != "" {
				t.Errorf("TLS in a flow without it: %+v", e)
			}
		})
		t.Run(path+"/target ends", func(t *testing.T) {
			target := destination(t, func(c net.Conn) { io.WriteString(c, "bye") })
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			defer flow.close()
			if !flow.endsWithin(2 * time.Second) {
				t.Fatal("the flow stays open")
			}
			if e := closedFlow(fx, target); e.ClosedBy != "target" || e.Close != "eof" || e.BytesDown != 3 || e.FirstByte == nil {
				t.Errorf("event %+v", e)
			}
		})
		t.Run(path+"/target resets", func(t *testing.T) {
			target := destination(t, func(c net.Conn) {
				c.Read(make([]byte, 1))
				c.(*net.TCPConn).SetLinger(0)
			})
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			defer flow.close()
			if flow.send([]byte("x")) != nil || !flow.endsWithin(2*time.Second) {
				t.Fatal("the flow stays open")
			}
			if e := closedFlow(fx, target); e.ClosedBy != "target" || e.Close != "reset" {
				t.Errorf("closed by %q %q", e.ClosedBy, e.Close)
			}
		})
		t.Run(path+"/target silent", func(t *testing.T) {
			target := destination(t, func(c net.Conn) { io.Copy(io.Discard, c) })
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			if flow.send([]byte("anyone?")) != nil {
				t.Fatal("send")
			}
			time.Sleep(50 * time.Millisecond)
			flow.close()
			e := closedFlow(fx, target)
			if e.FirstByte != nil || e.DownLast != nil || e.BytesDown != 0 || e.DownSent != 0 || e.UpLast == nil || e.ClosedBy != "client" {
				t.Errorf("event %+v", e)
			}
			if data, _ := json.Marshal(e); strings.Contains(string(data), "first_byte_ms") || strings.Contains(string(data), "down_sent") {
				t.Errorf("empty fields in the line: %s", data)
			}
		})
		t.Run(path+"/relay, revoked", func(t *testing.T) {
			target := destination(t, echo)
			flow := fx.connect(path, target, false, "Bearer leaving:secret", nil)
			defer flow.close()
			if flow.status != 200 || flow.echo([]byte("before"), 2*time.Second) != nil {
				t.Fatalf("status %d", flow.status)
			}
			fx.allow(false, "full")
			defer fx.allow(false, "full", "leaving")
			if !flow.endsWithin(2 * time.Second) {
				t.Fatal("the flow stays open")
			}
			if e := closedFlow(fx, target); e.ClosedBy != "relay" || e.Close != "policy" || e.Reason != "access_revoked" {
				t.Errorf("event %+v", e)
			}
		})
		t.Run(path+"/relay, idle", func(t *testing.T) {
			started := time.Now()
			flow := fx.connect(path, "8.8.4.4:53", false, "Bearer full:secret", nil)
			defer flow.close()
			if flow.status != 200 || !flow.endsWithin(2*time.Second) {
				t.Fatalf("status %d, or the idle flow stays open", flow.status)
			}
			e := fx.finished(func(e flowEvent) bool {
				return e.Target == "8.8.4.4:53" && e.Transport == transportOf[path] && e.Time >= started.Unix() && e.Conn != ""
			})
			if e.ClosedBy != "relay" || e.Close != "idle" || e.FirstByte != nil {
				t.Errorf("event %+v", e)
			}
		})
		t.Run(path+"/relay, refused", func(t *testing.T) {
			started := time.Now()
			flow := fx.connect(path, "127.0.0.1:9", false, "Bearer full:secret", nil)
			defer flow.close()
			e := fx.finished(func(e flowEvent) bool {
				return e.Target == "127.0.0.1:9" && e.Transport == transportOf[path] && e.Time >= started.Unix() && e.Conn != ""
			})
			if flow.status != 403 || e.Kind != "denied" || e.ClosedBy != "relay" || e.Close != "policy" {
				t.Errorf("status %d, event %+v", flow.status, e)
			}
		})
		t.Run(path+"/datagrams", func(t *testing.T) {
			udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(fx.ip)})
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			go func() {
				b := make([]byte, 65536)
				for {
					n, peer, err := udp.ReadFromUDP(b)
					if err != nil {
						return
					}
					udp.WriteToUDP(b[:n], peer)
				}
			}()
			target := udp.LocalAddr().String()
			flow := fx.connect(path, target, true, "Bearer full:secret", nil)
			if flow.status != 200 {
				t.Fatalf("status %d", flow.status)
			}
			for _, size := range []int{10, 1100, 500} {
				if err := flow.echo(bytes.Repeat([]byte("d"), size), 2*time.Second); err != nil {
					t.Fatal(err)
				}
			}
			flow.close()
			e := closedFlow(fx, target)
			if e.DgramsUp != 3 || e.DgramsDown != 3 || e.DgramMaxUp != 1100 || e.DgramMaxDn != 1100 || e.DgramDrops != 0 ||
				e.BytesUp != 1610 || e.BytesDown != 1610 || e.DownSent != 1610 || e.ClosedBy != "client" || e.TLS != nil {
				t.Errorf("event %+v", e)
			}
		})
	}
}

// The destination's bytes that the client does not take stay visible: read
// from the destination (bytes_down) but not passed on (down_sent), with the
// time the relay has been waiting to write, while the flow is open and after.
func TestStalledClientIsVisible(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	for _, path := range []string{"gateway", "h2", "h3"} {
		t.Run(path, func(t *testing.T) {
			target := destination(t, func(c net.Conn) {
				c.Write(make([]byte, 32<<20))
				io.Copy(io.Discard, c)
			})
			flow := fx.connect(path, target, false, "Bearer full:secret", nil) // and never reads
			if flow.status != 200 {
				t.Fatalf("status %d", flow.status)
			}
			live := func() flowEvent {
				for _, e := range readActivity(t, fx.s.activity, "/status").Active {
					if e.Target == target {
						return e
					}
				}
				return flowEvent{}
			}
			var stalled flowEvent
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if stalled = live(); stalled.DownWait >= 300 {
					break
				}
			}
			if stalled.DownWait < 300 || stalled.BytesDown <= stalled.DownSent || stalled.DownSent == 0 || stalled.DownLast == nil {
				t.Fatalf("the stall does not show: %+v", stalled)
			}
			time.Sleep(200 * time.Millisecond)
			if later := live(); later.DownWait < stalled.DownWait+150 || later.DownSent != stalled.DownSent {
				t.Fatalf("the wait does not grow: %d ms, then %d ms", stalled.DownWait, later.DownWait)
			}
			flow.close()
			e := closedFlow(fx, target)
			if e.BytesDown <= e.DownSent || e.DownWait < stalled.DownWait+150 || e.ClosedBy != "client" {
				t.Fatalf("event %+v", e)
			}
			t.Logf("%s: read %d, passed on %d, waited %d ms, last byte at %d ms of %d", path, e.BytesDown, e.DownSent, e.DownWait, *e.DownLast, e.Duration)
		})
	}
}

// withExtension appends an empty extension to a ClientHello in one record.
func withExtension(t *testing.T, hello []byte, id uint16) []byte {
	t.Helper()
	b := bytes.Clone(hello)
	p := 5 + 4 + 2 + 32                   // record and handshake headers, version, random
	p += 1 + int(b[p])                    // session ID
	p += 2 + (int(b[p])<<8 | int(b[p+1])) // cipher suites
	p += 1 + int(b[p])                    // compression methods
	if 5+(int(b[3])<<8|int(b[4])) != len(b) || p+2+(int(b[p])<<8|int(b[p+1])) != len(b) {
		t.Fatal("not a ClientHello in one record")
	}
	add := func(at, size, n int) {
		v := 0
		for i := range size {
			v = v<<8 | int(b[at+i])
		}
		v += n
		for i := range size {
			b[at+i] = byte(v >> (8 * (size - 1 - i)))
		}
	}
	add(3, 2, 4)
	add(6, 3, 4)
	add(p, 2, 4)
	return append(b, byte(id>>8), byte(id), 0, 0)
}

// The ClientHello is read from the bytes as they pass: its server name, ALPN
// and whether it resumes a session, carries early data or ECH.
func TestClientHelloInTheFlowLine(t *testing.T) {
	plain := helloFrom(t, &tls.Config{ServerName: "site.test", NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true})
	early := withExtension(t, plain, 42)
	earlyData := append(bytes.Clone(early), 23, 3, 3, 0, 5, 1, 2, 3, 4, 5) // the 0-RTT record after it
	sniffed := func(pieces ...[]byte) (*tlsHello, []byte) {
		flow := newActivity("http2").begin()
		var passed bytes.Buffer
		for _, piece := range pieces {
			if n, err := (trafficWriter{&passed, flow, true}).Write(piece); n != len(piece) || err != nil {
				t.Fatal("write")
			}
		}
		return flow.snapshot("closed").TLS, passed.Bytes()
	}
	var bytewise [][]byte
	for i := range plain {
		bytewise = append(bytewise, plain[i:i+1])
	}
	for name, pieces := range map[string][][]byte{
		"one write":       {plain},
		"with more bytes": {append(bytes.Clone(plain), "more"...)},
		"two writes":      {plain[:700], plain[700:]},
		"header split":    {plain[:3], plain[3:]},
		"byte by byte":    bytewise,
	} {
		hello, passed := sniffed(pieces...)
		if hello == nil || hello.SNI != "site.test" || strings.Join(hello.ALPN, ",") != "h2,http/1.1" || hello.Length != len(plain)-5 ||
			hello.EarlyData || hello.PSK || hello.ECH {
			t.Errorf("%s: %+v", name, hello)
		}
		if !bytes.Equal(passed, bytes.Join(pieces, nil)) {
			t.Errorf("%s: the bytes changed on the way", name)
		}
	}
	if hello, passed := sniffed(earlyData[:900], earlyData[900:]); hello == nil || !hello.EarlyData || hello.SNI != "site.test" || !bytes.Equal(passed, earlyData) {
		t.Errorf("early data: %+v", hello)
	}
	if hello, _ := sniffed(withExtension(t, plain, 0xfe0d)); hello == nil || !hello.ECH {
		t.Errorf("ECH: %+v", hello)
	}
	for name, pieces := range map[string][][]byte{
		"HTTP":          {[]byte("GET / HTTP/1.1\r\n\r\n")},
		"half a hello":  {plain[:600]},
		"not a hello":   {{22, 3, 3, 0, 4, 2, 0, 0, 0, 9, 9}},
		"long, not TLS": {append([]byte{22, 3, 1, 255, 255, 1, 0, 255, 255}, make([]byte, 40000)...)},
		"nothing":       {},
	} {
		if hello, _ := sniffed(pieces...); hello != nil {
			t.Errorf("%s: %+v", name, hello)
		}
	}

	// Through the relay, with what the destination answers first.
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	for _, path := range []string{"gateway", "h3"} {
		for _, c := range []struct {
			name   string
			answer []byte
			sent   []byte
			want   string
		}{
			{"handshake", []byte{22, 3, 3, 0, 2, 2, 0}, plain, "handshake"},
			{"alert", []byte{21, 3, 3, 0, 2, 2, 40}, plain, "alert:handshake_failure"},
			{"other", []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), plain, "other"},
			{"none", nil, earlyData, "none"},
		} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				target := destination(t, func(conn net.Conn) {
					io.ReadFull(conn, make([]byte, len(c.sent)))
					conn.Write(c.answer)
					if c.answer == nil {
						io.Copy(io.Discard, conn)
					}
				})
				flow := fx.connect(path, target, false, "Bearer full:secret", nil)
				if flow.status != 200 || flow.send(c.sent[:500]) != nil || flow.send(c.sent[500:]) != nil {
					t.Fatalf("status %d", flow.status)
				}
				if c.answer != nil {
					if !flow.endsWithin(2 * time.Second) {
						t.Fatal("the flow stays open")
					}
				} else {
					time.Sleep(100 * time.Millisecond)
				}
				flow.close()
				e := closedFlow(fx, target)
				if e.TLS == nil || e.TLS.SNI != "site.test" || e.TLS.EarlyData != (c.answer == nil) || e.TLSServer != c.want || e.BytesUp != int64(len(c.sent)) {
					t.Errorf("event %+v, hello %+v", e, e.TLS)
				}
			})
		}
	}
}

// udpForward stands between a QUIC client and the relay as the client's NAT:
// it can move to another source port (rebinding) or drop everything (the
// phone left the network without a word).
type udpForward struct {
	front *net.UDPConn
	relay *net.UDPAddr
	out   atomic.Pointer[net.UDPConn]
	peer  atomic.Pointer[net.UDPAddr]
	cut   atomic.Bool
	limit atomic.Int64 // towards the client: larger datagrams vanish (a PMTU black hole); 0: none
}

func newUDPForward(t *testing.T, relay string) *udpForward {
	t.Helper()
	f := &udpForward{}
	var err error
	if f.relay, err = net.ResolveUDPAddr("udp", relay); err != nil {
		t.Fatal(err)
	}
	if f.front, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.front.Close(); f.out.Load().Close() })
	f.rebind(t)
	go func() {
		b := make([]byte, 65536)
		for {
			n, peer, err := f.front.ReadFromUDP(b)
			if err != nil {
				return
			}
			f.peer.Store(peer)
			if !f.cut.Load() {
				f.out.Load().Write(b[:n])
			}
		}
	}()
	return f
}

func (f *udpForward) rebind(t *testing.T) {
	out, err := net.DialUDP("udp", nil, f.relay)
	if err != nil {
		t.Fatal(err)
	}
	if old := f.out.Swap(out); old != nil {
		old.Close()
	}
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := out.Read(b)
			if err != nil {
				return
			}
			if limit := f.limit.Load(); limit > 0 && int64(n) > limit {
				continue
			}
			if peer := f.peer.Load(); peer != nil && !f.cut.Load() {
				f.front.WriteToUDP(b[:n], peer)
			}
		}
	}()
}

// phone is one HTTP/3 connection of a client, for several flows.
type phone struct {
	t  *testing.T
	fx *relayFixture
	qc *quic.Conn
	h3 *http3.ClientConn
}

func (fx *relayFixture) phone(address string, protocols ...string) (*phone, error) {
	clientTLS := fx.serverTLS.Clone()
	clientTLS.NextProtos, clientTLS.ServerName = protocols, "127.0.0.1"
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.t.Cleanup(func() { udp.Close() })
	to, _ := net.ResolveUDPAddr("udp", address)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := (&quic.Transport{Conn: udp}).Dial(ctx, to, clientTLS, &quic.Config{EnableDatagrams: true})
	if err != nil {
		return nil, err
	}
	return &phone{fx.t, fx, qc, (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)}, nil
}

func (p *phone) connect(target string) *http3.RequestStream {
	p.t.Helper()
	stream, err := p.h3.OpenRequestStream(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodConnect, p.fx.origin, nil)
	req.Host = target
	req.Header.Set("Authorization", "Bearer full:secret")
	if err := stream.SendRequestHeader(req); err != nil {
		p.t.Fatal(err)
	}
	if resp, err := stream.ReadResponse(); err != nil || resp.StatusCode != 200 {
		p.t.Fatalf("CONNECT: %v, %v", resp, err)
	}
	return stream
}

// connLines waits for a "relay conn" line that matches.
func connLines(t *testing.T, logs *syncBuffer, match func(connEvent) bool) connEvent {
	t.Helper()
	for range 500 {
		for _, line := range strings.Split(logs.String(), "\n") {
			_, data, found := strings.Cut(line, "relay conn ")
			var e connEvent
			if found && json.Unmarshal([]byte(data), &e) == nil && match(e) {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no such connection line in:\n%s", logs.String())
	return connEvent{}
}

// Every connection of a client gets a line when it opens and one when it
// closes, with the reason and the path's numbers; a handshake that fails gets
// one; a change of the client's address is noticed; RELAY_DEBUG adds progress.
func TestConnectionLines(t *testing.T) {
	var logs syncBuffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	fx := newRelayFixture(t, func(s *relayServer) {
		s.h3Idle, s.activity.debug = 1500*time.Millisecond, true
		s.activity.progressEvery, s.activity.stallCheck = 100*time.Millisecond, 50*time.Millisecond
	})
	fx.allow(false, "full")
	relayUDP := "127.0.0.1:" + fx.port

	t.Run("h3, closed by the client", func(t *testing.T) {
		p, err := fx.phone(relayUDP, http3.NextProtoH3)
		if err != nil {
			t.Fatal(err)
		}
		stream := p.connect(fx.tcp)
		stream.Write(make([]byte, 200000))
		io.ReadFull(stream, make([]byte, 200000))
		flow := fx.finishedActive(fx.tcp)
		opened := connLines(t, &logs, func(e connEvent) bool { return e.Conn == flow.Conn && e.Event == "open" })
		if opened.Transport != "http3" || opened.ALPN != "h3" || opened.Resumed == nil || *opened.Resumed || opened.Handshake == nil ||
			opened.Remote != p.qc.LocalAddr().String() || flow.Remote != opened.Remote {
			t.Errorf("open: %+v", opened)
		}
		progress := connLines(t, &logs, func(e connEvent) bool { return e.Conn == flow.Conn && e.Event == "progress" && e.Open == 1 })
		if progress.Sent == 0 || progress.RTT == 0 || progress.Client != "full" {
			t.Errorf("progress: %+v", progress)
		}
		p.qc.CloseWithError(7, "going")
		closed := connLines(t, &logs, func(e connEvent) bool { return e.Conn == flow.Conn && e.Event == "close" })
		if closed.Close != "peer_closed" || closed.Code == nil || *closed.Code != 7 || closed.Client != "full" || closed.Duration == nil ||
			closed.Sent < 100 || closed.Received < 100 || closed.RTT <= 0 || closed.MinRTT <= 0 || closed.MTU < 1200 || closed.Window == 0 ||
			closed.Flows+closed.Open != 1 {
			t.Errorf("close: %+v", closed)
		}
		if e := closedFlow(fx, fx.tcp); e.ClosedBy != "client" || e.Close != "reset" || e.Conn != flow.Conn {
			t.Errorf("flow: %+v", e)
		}
	})
	t.Run("h3, the client's address changes, then it goes silent", func(t *testing.T) {
		target := destination(t, func(c net.Conn) { io.Copy(c, c) })
		nat := newUDPForward(t, relayUDP)
		p, err := fx.phone(nat.front.LocalAddr().String(), http3.NextProtoH3)
		if err != nil {
			t.Fatal(err)
		}
		first := p.connect(target)
		first.Write([]byte("one"))
		io.ReadFull(first, make([]byte, 3))
		before := nat.out.Load().LocalAddr().String()
		nat.rebind(t)
		for range 20 { // the relay validates the new path with the packets that follow
			first.Write([]byte("more"))
			io.ReadFull(first, make([]byte, 4))
			time.Sleep(20 * time.Millisecond)
		}
		second := p.connect(target)
		second.Write([]byte("two"))
		io.ReadFull(second, make([]byte, 3))
		moved := connLines(t, &logs, func(e connEvent) bool { return e.Event == "path" && e.Was == before })
		if moved.Remote != nat.out.Load().LocalAddr().String() || moved.Paths != 1 {
			t.Errorf("path: %+v", moved)
		}
		nat.cut.Store(true)
		closed := connLines(t, &logs, func(e connEvent) bool { return e.Conn == moved.Conn && e.Event == "close" })
		if closed.Close != "idle_timeout" || closed.Paths != 1 || closed.Flows+closed.Open != 2 || closed.Remote != moved.Remote {
			t.Errorf("close: %+v", closed)
		}
		if e := closedFlow(fx, target); e.ClosedBy != "client" || e.Close != "timeout" {
			t.Errorf("flow: closed by %q %q", e.ClosedBy, e.Close)
		}
	})
	t.Run("h3, failed handshake", func(t *testing.T) {
		if _, err := fx.phone(relayUDP, "not-h3"); err == nil {
			t.Fatal("handshake with an unknown protocol")
		}
		failed := connLines(t, &logs, func(e connEvent) bool { return e.Event == "failed" && e.Transport == "http3" })
		if failed.Close != "error" || failed.Code == nil || *failed.Code != 0x100+120 || failed.Remote == "" {
			t.Errorf("failed: %+v", failed)
		}
	})
	for _, path := range []string{"h2", "gateway"} {
		t.Run(path, func(t *testing.T) {
			target := destination(t, func(c net.Conn) { io.Copy(c, c) })
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			if flow.status != 200 || flow.echo(make([]byte, 5000), 2*time.Second) != nil {
				t.Fatalf("status %d", flow.status)
			}
			flow.close()
			e := closedFlow(fx, target)
			opened := connLines(t, &logs, func(c connEvent) bool { return c.Conn == e.Conn && c.Event == "open" })
			closed := connLines(t, &logs, func(c connEvent) bool { return c.Conn == e.Conn && c.Event == "close" })
			if opened.Transport != "http2" || (opened.Via == "gateway") != (path == "gateway") || (opened.ALPN == "h2") != (path == "h2") ||
				(opened.Resumed != nil) != (path == "h2") || opened.Remote != e.Remote {
				t.Errorf("open: %+v", opened)
			}
			if closed.Close != "peer_closed" || closed.Flows != 1 || closed.BytesDown != 5000 || closed.Sent == 0 || closed.MTU == 0 || closed.MSS == 0 || closed.Client != "full" {
				t.Errorf("close: %+v", closed)
			}
		})
	}
	t.Run("h2, failed handshake", func(t *testing.T) {
		conn, err := net.Dial("tcp", "127.0.0.1:"+fx.port)
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		defer conn.Close()
		if failed := connLines(t, &logs, func(e connEvent) bool { return e.Event == "failed" && e.Transport == "http2" }); failed.Close != "error" {
			t.Errorf("failed: %+v", failed)
		}
	})
	fx.shutdown()
	if strings.Contains(logs.String(), "secret") {
		t.Error("a credential in the log")
	}
}

// finishedActive waits until a flow to the target is open and returns it.
func (fx *relayFixture) finishedActive(target string) flowEvent {
	fx.t.Helper()
	for range 300 {
		for _, e := range readActivity(fx.t, fx.s.activity, "/status").Active {
			if e.Target == target {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	fx.t.Fatal("no open flow")
	return flowEvent{}
}

// Lines per second are capped for connections as for flows; RELAY_DEBUG lifts
// both caps.
func TestDebugLiftsTheLogCaps(t *testing.T) {
	var logs syncBuffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	burst := func(a *activityLog) (flows, conns int) {
		logs.mu.Lock()
		logs.b.Reset()
		logs.mu.Unlock()
		var wg sync.WaitGroup
		for range 400 {
			a.record(flowEvent{Kind: "closed", Reason: "connection_closed"})
			c := a.newConn(context.Background(), "http2", "", "192.0.2.1:1")
			c.opening(nil, false)
			c.closing("peer_closed", nil, nil)
		}
		wg.Wait()
		return strings.Count(logs.String(), `"kind":"closed"`), strings.Count(logs.String(), "relay conn ")
	}
	a := newActivity("http2")
	if flows, conns := burst(a); flows > 2*closedLogLines || conns > 2*connLogLines || a.logsSuppressed != uint64(1200-flows-conns) {
		t.Fatalf("capped: %d flow lines, %d connection lines, %d suppressed", flows, conns, a.logsSuppressed)
	}
	a = newActivity("http2")
	a.debug = true
	if flows, conns := burst(a); flows != 400 || conns != 800 || a.logsSuppressed != 0 {
		t.Fatalf("debug: %d flow lines, %d connection lines", flows, conns)
	}
}

// RELAY_QUIC_INITIAL_PACKET and RELAY_QUIC_MAX_PACKET: the starting size, and a
// fixed size without path MTU discovery; the connection's line shows the result.
func TestQUICPacketSizeSettings(t *testing.T) {
	for _, c := range []struct {
		initial, maximum string
		size             int
		fixed, invalid   bool
	}{
		{"", "", 0, false, false},
		{"1200", "", 1200, false, false},
		{"", "1350", 1350, true, false},
		{"1252", "1350", 1252, true, false},
		{"1280", "1280", 1280, true, false},
		{"1400", "1350", 0, false, true},
		{"1199", "", 0, false, true},
		{"", "1500", 0, false, true},
		{"big", "", 0, false, true},
	} {
		size, fixed, err := quicPacketSizes(c.initial, c.maximum)
		if size != c.size || fixed != c.fixed || (err != nil) != c.invalid {
			t.Errorf("%q %q: %d %t %v", c.initial, c.maximum, size, fixed, err)
		}
	}
	var logs syncBuffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	closing := func(configure func(*relayServer)) connEvent {
		fx := newRelayFixture(t, configure)
		fx.allow(false, "full")
		p, err := fx.phone("127.0.0.1:"+fx.port, http3.NextProtoH3)
		if err != nil {
			t.Fatal(err)
		}
		target := destination(t, func(c net.Conn) { c.Write(make([]byte, 4<<20)); io.Copy(io.Discard, c) })
		stream := p.connect(target)
		if _, err := io.ReadFull(stream, make([]byte, 4<<20)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond) // discovery: a probe every five round trips
		flow := fx.finishedActive(target)
		p.qc.CloseWithError(0, "")
		return connLines(t, &logs, func(e connEvent) bool { return e.Conn == flow.Conn && e.Remote == flow.Remote && e.Event == "close" })
	}
	if e := closing(nil); e.MTU <= 1280 || e.MTUChanges == 0 {
		t.Errorf("default: mtu %d after %d changes, want discovery above 1280", e.MTU, e.MTUChanges)
	}
	if e := closing(func(s *relayServer) { s.quicPacket, s.quicFixed = 1350, true }); e.MTU != 1350 || e.MTUChanges != 0 || e.Sent < 3000 || e.Sent > 3400 {
		t.Errorf("fixed at 1350: %d changes, %d packets for 4 MB", e.MTUChanges, e.Sent)
	}
	if e := closing(func(s *relayServer) { s.quicPacket = 1200 }); e.MTU <= 1280 || e.MTUChanges == 0 {
		t.Errorf("from 1200: mtu %d after %d changes", e.MTU, e.MTUChanges)
	}
}

// A path to the client that drops large packets without a word. A connection
// that starts above the path's size never completes its handshake; one that
// starts below it finds the size by itself; and when the path gets smaller
// under a connection that has grown, quic-go keeps sending the large size (it
// has no black-hole detection): the flow stalls, and the log shows it - probe
// timeouts and losses on the connection, bytes the client's stream has taken
// but nothing moving. RELAY_QUIC_MAX_PACKET keeps the packets at a size that
// such a path still carries.
func TestQUICPathThatDropsLargePackets(t *testing.T) {
	var logs syncBuffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	const megabyte = 1 << 20
	open := func(configure func(*relayServer), limit int64) (*relayFixture, *udpForward, *phone, error) {
		fx := newRelayFixture(t, func(s *relayServer) {
			s.activity.debug = true
			s.activity.progressEvery, s.activity.stallCheck, s.activity.stalledAfter = 200*time.Millisecond, 100*time.Millisecond, 500*time.Millisecond
			if configure != nil {
				configure(s)
			}
		})
		fx.allow(false, "full")
		nat := newUDPForward(t, "127.0.0.1:"+fx.port)
		nat.limit.Store(limit)
		p, err := fx.phone(nat.front.LocalAddr().String(), http3.NextProtoH3)
		return fx, nat, p, err
	}
	// load reads a megabyte from a new flow, or gives up.
	load := func(p *phone, within time.Duration) (string, bool) {
		target := destination(t, func(c net.Conn) { c.Write(make([]byte, megabyte)); io.Copy(io.Discard, c) })
		stream := p.connect(target)
		done := make(chan error, 1)
		go func() { _, err := io.ReadFull(stream, make([]byte, megabyte)); done <- err }()
		select {
		case err := <-done:
			return target, err == nil
		case <-time.After(within):
			return target, false
		}
	}
	t.Run("smaller than the starting size", func(t *testing.T) {
		if _, _, _, err := open(nil, 1250); err == nil {
			t.Fatal("a handshake over a path that drops the relay's 1280-byte packets")
		}
		if failed := connLines(t, &logs, func(e connEvent) bool { return e.Event == "failed" }); failed.Close == "" {
			t.Errorf("failed: %+v", failed)
		}
	})
	t.Run("smaller than the starting size, starting at 1200", func(t *testing.T) {
		fx, _, p, err := open(func(s *relayServer) { s.quicPacket = 1200 }, 1250)
		if err != nil {
			t.Fatal(err)
		}
		target, ok := load(p, 5*time.Second)
		if !ok {
			t.Fatal("the load did not finish")
		}
		time.Sleep(500 * time.Millisecond)
		flow := fx.finishedActive(target)
		p.qc.CloseWithError(0, "")
		if e := connLines(t, &logs, func(e connEvent) bool { return e.Conn == flow.Conn && e.Remote == flow.Remote && e.Event == "close" }); e.MTU < 1200 || e.MTU > 1250 {
			t.Errorf("packet size %d on a path of 1250", e.MTU)
		}
	})
	shrinking := func(configure func(*relayServer), limit int64) (stalled bool, live flowEvent, last connEvent) {
		fx, nat, p, err := open(configure, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := load(p, 5*time.Second); !ok {
			t.Fatal("the load on the whole path did not finish")
		}
		time.Sleep(500 * time.Millisecond) // discovery: a probe every five round trips
		nat.limit.Store(limit)
		target, ok := load(p, 3*time.Second)
		live = fx.finishedActive(target)
		time.Sleep(400 * time.Millisecond)
		for _, line := range strings.Split(logs.String(), "\n") { // the latest progress line
			var e connEvent
			if _, data, found := strings.Cut(line, "relay conn "); found && json.Unmarshal([]byte(data), &e) == nil &&
				e.Conn == live.Conn && e.Remote == live.Remote && e.Event == "progress" {
				last = e
			}
		}
		p.qc.CloseWithError(0, "")
		return !ok, live, last
	}
	t.Run("gets smaller under a connection", func(t *testing.T) {
		stalled, live, last := shrinking(nil, 1300)
		if !stalled {
			t.Skip("quic-go carried the load: it has learnt to lower the packet size")
		}
		// What a capture shows of it: the large packets are the lost ones.
		if last.MTU <= 1300 || last.PTO == 0 || last.Lost == 0 || live.DownSent == 0 || live.BytesDown < live.DownSent ||
			last.LostLarge == 0 || last.LostLarge < int64(last.Lost)*9/10 || last.SentLarge < last.LostLarge || last.Stall < 1000 {
			t.Errorf("connection %+v\nflow %+v", last, live)
		}
		stall := connLines(t, &logs, func(e connEvent) bool { return e.Conn == live.Conn && e.Remote == live.Remote && e.Event == "stalled" })
		if !stall.Stalled || stall.Stall < 500 {
			t.Errorf("stalled line: %+v", stall)
		}
		t.Logf("stalled: packet size %d, %d of %d packets lost, %d probe timeouts; the flow read %d from the destination, the stream took %d, waited %d ms",
			last.MTU, last.Lost, last.Sent, last.PTO, live.BytesDown, live.DownSent, live.DownWait)
	})
	t.Run("gets smaller, RELAY_QUIC_MAX_PACKET=1280", func(t *testing.T) {
		if stalled, _, last := shrinking(func(s *relayServer) { s.quicPacket, s.quicFixed = 1280, true }, 1300); stalled || last.MTU != 1280 || last.LostLarge != 0 {
			t.Errorf("stalled %t at packet size %d, %d large packets lost", stalled, last.MTU, last.LostLarge)
		}
	})
	// The handshake fits and the path then takes less than the starting size:
	// quic-go never goes below it either.
	t.Run("gets smaller than the starting size", func(t *testing.T) {
		stalled, _, last := shrinking(func(s *relayServer) { s.quicFixed = true }, 1250)
		if !stalled || last.MTU != 1280 || last.LostLarge == 0 {
			t.Errorf("stalled %t at packet size %d: %+v", stalled, last.MTU, last)
		}
	})
}
