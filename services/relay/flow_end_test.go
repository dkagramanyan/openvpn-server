package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

// serveTCP is a TCP server for one test; each connection goes to serve.
func serveTCP(t *testing.T, serve func(*net.TCPConn)) string {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(localIP(t), "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); serve(c.(*net.TCPConn)) }()
		}
	}()
	return l.Addr().String()
}

// A client that aborts an upload must not look like one that finished it.
func TestAbortedUploadResetsTheDestination(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	ended := make(chan error, 1)
	target := serveTCP(t, func(c *net.TCPConn) { _, err := io.Copy(io.Discard, c); ended <- err })
	for _, path := range []string{"h2", "h3"} {
		for _, aborted := range []bool{true, false} {
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			if flow.status != 200 || flow.send([]byte("half")) != nil {
				t.Fatalf("%s: status %d", path, flow.status)
			}
			time.Sleep(50 * time.Millisecond)
			if aborted {
				flow.abort()
			} else {
				flow.half()
			}
			select {
			case err := <-ended:
				if aborted != errors.Is(err, syscall.ECONNRESET) || !aborted && err != nil {
					t.Fatalf("%s, aborted %v: the destination read %v", path, aborted, err)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("%s, aborted %v: the destination's connection stays open", path, aborted)
			}
			flow.close()
		}
	}
}

// An app may send its data and close at once, as over a direct connection: all
// of it arrives, however slowly the destination reads, and ends normally.
func TestFinishedUploadOutlivesTheClient(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	type result struct {
		n   int
		err error
	}
	ended := make(chan result, 1)
	target := serveTCP(t, func(c *net.TCPConn) {
		c.SetReadBuffer(16 << 10)
		b, n := make([]byte, 8<<10), 0
		for {
			m, err := c.Read(b)
			n += m
			if err != nil {
				ended <- result{n, err}
				return
			}
			time.Sleep(time.Millisecond)
		}
	})
	for _, path := range []string{"h2", "h3"} {
		for _, pause := range []time.Duration{0, 200 * time.Millisecond} {
			flow := fx.connect(path, target, false, "Bearer full:secret", nil)
			if err := flow.send(make([]byte, 1<<20)); flow.status != 200 || err != nil {
				t.Fatalf("%s: status %d, %v", path, flow.status, err)
			}
			flow.half()
			if path == "h2" { // Go's client would drop an end that it has not sent yet
				pause += 50 * time.Millisecond
			}
			time.Sleep(pause)
			flow.abort()
			select {
			case r := <-ended:
				if r.n != 1<<20 || r.err != io.EOF {
					t.Errorf("%s, closed %v after the end: the destination got %d bytes, then %v", path, pause, r.n, r.err)
				}
			case <-time.After(8 * time.Second):
				t.Fatalf("%s: the destination's connection stays open", path)
			}
			flow.close()
		}
	}
}

// h3Stream is a CONNECT stream over HTTP/3 with quic-go's own errors.
func (fx *relayFixture) h3Stream(method func(*http.Request), target string) (*http3.RequestStream, int) {
	t := fx.t
	t.Helper()
	config := fx.serverTLS.Clone()
	config.NextProtos = []string{http3.NextProtoH3}
	qc, err := quic.DialAddr(context.Background(), "127.0.0.1:"+fx.port, config, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { qc.CloseWithError(0, "") })
	stream, err := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc).OpenRequestStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodConnect, fx.origin, nil)
	req.Host = target
	req.Header.Set("Authorization", "Bearer full:secret")
	if method != nil {
		method(req)
	}
	if err := stream.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	resp, err := stream.ReadResponse()
	if err != nil {
		t.Fatal(err)
	}
	return stream, resp.StatusCode
}

// HTTP/3's H3_CONNECT_ERROR says the TCP connection was reset: not after a normal end.
func TestHTTP3CodeAfterTheDestinationsEnd(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	for _, c := range []struct {
		linger int
		want   http3.ErrCode
	}{{-1, http3.ErrCodeNoError}, {0, http3.ErrCodeConnectError}} {
		target := serveTCP(t, func(conn *net.TCPConn) { io.ReadFull(conn, make([]byte, 1)); conn.SetLinger(c.linger) })
		stream, status := fx.h3Stream(nil, target)
		if _, err := stream.Write([]byte("x")); status != 200 || err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		_, readErr := io.ReadAll(stream)
		var err error
		for range 200 { // the relay's STOP_SENDING follows
			if _, err = stream.Write([]byte("more")); err != nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		var code *quic.StreamError
		if !errors.As(err, &code) || code.ErrorCode != quic.StreamErrorCode(c.want) || (readErr == nil) != (c.linger < 0) {
			t.Fatalf("linger %d: write %v, read %v; want code %v", c.linger, err, readErr, c.want)
		}
	}
}

// A stop leaves HTTP/3 flows the two seconds that HTTP/2 flows have.
func TestHTTP3StopLetsAShortFlowEnd(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	target := serveTCP(t, func(c *net.TCPConn) {
		for range 10 {
			c.Write([]byte("."))
			time.Sleep(100 * time.Millisecond)
		}
	})
	stream, status := fx.h3Stream(nil, target)
	if _, err := io.ReadFull(stream, make([]byte, 1)); status != 200 || err != nil {
		t.Fatalf("status %d: %v", status, err)
	}
	started, stopped := time.Now(), make(chan struct{})
	go func() { fx.shutdown(); close(stopped) }()
	time.Sleep(200 * time.Millisecond)
	// Who connects now must not get a connection that nobody serves.
	config := fx.serverTLS.Clone()
	config.NextProtos = []string{http3.NextProtoH3}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := quic.DialAddr(ctx, "127.0.0.1:"+fx.port, config, &quic.Config{EnableDatagrams: true}); err == nil {
		t.Fatal("a stopping relay takes a new connection")
	}
	if rest, err := io.ReadAll(stream); err != nil || len(rest) != 9 {
		t.Fatalf("%d of 9 bytes after the stop: %v", len(rest), err)
	}
	<-stopped
	if took := time.Since(started); took > 3500*time.Millisecond {
		t.Fatalf("the stop took %v", took)
	}
}

// Over HTTP/3 a datagram may come as a capsule on the stream. A false
// Capsule-Protocol is the same as none, and the authority's case does not matter.
func TestHTTP3DatagramCapsules(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	host, port, _ := net.SplitHostPort(fx.udp)
	stream, status := fx.h3Stream(func(r *http.Request) {
		r.Proto = "connect-udp"
		r.Host = "127.0.0.1:" + fx.port
		r.URL.Path = "/.well-known/masque/udp/" + host + "/" + port + "/"
		r.Header.Set(http3.CapsuleProtocolHeader, "?0")
	}, "")
	if status != 200 {
		t.Fatalf("status %d", status)
	}
	if err := http3.WriteCapsule(quicvarint.NewWriter(stream), 0, []byte("\x00in a capsule")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if got, err := stream.ReceiveDatagram(ctx); err != nil || string(got) != "\x00in a capsule" {
		t.Fatalf("%q: %v", got, err)
	}
	for _, c := range []struct {
		a, b string
		same bool
	}{{"Relay.test", "relay.test:443", true}, {"relay.test:8443", "relay.test:8443", true}, {"relay.test", "relay.test:8443", false}, {"other.test", "relay.test", false}} {
		if sameAuthority(c.a, c.b) != c.same {
			t.Errorf("sameAuthority(%q, %q) = %v", c.a, c.b, !c.same)
		}
	}
}

// A datagram larger than the path takes is lost; it neither ends the flow nor
// leaves in fragments.
func TestDatagramTooLargeIsLost(t *testing.T) {
	conn, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		t.Skip("no route out of this host")
	}
	defer conn.Close()
	neverFragment(conn.(*net.UDPConn))
	if _, err := conn.Write(make([]byte, 60000)); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("60000 bytes were sent: %v", err)
	}
	flow := newActivity("http2").begin()
	if n, err := flow.sendUp(nil, conn.(*net.UDPConn), make([]byte, 60000)); n != 0 || err != nil || flow.drops.Load() != 1 {
		t.Fatalf("sendUp: %d %v, %d drops", n, err, flow.drops.Load())
	}
	if n, err := flow.sendUp(nil, conn.(*net.UDPConn), make([]byte, 100)); n != 100 || err != nil {
		t.Fatalf("the next datagram: %d %v", n, err)
	}
}

// A router on the way answers "fragmentation needed" (ICMP 3/4) for one
// datagram: that one is lost, the socket goes on. Needs the right to send
// ICMP. An address of its own: the kernel keeps the path's new size for it.
func TestPathMTUMessageKeepsTheSocket(t *testing.T) {
	icmp, err := net.ListenPacket("ip4:icmp", "127.0.0.1")
	if err != nil {
		t.Skip("no raw socket: ", err)
	}
	defer icmp.Close()
	peer, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 5)})
	if err != nil {
		t.Skip("no 127.0.0.5: ", err)
	}
	defer peer.Close()
	conn, err := net.DialUDP("udp", nil, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	neverFragment(conn)
	local := conn.LocalAddr().(*net.UDPAddr)
	// The datagram the message is about: its IP and UDP headers.
	about := make([]byte, 28)
	about[0], about[6], about[8], about[9] = 0x45, 0x40, 64, 17
	binary.BigEndian.PutUint16(about[2:], 1500)
	copy(about[12:], local.IP.To4())
	copy(about[16:], net.IPv4(127, 0, 0, 5).To4())
	binary.BigEndian.PutUint16(about[20:], uint16(local.Port))
	binary.BigEndian.PutUint16(about[22:], uint16(peer.LocalAddr().(*net.UDPAddr).Port))
	binary.BigEndian.PutUint16(about[24:], 1480)
	message := append([]byte{3, 4, 0, 0, 0, 0, 1420 >> 8, 1420 & 0xff}, about...)
	sum := uint32(0)
	for i := 0; i < len(message); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(message[i:]))
	}
	sum = sum>>16 + sum&0xffff
	binary.BigEndian.PutUint16(message[2:], ^uint16(sum+sum>>16))
	send := func() {
		t.Helper()
		if _, err := icmp.WriteTo(message, &net.IPAddr{IP: local.IP}); err != nil {
			t.Skip("cannot send ICMP: ", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	b := make([]byte, 64)
	send()
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := conn.Read(b); !errors.Is(err, syscall.EMSGSIZE) {
		t.Fatalf("the message did not reach the socket: %v", err)
	}
	send()
	peer.WriteToUDP([]byte("after"), local)
	conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := readUDP(conn, b); err != nil || string(b[:n]) != "after" {
		t.Fatalf("after the message: %q %v", b[:n], err)
	}
}

// A client that leaves while the relay waits for its TLS hello did not fail.
func TestClientLeavingDuringTheHelloWait(t *testing.T) {
	saved := literalPort
	t.Cleanup(func() { literalPort = saved }) // after the relay below has stopped
	target := serveTCP(t, func(c *net.TCPConn) { io.Copy(io.Discard, c) })
	_, literalPort, _ = net.SplitHostPort(target)
	fx := newRelayFixture(t, func(s *relayServer) { s.proxied = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")} })
	fx.allow(false, "full")
	for _, path := range []string{"h2", "h3"} {
		flow := fx.connect(path, target, false, "Bearer full:secret", nil)
		time.Sleep(30 * time.Millisecond)
		flow.abort()
		e := fx.finished(func(e flowEvent) bool { return e.Target == target && e.Transport == transportOf[path] })
		if e.Kind != "closed" || e.Reason != "client_cancelled" || e.Status != 499 {
			t.Fatalf("%s: event %+v", path, e)
		}
	}
	if fx.s.activity.failed != 0 || fx.s.activity.denied != 0 {
		t.Fatalf("failed %d, denied %d", fx.s.activity.failed, fx.s.activity.denied)
	}
}

// One client's unfinished DNS queries leave room for the others.
func TestDNSOverHTTPSPerClientLimit(t *testing.T) {
	savedServer, savedTimeout := dnsServer, dohTimeout
	t.Cleanup(func() { dnsServer, dohTimeout = savedServer, savedTimeout }) // after the relay below has stopped
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	dohTimeout = 700 * time.Millisecond
	fx := newRelayFixture(t, func(s *relayServer) { s.slots, s.quota = make(chan struct{}, 8), &flowQuota{maximum: 2} })
	fx.allow(false, "greedy", "other")
	config := fx.serverTLS.Clone()
	config.NextProtos = []string{"h2"}
	client := &http.Client{Transport: &http2.Transport{TLSClientConfig: config}}
	answers := make(chan int, 8)
	for range 8 {
		body, unfinished := io.Pipe()
		t.Cleanup(func() { unfinished.Close() })
		go func() {
			resp, err := client.Post(fx.origin+dohPath+"greedy:secret", "application/dns-message", body)
			if err != nil {
				answers <- 0
				return
			}
			resp.Body.Close()
			answers <- resp.StatusCode
		}()
	}
	for range 6 {
		if status := <-answers; status != 503 {
			t.Fatalf("a query above the client's limit gets %d", status)
		}
	}
	if status, _ := fx.doh("h2", "POST", "other:secret", dnsQuery(t, 1, "example.test."), nil); status != 200 {
		t.Fatalf("another client gets %d", status)
	}
	for range 2 { // the bodies that never end
		select {
		case <-answers:
		case <-time.After(3 * time.Second):
			t.Fatal("an unfinished query is never ended")
		}
	}
	if status, _ := fx.doh("h2", "POST", "greedy:secret", dnsQuery(t, 2, "example.test."), nil); status != 200 {
		t.Fatalf("the client's next query gets %d", status)
	}
}

// The page reads the flows while they open.
func TestStatusPageDuringNewFlows(t *testing.T) {
	saved := dnsServer
	t.Cleanup(func() { dnsServer = saved }) // after the relay below has stopped
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	done := make(chan struct{})
	go func() { // the race detector watches this
		defer close(done)
		for range 20 {
			flow := fx.connect("h2", "192.0.2.9:53", true, "Bearer full:secret", nil)
			flow.close()
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
			readActivity(t, fx.s.activity, "/status")
		}
	}
}
