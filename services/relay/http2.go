package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
)

// The relay serves HTTP/2 over its own TLS: callers wrap the listener with
// tls.NewListener, and every TCP peer is accepted. A plain listener (tests)
// serves cleartext HTTP/2.
func serveHTTP2(listener net.Listener, handler http.Handler) error {
	return serveHTTP2Context(context.Background(), listener, handler)
}

func serveHTTP2Context(ctx context.Context, listener net.Listener, handler http.Handler) error {
	server := &http2.Server{MaxConcurrentStreams: 256, IdleTimeout: 90 * time.Second,
		ReadIdleTimeout: 10 * time.Second, PingTimeout: 5 * time.Second, WriteByteTimeout: 15 * time.Second,
		// An upload cannot go faster than its stream window per round trip:
		// 256 KB capped a phone at ~20 Mbit/s on a 100 ms path.
		// The connection's window is 16 stream windows, as before: a few
		// uploads to slow destinations must not stop the other flows.
		MaxUploadBufferPerConnection: 32 << 20, MaxUploadBufferPerStream: 2 << 20}
	protocolLogs := &transportLog{}
	maxConnections := 128
	var activity *activityLog
	if relay, ok := handler.(*relayServer); ok {
		protocolLogs.metrics = relay.metrics
		activity = relay.activity
		if relay.h2ReadIdle > 0 {
			server.ReadIdleTimeout = relay.h2ReadIdle
		}
		if relay.h2PingTimeout > 0 {
			server.PingTimeout = relay.h2PingTimeout
		}
		if relay.maxH2Connections > 0 {
			maxConnections = relay.maxH2Connections
		}
		if relay.maxH2Streams > 0 {
			server.MaxConcurrentStreams = uint32(relay.maxH2Streams)
		}
	}
	base := &http.Server{ErrorLog: log.New(protocolLogs, "", 0), MaxHeaderBytes: 8192, ReadHeaderTimeout: 10 * time.Second,
		DisableClientPriority: true} // flows take turns, as before Go 1.27
	// Register HTTP/2's shutdown hook even though ServeConn takes the connections
	// directly. It sends GOAWAY so clients know to open a new connection.
	if err := http2.ConfigureServer(base, server); err != nil {
		return err
	}
	var mu sync.Mutex
	active := make(map[net.Conn]struct{})
	var workers sync.WaitGroup
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			listener.Close()
		case <-finished:
		}
	}()
	defer func() {
		if ctx.Err() != nil {
			// CONNECT streams can last indefinitely. Give clients time to see
			// GOAWAY, then end the old streams within Docker's stop deadline.
			_ = base.Shutdown(context.Background())
			drained := make(chan struct{})
			go func() { workers.Wait(); close(drained) }()
			timer := time.NewTimer(2 * time.Second)
			select {
			case <-drained:
			case <-timer.C:
			}
			timer.Stop()
		}
		mu.Lock()
		for conn := range active {
			conn.Close()
		}
		mu.Unlock()
		workers.Wait()
	}()
	connections := make(chan struct{}, maxConnections)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case connections <- struct{}{}:
			mu.Lock()
			active[conn] = struct{}{}
			mu.Unlock()
			workers.Add(1)
			go func() {
				defer workers.Done()
				opts := &http2.ServeConnOpts{Handler: handler, BaseConfig: base}
				entry := activity.newConn(ctx, "http2", conn.RemoteAddr().String())
				opts.Context = context.WithValue(context.Background(), connKey{}, entry)
				defer func() {
					conn.Close()
					mu.Lock()
					delete(active, conn)
					mu.Unlock()
					<-connections
				}()
				if tc, ok := conn.(*tls.Conn); ok {
					// The handshake runs here, not in Accept: a slow client holds only its own slot.
					_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
					if err := tc.HandshakeContext(ctx); err != nil || tc.ConnectionState().NegotiatedProtocol != "h2" {
						if err == nil {
							err = fmt.Errorf("ALPN %q, not h2", tc.ConnectionState().NegotiatedProtocol)
						}
						entry.handshakeFailed(err)
						return
					}
					_ = tc.SetDeadline(time.Time{})
					state := tc.ConnectionState()
					logClientCert("http2", conn.RemoteAddr().String(), &state)
					opts.Context = withConnectionDevice(opts.Context, &state)
					entry.opening(&state, false)
				} else {
					entry.opening(nil, false)
				}
				server.ServeConn(entry.beforeClose(conn), opts)
			}()
		default:
			conn.Close()
		}
	}
}

// Stop blocked writes on revocation, and join the watcher before returning the
// ResponseWriter to net/http. Normal completion must not reset a finished stream.
// hangUp closes a TCP flow's connection on an abort; nil: conn is just closed.
func (s *relayServer) watchHTTP2(w http.ResponseWriter, r *http.Request, conn net.Conn, hangUp func(clientGone bool),
	token string, addr netip.Addr, origin string) (abort func(clientGone bool), finish func()) {
	ctx, cancel := context.WithCancel(r.Context())
	var complete atomic.Bool
	var once sync.Once
	abort = func(clientGone bool) {
		once.Do(func() {
			if complete.Load() {
				conn.Close()
				r.Body.Close()
				return
			}
			if hangUp != nil {
				hangUp(clientGone) // before the body is closed, which drops what it still holds
			}
			conn.Close()
			r.Body.Close()
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now()) // resets the stream; x/net has no other error code for it
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watch(ctx, token, addr, origin, func() { abort(r.Context().Err() != nil) })
	}()
	finish = func() {
		complete.Store(true)
		cancel()
		<-done
	}
	return
}

type flushedWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (w flushedWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	if err == nil {
		err = w.rc.Flush()
	}
	return n, err
}

// upload: the client's bytes when some were read already (sni.go), nil for the
// request body as it is; answered: the 200 went out before them.
func (s *relayServer) proxyHTTP2TCP(w http.ResponseWriter, r *http.Request, conn *net.TCPConn,
	token string, addr netip.Addr, origin string, upload io.Reader, answered bool) {
	up := newTCPUpload(conn)
	abort, finish := s.watchHTTP2(w, r, conn, up.hangUp, token, addr, origin)
	defer finish()
	rc := http.NewResponseController(w)
	if !answered {
		w.WriteHeader(http.StatusOK)
		if rc.Flush() != nil {
			close(up.done) // it never starts
			abort(true)
			return
		}
	}
	if upload == nil {
		upload = r.Body
	}
	done := make(chan struct{})
	var responseDone atomic.Bool
	go func() {
		defer close(done)
		if up.copy(flowFrom(r.Context()), upload) != nil && !responseDone.Load() {
			abort(true)
		}
	}()
	down := &clientWriter{Writer: flushedWriter{w, rc}}
	_, err := io.Copy(trafficWriter{down, flowFrom(r.Context()), false}, conn)
	flowFrom(r.Context()).endErr("target", err)
	responseDone.Store(true)
	if err != nil {
		abort(down.failed)
	}
	// Returning the handler sends END_STREAM; release the request reader first.
	r.Body.Close()
	conn.Close()
	<-done
}

const maxUDPPayload = 65507

var udpBuffers = sync.Pool{New: func() any { return make([]byte, 1+maxUDPPayload+1) }}

// HTTP/2 carries RFC 9297 DATAGRAM capsules, including RFC 9298 context ID 0.
// Unknown capsules/contexts and oversized UDP datagrams are discarded without
// allocating according to an untrusted capsule length.
func capsulesToUDP(reader io.Reader, conn *net.UDPConn) error {
	return countedCapsulesToUDP(reader, conn, nil, nil)
}

// gate: nil, or the first datagrams wait for their QUIC server name (quic.go).
func countedCapsulesToUDP(reader io.Reader, conn *net.UDPConn, gate *quicGate, flow *flowLog) error {
	parser := http3.NewCapsuleParser(reader)
	buffer := make([]byte, maxUDPPayload)
	for {
		kind, capsule, err := parser.Next()
		if err != nil {
			return err
		}
		if kind != 0 {
			if err := capsule.Discard(); err != nil {
				return err
			}
			continue
		}
		contextID, err := quicvarint.Read(capsule)
		if err != nil {
			return err
		}
		if contextID != 0 || capsule.Remaining() > maxUDPPayload {
			if err := capsule.Discard(); err != nil {
				return err
			}
			continue
		}
		payload := buffer[:int(capsule.Remaining())]
		if _, err := io.ReadFull(capsule, payload); err != nil {
			return err
		}
		if _, err := flow.sendUp(gate, conn, payload); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
	}
}

func (s *relayServer) proxyHTTP2UDP(w http.ResponseWriter, r *http.Request, conn *net.UDPConn,
	token string, addr netip.Addr, origin string, gate *quicGate) {
	abort, finish := s.watchHTTP2(w, r, conn, nil, token, addr, origin)
	defer finish()
	flow := flowFrom(r.Context())
	gate.resetWith(func() { flow.end("relay", "policy"); abort(false) })
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	if rc.Flush() != nil {
		abort(false)
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		flow.endErr("client", countedCapsulesToUDP(r.Body, conn, gate, flow))
		conn.Close()
	}()
	// A burst (a QUIC download) arrives faster than one capsule per flush can
	// leave: read ahead into a small queue and flush once it is empty.
	_ = conn.SetReadBuffer(1 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
	datagrams := make(chan []byte, 64)
	go func() {
		defer close(datagrams)
		for {
			buffer := udpBuffers.Get().([]byte)
			n, err := readUDP(conn, buffer[1:])
			if err != nil {
				flow.endIdle(err)
				udpBuffers.Put(buffer)
				return
			}
			if n > maxUDPPayload {
				udpBuffers.Put(buffer)
				continue
			}
			_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
			datagrams <- buffer[:n+1]
		}
	}()
	writer := quicvarint.NewWriter(w)
	send := func(datagram []byte) error {
		datagram[0] = 0 // context ID 0
		err := flow.sendDown(datagram[1:], func() error { return http3.WriteCapsule(writer, 0, datagram) })
		udpBuffers.Put(datagram[:cap(datagram)])
		return err
	}
relay:
	for datagram := range datagrams {
		if send(datagram) != nil {
			break
		}
		for more := true; more; {
			select {
			case next, ok := <-datagrams:
				if !ok || send(next) != nil {
					break relay
				}
			default:
				more = false
			}
		}
		if err := rc.Flush(); err != nil {
			flow.endErr("client", err)
			break
		}
	}
	r.Body.Close()
	conn.Close()
	for range datagrams {
	}
	<-done
}
