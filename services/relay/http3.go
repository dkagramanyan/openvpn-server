package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// certificateFiles serves the relay hostname's certificate from two PEM files
// and picks up a renewed pair without a restart. A pair that fails to load
// (for example while it is being replaced) keeps the previous one in use.
// tlsConfig serves the relay's certificate for the given ALPN protocols.
func (c *certificateFiles) tlsConfig(protocols ...string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: protocols, ClientAuth: clientCertMode(),
		SessionTicketsDisabled: clientCertLogging(),
		GetCertificate:         func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return c.get() }}
}

// details of the certificate in use, for the status page: names, expiry, issuer.
func (c *certificateFiles) details() map[string]any {
	pair, err := c.get()
	if err != nil || pair == nil || len(pair.Certificate) == 0 {
		return nil
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil
		}
	}
	return map[string]any{"names": leaf.DNSNames, "not_after": leaf.NotAfter.Unix(), "issuer": leaf.Issuer.CommonName,
		"ok": time.Now().Before(leaf.NotAfter)}
}

type certificateFiles struct {
	chain, key string
	mu         sync.Mutex
	loaded     *tls.Certificate
	stamp      [2]time.Time
	checked    time.Time
}

func (c *certificateFiles) get() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded != nil && time.Since(c.checked) < 30*time.Second {
		return c.loaded, nil
	}
	c.checked = time.Now()
	var stamp [2]time.Time
	for i, path := range []string{c.chain, c.key} {
		info, err := os.Stat(path)
		if err != nil {
			if c.loaded != nil {
				return c.loaded, nil
			}
			return nil, err
		}
		stamp[i] = info.ModTime()
	}
	if c.loaded != nil && stamp == c.stamp {
		return c.loaded, nil
	}
	pair, err := tls.LoadX509KeyPair(c.chain, c.key)
	if err != nil {
		if c.loaded != nil {
			return c.loaded, nil
		}
		return nil, err
	}
	if c.loaded != nil {
		log.Print("Relay certificate reloaded")
	}
	c.loaded, c.stamp = &pair, stamp
	return c.loaded, nil
}

// resetKey is derived from the private key file, so it is the same after a
// restart: connections the previous process held are reset too.
func (c *certificateFiles) resetKey() *quic.StatelessResetKey {
	data, err := os.ReadFile(c.key)
	if err != nil {
		return nil
	}
	mac := hmac.New(sha256.New, data)
	mac.Write([]byte("apple-relay stateless reset"))
	return (*quic.StatelessResetKey)(mac.Sum(nil))
}

// The size of the QUIC packets sent to a client (UDP payload; the IP packet is
// 28 bytes more over IPv4, 48 over IPv6, and a phone behind NAT64 gets the
// IPv6 one). quic-go starts a connection at 1280 and path MTU discovery raises
// that to at most 1452 with probe packets; the size is never lowered again on
// the same client address (quic-go has no black-hole detection: mtu_discoverer.go),
// and a path that takes less than the starting size carries the small packets
// only. RELAY_QUIC_INITIAL_PACKET sets the starting size (1200, QUIC's minimum,
// to 1452). RELAY_QUIC_MAX_PACKET is the size never to exceed: quic-go cannot
// stop discovery at a size, so any value turns discovery off and packets stay
// at the starting size, which is the cap itself when no starting size is set.
func quicPacketSizes(initial, maximum string) (size int, fixed bool, err error) {
	parse := func(name, value string) (int, error) {
		if value == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 1200 || n > 1452 {
			return 0, fmt.Errorf("%s must be between 1200 and 1452", name)
		}
		return n, nil
	}
	size, err = parse("RELAY_QUIC_INITIAL_PACKET", initial)
	if err != nil {
		return 0, false, err
	}
	limit, err := parse("RELAY_QUIC_MAX_PACKET", maximum)
	if err != nil {
		return 0, false, err
	}
	if limit == 0 {
		return size, false, nil
	}
	if size == 0 {
		size = limit
	}
	if size > limit {
		return 0, false, errors.New("RELAY_QUIC_INITIAL_PACKET is above RELAY_QUIC_MAX_PACKET")
	}
	return size, true, nil
}

// One phone keeps one QUIC connection for all of its flows, so the stream
// limit is the per-client flow limit, and the windows let a single download
// or upload use a fast path fully.
func (s *relayServer) http3Server(certificate func() (*tls.Certificate, error)) *http3.Server {
	streams := int64(256)
	if s.quota != nil && s.quota.maximum > 0 {
		streams = int64(s.quota.maximum)
	}
	idle := 90 * time.Second
	if s.h3Idle > 0 {
		idle = s.h3Idle
	}
	return &http3.Server{Handler: s, EnableDatagrams: true, MaxHeaderBytes: 8192,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: clientCertMode(),
			SessionTicketsDisabled: clientCertLogging(),
			GetCertificate:         func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return certificate() }}),
		QUICConfig: &quic.Config{KeepAlivePeriod: 20 * time.Second, MaxIdleTimeout: idle,
			InitialPacketSize: uint16(s.quicPacket), DisablePathMTUDiscovery: s.quicFixed,
			MaxIncomingStreams:         streams,
			InitialStreamReceiveWindow: 1 << 20, MaxStreamReceiveWindow: 8 << 20,
			InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 32 << 20}}
}

// serveHTTP3 runs until the context ends. Without a certificate it waits for
// one, so HTTP/2 keeps serving and HTTP/3 starts once the files are in place.
func (s *relayServer) serveHTTP3(ctx context.Context, address string, files *certificateFiles, up func(bool)) error {
	for notified := false; ; {
		if _, err := files.get(); err == nil {
			break
		} else if !notified {
			log.Printf("HTTP/3 is waiting for %s and %s (readable by UID 65532): %v", files.chain, files.key, err)
			notified = true
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(30 * time.Second):
		}
	}
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	defer udp.Close()
	server := s.http3Server(files.get)
	// A phone that wakes with a connection this relay has dropped (idle for 90 s,
	// or the relay restarted) must be told at once: without a reset key quic-go
	// ignores its packets and the phone waits out its own timeout.
	transport := &quic.Transport{Conn: udp, StatelessResetKey: files.resetKey(),
		ConnContext: func(conn context.Context, info *quic.ClientInfo) (context.Context, error) {
			return s.activity.quicConn(ctx, conn, info.RemoteAddr.String(), s.quicPacket), nil
		}}
	defer transport.Close()
	server.ConnContext = func(conn context.Context, qc *quic.Conn) context.Context {
		connFrom(conn).accepted(qc)
		return conn
	}
	config := server.QUICConfig.Clone()
	config.EnableDatagrams = true
	config.Tracer = quicTracer
	listener, err := transport.ListenEarly(server.TLSConfig, config)
	if err != nil {
		return err
	}
	defer listener.Close()
	// As on HTTP/2: clients see GOAWAY and flows get two seconds to end.
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		drain, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(drain) // closes the server at the end
	}()
	up(true)
	defer up(false)
	log.Printf("Apple Network Relay HTTP/3 listening on %s/udp", udp.LocalAddr())
	err = server.ServeListener(listener)
	if ctx.Err() != nil {
		// Nobody serves a connection that comes now: the client tries again until
		// the relay is back, and one that got in is told at once.
		listener.Close()
		for {
			late, err := listener.Accept(context.Background())
			if err != nil {
				break
			}
			_ = late.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		}
		<-stopped // ServeListener returns when the shutdown starts; the socket is still needed
		return ctx.Err()
	}
	return err
}

const udpIdle = 2 * time.Minute

// HTTP/3 carries CONNECT-UDP payloads as QUIC datagrams with context ID 0
// (RFC 9298). Both directions are counted, like on HTTP/2.
func (s *relayServer) proxyHTTP3UDP(ctx context.Context, w http.ResponseWriter, conn *net.UDPConn,
	token string, addr netip.Addr, origin string, gate *quicGate) {
	flow := flowFrom(ctx)
	// The response header goes out before the stream is taken (quic-go 0.66
	// no longer sends it in HTTPStream).
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	if http.NewResponseController(w).Flush() != nil {
		return
	}
	stream := w.(http3.HTTPStreamer).HTTPStream()
	var once sync.Once
	closeFlow := func() {
		once.Do(func() {
			conn.Close()
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
			stream.Close()
		})
	}
	defer closeFlow()
	gate.resetWith(func() {
		flow.end("relay", "policy")
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
		closeFlow()
	})
	go s.watch(ctx, token, addr, origin, closeFlow)
	_ = conn.SetReadBuffer(1 << 20) // a download burst, as on HTTP/2
	_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { // client -> destination
		defer wg.Done()
		defer closeFlow()
		for {
			data, err := stream.ReceiveDatagram(ctx)
			if err != nil {
				flow.endErr("client", err)
				return
			}
			contextID, n, err := quicvarint.Parse(data)
			if err != nil {
				return
			}
			if contextID != 0 || len(data)-n > maxUDPPayload {
				continue
			}
			if _, err := flow.sendUp(gate, conn, data[n:]); err != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
		}
	}()
	go func() { // destination -> client
		defer wg.Done()
		defer closeFlow()
		buffer := make([]byte, 1+maxUDPPayload+1) // buffer[0] = context ID 0
		for {
			n, err := readUDP(conn, buffer[1:])
			if err != nil {
				flow.endIdle(err)
				return
			}
			if n > maxUDPPayload {
				continue
			}
			if err := flow.sendDown(buffer[1:n+1], func() error { return stream.SendDatagram(buffer[:n+1]) }); err != nil {
				// A datagram above the path's size is lost, as on any UDP path.
				var tooLarge *quic.DatagramTooLargeError
				if errors.As(err, &tooLarge) {
					s.metrics.observe("udp_oversize_drops", time.Time{})
					continue
				}
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(udpIdle))
		}
	}()
	// A client may send its datagrams as capsules on the request stream too
	// (RFC 9297 3.5). The stream's end is the client closing the flow.
	flow.endErr("client", countedCapsulesToUDP(stream, conn, gate, flow))
	closeFlow()
	wg.Wait()
}
