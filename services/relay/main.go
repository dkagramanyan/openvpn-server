// Apple Network Relay. Credentials and destination policy belong to the VPN UI;
// this process never needs the VPN CA key or write access to its state.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
)

const udpPath = "/.well-known/masque/udp/{target_host}/{target_port}/"

type relayServer struct {
	api              string
	client           *http.Client
	slots            chan struct{}
	recheck          time.Duration
	policyGrace      time.Duration
	policyTTL        time.Duration
	authMu           sync.Mutex
	policies         map[[32]byte]*policyEntry
	activity         *activityLog
	quota            *flowQuota
	authSlots        chan struct{}
	metrics          *relayMetrics
	maxH2Connections int
	maxH2Streams     int
	h2ReadIdle       time.Duration
	h2PingTimeout    time.Duration
	h3Idle           time.Duration // tests: QUIC's idle timeout
	quicPacket       int           // QUIC packet size at the start; 0: quic-go's 1280 (http3.go)
	quicFixed        bool          // no path MTU discovery: packets stay at that size
	udpRefused       []netip.Prefix
	proxied          []netip.Prefix // the LAN router's proxy range (FakeIP): sni.go
}

// Revalidate live tunnels as well as new requests. Policy changes, expiry and
// revocation close active flows within ~9 seconds. Unavailable policy state (the
// service down, or no free check slot) closes them once it has lasted
// policyGrace; new flows fail closed meanwhile.
func (s *relayServer) watch(ctx context.Context, token string, addr netip.Addr, origin string, closeFlow func()) {
	ticker := time.NewTicker(s.recheck)
	defer ticker.Stop()
	var unavailableSince time.Time
	for {
		select {
		case <-ctx.Done():
			closeFlow()
			return
		case <-ticker.C:
			p, err := s.authorize(ctx, token)
			if ctx.Err() != nil {
				closeFlow()
				return
			}
			if err != nil && !errors.Is(err, errAccessDenied) {
				if unavailableSince.IsZero() {
					unavailableSince = time.Now()
				}
				if time.Since(unavailableSince) < s.policyGrace {
					continue
				}
				flowFrom(ctx).reason("authorization_unavailable")
				flowFrom(ctx).end("relay", "policy")
				closeFlow()
				return
			}
			unavailableSince = time.Time{}
			if err != nil || p.URL != origin || !(p.allows(addr) || dnsFlow(ctx)) {
				flowFrom(ctx).reason("access_revoked")
				flowFrom(ctx).end("relay", "policy")
				closeFlow()
				return
			}
		}
	}
}

func (s *relayServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, dohPath) {
		s.serveDNS(w, r) // the phone's DNS over HTTPS (dns.go): not a flow
		return
	}
	flow := s.activity.begin()
	defer flow.finish()
	r = r.WithContext(context.WithValue(r.Context(), flowKey{}, flow))
	logClientCertRequest(r)
	if flow != nil {
		flow.event.Transport = "http3"
		if r.ProtoMajor == 2 {
			flow.event.Transport = "http2"
		}
		flow.event.Method = r.Method
		if len(flow.event.Method) > 32 {
			flow.event.Method = "OTHER"
		}
	}
	connFrom(r.Context()).flow(flow, r.RemoteAddr)
	if r.Method != http.MethodConnect {
		if flow != nil {
			// What a device asks besides CONNECT, in the refusal's line (capped per second as all are).
			flow.event.Path = strings.ToValidUTF8(r.URL.Path[:min(len(r.URL.Path), 16)], "")
		}
		w.Header().Set("Allow", "CONNECT")
		reject(w, r, 405, "unsupported_method", "CONNECT required", "http_request_error")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		reject(w, r, 503, "capacity_reached", "Relay busy", "connection_limit_reached")
		return
	}
	token := withDevice(r.Header.Get("Authorization"), requestDevice(r))
	p, err := s.authorize(r.Context(), token)
	if err != nil {
		if errors.Is(err, errAccessDenied) {
			// The refused client is not this flow's client: no session or traffic is counted for it.
			var denied accessDenied
			if errors.As(err, &denied) && flow != nil {
				flow.event.DenyReason, flow.event.DenyClient = denied.reason, denied.client
			}
			reject(w, r, 403, "authorization_denied", "Relay access denied", "http_request_denied")
		} else {
			w.Header().Set("Retry-After", "1")
			reject(w, r, 503, "authorization_unavailable", "Relay authorization temporarily unavailable", "proxy_internal_error")
		}
		return
	}
	if flow != nil {
		flow.event.Client, flow.event.Guest = p.Client, p.Guest
		flow.identity = p.CredentialID
		flow.conn.setClient(p.Client)
	}
	identity := p.Client
	if identity == "" {
		identity = token
	}
	release, ok := s.quota.acquire(identity)
	if !ok {
		w.Header().Set("Retry-After", "1")
		reject(w, r, 503, "client_capacity_reached", "Client relay capacity reached", "connection_limit_reached")
		return
	}
	defer release()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var udpReq *masque.ProxyRequest
	target := r.Host
	protocol := r.Proto
	if r.ProtoMajor == 2 {
		protocol = r.Header.Get(":protocol")
	}
	if protocol == "connect-udp" {
		if flow != nil {
			flow.event.Protocol = "UDP"
			flow.sniffed = true // datagrams, not a TLS stream
		}
		template, err := uritemplate.New(p.URL + udpPath)
		if err != nil {
			reject(w, r, 503, "invalid_configuration", "Invalid relay configuration", "proxy_configuration_error")
			return
		}
		request := r.Clone(ctx)
		request.Proto = "connect-udp" // masque-go's HTTP/3 representation
		// masque-go compares the authority as text and refuses a false or
		// malformed Capsule-Protocol, which RFC 9297 treats as absent.
		if configured, err := url.Parse(p.URL); err == nil && sameAuthority(request.Host, configured.Host) {
			request.Host = configured.Host
		}
		request.Header.Del(http3.CapsuleProtocolHeader)
		udpReq, err = masque.ParseProxyRequest(request, template)
		if err != nil {
			reject(w, r, 400, "invalid_udp_request", "Invalid UDP request", "http_request_error")
			return
		}
		target = udpReq.Target
	} else if !((r.ProtoMajor == 2 && protocol == "") || r.Proto == "HTTP/3.0") {
		reject(w, r, 400, "unsupported_protocol", "Unsupported CONNECT protocol", "http_request_error")
		return
	} else if flow != nil {
		flow.event.Protocol = "TCP"
	}
	if flow != nil {
		if host, port, err := net.SplitHostPort(target); err == nil && len(host) <= 253 && len(port) <= 5 {
			flow.event.Target = net.JoinHostPort(host, port)
		}
		flow.event.Counted = true
	}
	var addresses []netip.AddrPort
	dns := dnsTarget(target)
	if dns {
		// Port 53 at any address: this host's resolver answers (dns.go).
		ctx = context.WithValue(ctx, dnsFlowKey{}, true)
		addresses = []netip.AddrPort{p.dnsAt()}
		s.metrics.observe("dns_local", time.Time{})
	} else if syntheticTarget(target) {
		err = errSynthetic
	} else {
		resolved := time.Now()
		addresses, err = resolveAll(ctx, target, p)
		s.metrics.observe("dns_lookups", resolved)
		flow.took(stepDNS, resolved)
	}
	r = r.WithContext(ctx)
	// TCP to an IPv6 literal that cannot be used goes by its TLS server name (sni.go);
	// unusable is the refusal that is logged when there is no such name.
	byName, unusable := false, "ipv6_unavailable"
	synthetic := errors.Is(err, errSynthetic)
	if synthetic && udpReq == nil {
		byName, unusable = true, "destination_unreachable"
	} else if errors.Is(err, errNoIPv6) && udpReq == nil && ipv6Literal(target) {
		byName = true
	} else if err != nil {
		switch {
		case synthetic: // the app goes to TCP, as with the proxied range below
			reject(w, r, 502, "udp_unavailable", "UDP unavailable for this destination", "destination_ip_unroutable")
		case errors.Is(err, errInvalidTarget):
			reject(w, r, 400, "invalid_target", "Invalid target", "http_request_error")
		case errors.Is(err, errDNSFailed):
			reject(w, r, 502, "dns_failed", "Destination DNS unavailable", "dns_error")
		case errors.Is(err, errNoIPv6):
			reject(w, r, 502, "ipv6_unavailable", "IPv6 unavailable for this client", "destination_ip_unroutable")
		default:
			reject(w, r, 403, "destination_denied", "Destination denied", "destination_ip_prohibited")
		}
		return
	}
	// Dial the numeric address we checked, never resolve a hostname twice.
	if udpReq != nil {
		// A UDP socket opens to anything, so a range that never answers UDP (the
		// LAN router's FakeIP proxy) is refused here: the app goes to TCP at once.
		addresses = slices.DeleteFunc(addresses, func(a netip.AddrPort) bool {
			return slices.ContainsFunc(s.udpRefused, func(p netip.Prefix) bool { return p.Contains(a.Addr()) })
		})
		if len(addresses) == 0 {
			reject(w, r, 502, "udp_unavailable", "UDP unavailable for this destination", "destination_ip_unroutable")
			return
		}
		var conn *net.UDPConn
		var addr netip.AddrPort
		for _, candidate := range addresses {
			conn, err = net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(candidate))
			if err == nil {
				addr = candidate
				break
			}
		}
		if err != nil {
			reject(w, r, 502, "destination_unreachable", "Destination unavailable", connectionError(err))
			return
		}
		defer conn.Close()
		neverFragment(conn)
		flow.dialled(addr)
		flow.connected()
		if dns {
			flow.note("dns=local")
		}
		// QUIC to an IPv4 address on 443 waits for its server name (quic.go).
		var gate *quicGate
		if !dns && s.literalByName(target) {
			gate = &quicGate{conn: conn, proxied: func(name string) bool { return s.proxiedName(ctx, p, name) }}
		}
		if r.ProtoMajor == 2 {
			s.proxyHTTP2UDP(w, r, conn, token, addr.Addr(), p.URL, gate)
		} else {
			s.proxyHTTP3UDP(ctx, w, conn, token, addr.Addr(), p.URL, gate)
		}
		if gate != nil {
			gate.stop()
			s.logQUIC(flow, gate)
		}
		return
	}
	// TCP to an IPv4 address on 443 goes by its TLS server name when the router
	// proxies that name (sni.go).
	literal := !byName && !dns && s.literalByName(target)
	var conn net.Conn
	var addr netip.AddrPort
	if !byName && !literal {
		dialStarted := time.Now()
		conn, addr, err = s.connectTCP(ctx, addresses)
		s.metrics.observe("tcp_dials", dialStarted)
		flow.took(stepConnect, dialStarted)
		if err != nil && connectionError(err) == "destination_ip_unroutable" && ipv6Literal(target) {
			byName, unusable = true, "destination_unreachable"
		} else if err != nil {
			reject(w, r, 502, "destination_unreachable", "Destination unavailable", connectionError(err))
			return
		}
	}
	var stream *http3.Stream
	var upload io.Reader // the client's bytes; nil: the request body or stream as it is
	var name string
	if byName || literal {
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		if rc.Flush() != nil {
			flow.reason("client_cancelled")
			if flow != nil {
				flow.event.Status = 499
			}
			return
		}
		upload = r.Body
		if r.ProtoMajor != 2 {
			stream = w.(http3.HTTPStreamer).HTTPStream()
			upload = stream
		}
		wait := helloWait
		if literal {
			wait = literalWait
		} else if synthetic {
			wait = syntheticWait
		}
		waited := time.Now()
		name, upload = helloWithin(upload, wait)
		flow.took(stepHello, waited)
		_, port, _ := net.SplitHostPort(target)
		status, reason, proxyError := 502, unusable, "destination_ip_unroutable"
		looked := time.Now()
		proxied := literal && s.proxiedName(ctx, p, name)
		flow.took(stepDNS, looked)
		if literal && !proxied {
			name = "" // the address as asked
			dialStarted := time.Now()
			conn, addr, err = s.connectTCP(ctx, addresses)
			flow.took(stepConnect, dialStarted)
			if err != nil {
				reason, proxyError = "destination_unreachable", connectionError(err)
			}
		} else {
			ctx, conn, addr, err = s.connectByName(ctx, name, port, p)
			if err != nil && (literal || synthetic && name != "") {
				status, reason, proxyError = refusal(err)
			}
		}
		if err != nil {
			// The answer was 200 already; the log keeps what a refusal would have said (reject).
			if r.Context().Err() != nil {
				status, reason = 499, "client_cancelled"
			}
			flow.reason(reason)
			if flow != nil {
				flow.event.Status, flow.event.UpstreamError = status, proxyError
			}
			if stream != nil {
				stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
				stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
			} else {
				_ = rc.SetWriteDeadline(time.Now()) // resets the stream
			}
			return
		}
		r = r.WithContext(ctx)
		if name != "" {
			s.metrics.observe("sni_fallbacks", time.Time{})
		}
	}
	defer conn.Close()
	flow.dialled(addr)
	flow.connected()
	if name != "" {
		flow.note("sni=" + name)
	}
	if dns {
		flow.note("dns=local")
		closeIdle(r.Context(), flow, conn)
	}
	if r.ProtoMajor == 2 {
		s.proxyHTTP2TCP(w, r, conn.(*net.TCPConn), token, addr.Addr(), p.URL, upload, byName || literal)
		return
	}
	if stream == nil {
		// The response header goes out before the stream is taken: quic-go 0.66
		// no longer sends it in HTTPStream.
		w.WriteHeader(http.StatusOK)
		if http.NewResponseController(w).Flush() != nil {
			return
		}
		stream = w.(http3.HTTPStreamer).HTTPStream()
		upload = stream
	}
	var outputComplete atomic.Bool
	up := newTCPUpload(conn)
	closeFlow := func(clientGone bool) {
		// Resetting a successfully closed QUIC write side discards queued final
		// packets. Let its FIN/data be acknowledged after the handler returns.
		if outputComplete.Load() {
			conn.Close()
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			return
		}
		up.hangUp(clientGone)
		stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeConnectError))
		stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeConnectError))
	}
	defer closeFlow(false)
	go s.watch(ctx, token, addr.Addr(), p.URL, func() { closeFlow(ctx.Err() != nil) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		if up.copy(flow, upload) != nil && !outputComplete.Load() {
			closeFlow(true)
		}
	}()
	down := &clientWriter{Writer: stream}
	_, err = io.Copy(trafficWriter{down, flow, false}, conn)
	flow.endErr("target", err)
	if err != nil {
		closeFlow(down.failed)
	} else {
		outputComplete.Store(true)
		_ = stream.Close()
	}
	conn.Close() // Release an upload that remains open after the destination's FIN.
	<-done
}

// uploadEnd: how long the last bytes of a client that has gone may take to a
// slow destination.
const uploadEnd = 2 * time.Second

// tcpUpload is the client's half of a TCP flow.
type tcpUpload struct {
	conn  *net.TCPConn
	done  chan struct{} // closed when the copy has ended
	whole bool          // the client ended it and all of it was passed on; read after done
}

func newTCPUpload(conn net.Conn) *tcpUpload {
	return &tcpUpload{conn: conn.(*net.TCPConn), done: make(chan struct{})}
}

func (u *tcpUpload) copy(flow *flowLog, reader io.Reader) error {
	defer close(u.done)
	_, err := io.Copy(trafficWriter{u.conn, flow, true}, reader)
	flow.endErr("client", err)
	if err == nil {
		u.whole = true
		_ = u.conn.CloseWrite()
	}
	return err
}

// hangUp closes the destination's connection before the destination has ended
// it. An app may send its data and close at once: what a client that has gone
// sent before is passed on first. A cut-off upload ends with a reset: after a
// normal end the destination could take half of it for the whole (RFC 9113 8.5).
func (u *tcpUpload) hangUp(clientGone bool) {
	if clientGone {
		select {
		case <-u.done:
		case <-time.After(uploadEnd):
		}
	}
	select {
	case <-u.done:
		if u.whole {
			u.conn.Close()
			return
		}
	default:
	}
	_ = u.conn.SetLinger(0)
	u.conn.Close()
}

// clientWriter remembers that a write to the client failed: the client has
// gone, not the destination.
type clientWriter struct {
	io.Writer
	failed bool
}

func (w *clientWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.failed = w.failed || err != nil
	return n, err
}

// sameAuthority compares host[:port] of two https URLs.
func sameAuthority(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, ":443"), strings.TrimSuffix(b, ":443"))
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func main() {
	log.SetOutput(io.MultiWriter(os.Stderr, relayLog))
	maximum, err := limitEnv("RELAY_MAX_FLOWS", 2048, 65536)
	if err != nil {
		log.Fatal(err)
	}
	perClient, err := limitEnv("RELAY_MAX_FLOWS_PER_CLIENT", min(512, maximum), maximum)
	if err != nil {
		log.Fatal(err)
	}
	authChecks, err := limitEnv("RELAY_MAX_AUTH_CHECKS", 64, 4096)
	if err != nil {
		log.Fatal(err)
	}
	h2Connections, err := limitEnv("RELAY_MAX_H2_CONNECTIONS", 128, 4096)
	if err != nil {
		log.Fatal(err)
	}
	h2Streams, err := limitEnv("RELAY_MAX_H2_STREAMS", 512, 65536)
	if err != nil {
		log.Fatal(err)
	}
	readIdle, err := durationEnv("RELAY_H2_READ_IDLE", 10*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	pingTimeout, err := durationEnv("RELAY_H2_PING_TIMEOUT", 5*time.Second)
	if err != nil {
		log.Fatal(err)
	}
	quicPacket, quicFixed, err := quicPacketSizes(os.Getenv("RELAY_QUIC_INITIAL_PACKET"), os.Getenv("RELAY_QUIC_MAX_PACKET"))
	if err != nil {
		log.Fatal(err)
	}
	// Destinations that take TCP but drop UDP; "off" refuses none.
	var udpRefused []netip.Prefix
	if value := env("RELAY_UDP_REFUSED", "198.18.0.0/15"); value != "off" {
		for _, cidr := range strings.Fields(value) {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				log.Fatalf("RELAY_UDP_REFUSED: %v", err)
			}
			udpRefused = append(udpRefused, prefix.Masked())
		}
	}
	handler := &relayServer{
		udpRefused: udpRefused,
		proxied:    udpRefused, // the range that takes TCP only is the one the router proxies
		api:        env("RELAY_AUTH_URL", "http://127.0.0.1:8447/api/relay/authorize"),
		client: &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		slots: make(chan struct{}, maximum), recheck: 5 * time.Second, policyTTL: time.Second, policyGrace: time.Minute,
		quota: &flowQuota{maximum: perClient}, authSlots: make(chan struct{}, authChecks), metrics: &relayMetrics{},
		maxH2Connections: h2Connections, maxH2Streams: h2Streams, h2ReadIdle: readIdle, h2PingTimeout: pingTimeout,
		quicPacket: quicPacket, quicFixed: quicFixed,
	}
	// "http2+http3" serves both at once: profiles that carry both URLs use
	// HTTP/3 and fall back to HTTP/2, and HTTP/2-only profiles keep working.
	mode := env("RELAY_TRANSPORT", "http2")
	if mode == "both" {
		mode = "http2+http3"
	}
	if mode != "http2" && mode != "http3" && mode != "http2+http3" {
		log.Fatal("RELAY_TRANSPORT must be http2, http3 or http2+http3")
	}
	useHTTP2, useHTTP3 := mode != "http3", mode != "http2"
	// HTTP/2 over TLS with the relay's own certificate, on the same port number
	// as HTTP/3's UDP one. "off" serves HTTP/3 only.
	http2Bind := env("RELAY_HTTP2_TLS_BIND", ":8443")
	if http2Bind == "off" {
		if !useHTTP3 {
			log.Fatal("RELAY_TRANSPORT=http2 needs RELAY_HTTP2_TLS_BIND (it is off)")
		}
		useHTTP2 = false
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	handler.activity = newActivity(mode)
	handler.activity.runtime = handler.metrics
	handler.activity.limits = map[string]int{"flows": maximum, "per_client": perClient, "auth_checks": authChecks, "h2_connections": h2Connections, "h2_streams": h2Streams}
	// Ready = the policy answers AND a client listener is open. /readyz
	// opens before the listeners, and waitForPolicy polls only once a second,
	// so without the second condition a check could pass before the relay
	// accepts connections.
	var http2Up, http3Up atomic.Bool
	handler.activity.listening = func() map[string]bool {
		return map[string]bool{"http2": http2Up.Load(), "http3": http3Up.Load()}
	}
	// For the status page: where each client listener binds (UDP for HTTP/3, TCP for HTTP/2).
	handler.activity.addresses = map[string]string{"http3": env("RELAY_BIND", ":8443"), "http2": http2Bind}
	// One certificate for HTTP/3 and HTTP/2, reloaded within 30 s when renewed.
	files := &certificateFiles{chain: "/tls/fullchain.pem", key: "/tls/privkey.pem"}
	handler.activity.certificate = files.details
	handler.activity.readiness = func(ctx context.Context) error {
		if !http2Up.Load() && !http3Up.Load() {
			return errAuthUnavailable
		}
		return handler.checkReadiness(ctx)
	}
	admin, err := handler.activity.listen(env("RELAY_ADMIN_BIND", "127.0.0.1:8446"))
	if err != nil {
		log.Fatal(err)
	}
	defer admin.Close()
	// Docker can restart containers concurrently after a host reboot. Do not
	// accept client connections until the persistent policy state is ready.
	log.Print("Waiting for relay policy and database readiness")
	if err := handler.waitForPolicy(ctx); err != nil {
		return
	}
	failed := make(chan error, 2)
	var listeners sync.WaitGroup
	if useHTTP3 {
		if !useHTTP2 {
			if _, err := files.get(); err != nil {
				log.Fatalf("HTTP/3 TLS setup required: put fullchain.pem and privkey.pem in APPLE_RELAY_TLS_DIR, readable by UID 65532: %v", err)
			}
		}
		listeners.Add(1)
		go func() {
			defer listeners.Done()
			for {
				err := handler.serveHTTP3(ctx, env("RELAY_BIND", ":8443"), files, http3Up.Store)
				if ctx.Err() != nil {
					return
				}
				if !useHTTP2 {
					failed <- err
					return
				}
				// Installed profiles use HTTP/2: an HTTP/3 fault (a busy UDP
				// port, for example) must not take that down with it.
				log.Printf("HTTP/3 listener stopped, retrying in 30 s: %v", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
			}
		}()
	}
	if useHTTP2 {
		if !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
			log.Fatal("HTTP/2 relay requires GODEBUG=http2xconnect=1 (set by the Docker image)")
		}
		if _, err := files.get(); err != nil {
			log.Printf("HTTP/2 over TLS on %s is waiting for /tls/fullchain.pem and /tls/privkey.pem (readable by UID 65532): %v", http2Bind, err)
		}
		listeners.Add(1)
		go func() {
			defer listeners.Done()
			// Like HTTP/3, a fault here (the port taken by another process, for
			// example) never stops the relay: retry every 30 s.
			for {
				listener, err := net.Listen("tcp", http2Bind)
				if err == nil {
					http2Up.Store(true)
					log.Printf("Apple Network Relay HTTP/2 listening on %s (TLS, the relay's own certificate)", listener.Addr())
					err = serveHTTP2Context(ctx, tls.NewListener(listener, files.tlsConfig("h2")), handler)
					http2Up.Store(false)
				}
				if ctx.Err() != nil {
					return
				}
				log.Printf("HTTP/2 over TLS on %s stopped, retrying in 30 s: %v", http2Bind, err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
			}
		}()
	}
	select {
	case err := <-failed:
		log.Fatal(err)
	case <-ctx.Done():
	}
	listeners.Wait()
}
