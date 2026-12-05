package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

// relayFixture runs one relay with the three ways a phone reaches it in
// production: HTTP/2 from the trusted gateway (cleartext here, as Traefik hands
// it over: no client certificate visible), HTTP/2 over the relay's own TLS, and
// HTTP/3 on the same port number. Destinations are TCP and UDP echo servers on
// the host's LAN address.
type relayFixture struct {
	t         *testing.T
	s         *relayServer
	ip        string
	port      string
	origin    string // https://127.0.0.1:<port>: TCP for HTTP/2 TLS, UDP for HTTP/3
	gateway   string // the trusted-proxy HTTP/2 listener
	tcp, udp  string // echo destinations
	files     *certificateFiles
	certDir   string
	serverTLS *tls.Config // trusts the fixture's server certificate
	policy    atomic.Pointer[func(*http.Request) (int, policy)]
	stop      context.CancelFunc
	served    sync.WaitGroup
}

func newRelayFixture(t *testing.T, configure func(*relayServer)) *relayFixture {
	t.Helper()
	fx := &relayFixture{t: t, ip: localIP(t)}
	fx.setPolicy(func(*http.Request) (int, policy) { return 403, policy{} })
	auth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status, p := (*fx.policy.Load())(r)
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		json.NewEncoder(w).Encode(p)
	}))
	t.Cleanup(auth.Close)
	fx.s = &relayServer{api: auth.URL, client: auth.Client(), slots: make(chan struct{}, 64), recheck: 30 * time.Millisecond,
		policyTTL: 15 * time.Millisecond, activity: newActivity("http2+http3"), quota: &flowQuota{maximum: 64}, metrics: &relayMetrics{}}
	if configure != nil {
		configure(fx.s)
	}
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tlsServer.Close)
	fx.serverTLS = tlsServer.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	fx.certDir = t.TempDir()
	writeCertificate(t, fx.certDir, tlsServer.TLS.Certificates[0])
	fx.files = &certificateFiles{chain: filepath.Join(fx.certDir, "fullchain.pem"), key: filepath.Join(fx.certDir, "privkey.pem")}

	tcp, err := net.Listen("tcp", net.JoinHostPort(fx.ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(fx.ip)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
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
	fx.tcp, fx.udp = tcp.Addr().String(), udp.LocalAddr().String()
	fx.start()
	t.Cleanup(fx.shutdown)
	return fx
}

func (fx *relayFixture) setPolicy(f func(*http.Request) (int, policy)) { fx.policy.Store(&f) }

// start opens the three listeners (again, after shutdown: a restart on the same ports).
func (fx *relayFixture) start() {
	t := fx.t
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	fx.stop = stop
	address := "127.0.0.1:0"
	if fx.port != "" {
		address = "127.0.0.1:" + fx.port
	}
	direct, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_, fx.port, _ = net.SplitHostPort(direct.Addr().String())
	fx.origin = "https://127.0.0.1:" + fx.port
	gatewayAddress := "127.0.0.1:0"
	if fx.gateway != "" {
		gatewayAddress = fx.gateway
	}
	gateway, err := net.Listen("tcp", gatewayAddress)
	if err != nil {
		t.Fatal(err)
	}
	fx.gateway = gateway.Addr().String()
	trusted, _ := parseTrustedProxies("127.0.0.1/32")
	var up atomic.Bool
	fx.served.Add(3)
	go func() { defer fx.served.Done(); serveHTTP2Context(ctx, gateway, fx.s, trusted) }()
	go func() {
		defer fx.served.Done()
		serveHTTP2Context(ctx, tls.NewListener(direct, fx.files.tlsConfig("h2")), fx.s, nil)
	}()
	go func() { defer fx.served.Done(); fx.s.serveHTTP3(ctx, "127.0.0.1:"+fx.port, fx.files, up.Store) }()
	for range 300 {
		if up.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("HTTP/3 did not start")
}

// shutdown stops the listeners as a SIGTERM does and waits until they are closed.
func (fx *relayFixture) shutdown() {
	if fx.stop != nil {
		fx.stop()
		fx.served.Wait()
		fx.stop = nil
	}
}

// allow answers "Bearer <name>:secret" for the given clients with a policy for the echo destinations.
func (fx *relayFixture) allow(guest bool, names ...string) {
	fx.setPolicy(func(r *http.Request) (int, policy) {
		for _, name := range names {
			if r.Header.Get("Authorization") == "Bearer "+name+":secret" {
				return 200, policy{Client: name, CredentialID: "c-" + name, URL: fx.origin, Guest: guest, CIDRs: []string{"0.0.0.0/0", "::/0"}}
			}
		}
		return 403, policy{}
	})
}

// deviceIdentity is a client certificate as the phone gets over ACME, and its SHA-256.
func deviceIdentity(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "relay-device-" + name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

// tunnel is one CONNECT or CONNECT-UDP flow as a client sees it.
type tunnel struct {
	status int
	send   func([]byte) error
	recv   func([]byte) (int, error)
	half   func() // the client has no more to send (TCP flows)
	close  func()
}

// echo sends a payload and waits for it to come back.
func (tu *tunnel) echo(payload []byte, within time.Duration) error {
	if err := tu.send(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload)+64)
	n, err := tu.readWithin(got, within)
	if err != nil {
		return err
	}
	if string(got[:n]) != string(payload) {
		return errors.New("echo mismatch: " + string(got[:n]))
	}
	return nil
}

var errStillOpen = errors.New("flow still open")

func (tu *tunnel) readWithin(b []byte, within time.Duration) (int, error) {
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() { n, err := tu.recv(b); done <- result{n, err} }()
	select {
	case r := <-done:
		return r.n, r.err
	case <-time.After(within):
		return 0, errStillOpen
	}
}

// endsWithin reports whether the relay ends the flow within the duration.
func (tu *tunnel) endsWithin(within time.Duration) bool {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if _, err := tu.readWithin(make([]byte, 64), time.Until(deadline)); err != nil {
			return !errors.Is(err, errStillOpen)
		}
	}
	return false
}

// connect opens a flow over "gateway" (HTTP/2 through the trusted proxy), "h2"
// (HTTP/2, the relay's TLS) or "h3", with an optional client certificate.
func (fx *relayFixture) connect(path, target string, udp bool, token string, cert *tls.Certificate) *tunnel {
	t := fx.t
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	clientTLS := fx.serverTLS.Clone()
	if cert != nil {
		clientTLS.Certificates = []tls.Certificate{*cert}
	}
	tu := &tunnel{close: cancel}
	if path == "h3" {
		clientTLS.NextProtos = []string{http3.NextProtoH3}
		if udp {
			tr := &masque.Transport{TLSClientConfig: clientTLS}
			request, err := masque.NewRequest(ctx, uritemplate.MustNew(fx.origin+udpPath), target)
			if err != nil {
				t.Fatal(err)
			}
			if token != "" {
				request.Header().Set("Authorization", token)
			}
			conn, response, err := tr.Dial(request)
			if response != nil {
				tu.status = response.StatusCode
			}
			if err != nil {
				return tu
			}
			tu.send = func(b []byte) error { _, err := conn.WriteTo(b, conn.RemoteAddr()); return err }
			tu.recv = func(b []byte) (int, error) { n, _, err := conn.ReadFrom(b); return n, err }
			tu.close = func() { conn.Close(); cancel() }
			return tu
		}
		qc, err := quic.DialAddr(ctx, "127.0.0.1:"+fx.port, clientTLS, &quic.Config{EnableDatagrams: true})
		if err != nil {
			t.Fatal(err)
		}
		h3 := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
		stream, err := h3.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, fx.origin, nil)
		req.Host = target
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		if err := stream.SendRequestHeader(req); err != nil {
			t.Fatal(err)
		}
		resp, err := stream.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		tu.status = resp.StatusCode
		tu.send = func(b []byte) error { _, err := stream.Write(b); return err }
		tu.recv = stream.Read
		tu.half = func() { stream.Close() }
		tu.close = func() {
			stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
			stream.Close()
			qc.CloseWithError(0, "")
			cancel()
		}
		return tu
	}
	var tr *http2.Transport
	url := fx.origin
	if path == "gateway" {
		url = "http://127.0.0.1:" + fx.port
		tr = &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fx.gateway)
		}}
	} else {
		clientTLS.NextProtos = []string{"h2"}
		tr = &http2.Transport{TLSClientConfig: clientTLS}
	}
	if udp {
		host, port, _ := net.SplitHostPort(target)
		url += "/.well-known/masque/udp/" + strings.ReplaceAll(host, ":", "%3A") + "/" + port + "/"
	}
	input, output := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, url, input)
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	if udp {
		req.Header.Set(":protocol", "connect-udp")
		req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	} else {
		req.Host = target
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		output.Close()
		tr.CloseIdleConnections()
		cancel()
		t.Fatal(err)
	}
	tu.status = resp.StatusCode
	tu.close = func() { output.Close(); resp.Body.Close(); tr.CloseIdleConnections(); cancel() }
	if udp {
		writer, parser := quicvarint.NewWriter(output), http3.NewCapsuleParser(resp.Body)
		tu.send = func(b []byte) error { return http3.WriteCapsule(writer, 0, append([]byte{0}, b...)) }
		tu.recv = func(b []byte) (int, error) {
			kind, capsule, err := parser.Next()
			if err != nil {
				return 0, err
			}
			data, err := io.ReadAll(capsule)
			if err != nil || kind != 0 || len(data) == 0 {
				return 0, errors.New("unexpected capsule")
			}
			return copy(b, data[1:]), nil
		}
	} else {
		tu.send = func(b []byte) error { _, err := output.Write(b); return err }
		tu.recv = resp.Body.Read
		tu.half = func() { output.Close() }
	}
	return tu
}

// finished waits for the relay's final event of a flow that never opened, or the latest one.
func (fx *relayFixture) finished(match func(flowEvent) bool) flowEvent {
	fx.t.Helper()
	for range 300 {
		for _, e := range readActivity(fx.t, fx.s.activity, "/status").Events {
			if e.Kind != "connected" && match(e) {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	fx.t.Fatal("no matching relay event")
	return flowEvent{}
}
