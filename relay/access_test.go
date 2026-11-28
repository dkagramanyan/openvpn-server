package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// devicePolicy answers like the UI's policy service (relay.device_grant): the
// credential "device:<id>" only together with that device's certificate, as
// seen in the TLS handshake, and nothing for a revoked device.
func devicePolicy(fx *relayFixture, fingerprints map[string]string, revoked *sync.Map, seen *sync.Map) {
	fx.setPolicy(func(r *http.Request) (int, policy) {
		auth, device := r.Header.Get("Authorization"), r.Header.Get("X-Relay-Device")
		if seen != nil {
			seen.Store(auth+"|"+device, true)
		}
		id, ok := strings.CutPrefix(auth, "Bearer device:")
		if _, gone := revoked.Load(id); !ok || gone || device == "" || fingerprints[id] != device {
			return 403, policy{}
		}
		return 200, policy{Client: "bob", CredentialID: "device:" + id, URL: fx.origin, CIDRs: []string{"0.0.0.0/0", "::/0"}}
	})
}

// A device-bound credential works with its own certificate over the relay's TLS
// (HTTP/2 and HTTP/3), TCP and UDP, and not without it, with another device's
// certificate, after revocation, or through the gateway, where TLS ends before
// the relay and no certificate is visible (README, One device per profile).
func TestDeviceCredentialOnEachTransport(t *testing.T) {
	fx := newRelayFixture(t, nil)
	phone, phoneID := deviceIdentity(t, "phone")
	other, otherID := deviceIdentity(t, "other")
	var revoked, seen sync.Map
	devicePolicy(fx, map[string]string{"d1": phoneID, "d2": otherID, "d3": otherID}, &revoked, &seen)
	revoked.Store("d3", true)
	for _, path := range []string{"gateway", "h2", "h3"} {
		for _, udp := range []bool{false, true} {
			target := fx.tcp
			if udp {
				target = fx.udp
			}
			for _, c := range []struct {
				name, token string
				cert        *tls.Certificate
				want        int
			}{
				{"own certificate", "Bearer device:d1", &phone, 200},
				{"no certificate", "Bearer device:d1", nil, 403},
				{"another device's certificate", "Bearer device:d1", &other, 403},
				{"revoked device", "Bearer device:d3", &other, 403},
			} {
				want := c.want
				if path == "gateway" {
					want = 403 // no client certificate reaches the relay behind Traefik
					if c.cert != nil {
						continue // cleartext from the gateway: nothing to present
					}
				}
				t.Run(fmt.Sprintf("%s/udp=%v/%s", path, udp, c.name), func(t *testing.T) {
					flow := fx.connect(path, target, udp, c.token, c.cert)
					defer flow.close()
					if flow.status != want {
						t.Fatalf("status %d, want %d", flow.status, want)
					}
					if want == 200 {
						if err := flow.echo([]byte("device-echo"), 2*time.Second); err != nil {
							t.Fatal(err)
						}
					}
				})
			}
		}
	}
	// The gateway's requests never carried a device; direct ones carried exactly the presented one.
	seen.Range(func(key, _ any) bool {
		line := key.(string)
		if _, device, _ := strings.Cut(line, "|"); device != "" && device != phoneID && device != otherID {
			t.Errorf("policy service saw a device nobody presented: %q", line)
		}
		return true
	})
	if _, ok := seen.Load("Bearer device:d1|"); !ok {
		t.Error("no request without a certificate reached the policy service")
	}
}

// The device rides next to the credential, separated by NUL; a header that
// carries its own NUL and fingerprint must never become a device. Both
// transports refuse such a header field before the relay sees it.
func TestDeviceCannotBeSmuggledInTheAuthorizationHeader(t *testing.T) {
	fx := newRelayFixture(t, nil)
	_, phoneID := deviceIdentity(t, "phone")
	var seen sync.Map
	var revoked sync.Map
	devicePolicy(fx, map[string]string{"d1": phoneID}, &revoked, &seen)
	// Raw frames: Go's clients refuse to send such a header. The same request
	// without NUL is answered (403: no certificate), so a reset means the NUL.
	values := []string{"Bearer device:d1", "Bearer device:d1\x00" + phoneID}
	// HTTP/2 from the gateway.
	conn, err := net.Dial("tcp", fx.gateway)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, http2.ClientPreface)
	framer := http2.NewFramer(conn, conn)
	framer.WriteSettings()
	for i, value := range values {
		streamID := uint32(2*i + 1)
		var block bytes.Buffer
		encoder := hpack.NewEncoder(&block)
		for _, field := range []hpack.HeaderField{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: fx.tcp},
			{Name: "authorization", Value: value}} {
			encoder.WriteField(field)
		}
		framer.WriteHeaders(http2.HeadersFrameParam{StreamID: streamID, BlockFragment: block.Bytes(), EndHeaders: true})
		for answered := false; !answered; {
			frame, err := framer.ReadFrame()
			if err != nil {
				t.Fatalf("HTTP/2 %q: no answer: %v", value, err)
			}
			switch frame := frame.(type) {
			case *http2.HeadersFrame:
				if frame.StreamID == streamID {
					if i == 1 {
						t.Fatal("HTTP/2: a header with NUL reached the handler")
					}
					answered = true
				}
			case *http2.RSTStreamFrame:
				if frame.StreamID == streamID {
					if i == 0 {
						t.Fatal("HTTP/2: the control request was reset")
					}
					answered = true
				}
			case *http2.GoAwayFrame:
				t.Fatalf("HTTP/2 %q: connection closed", value)
			}
		}
	}
	// HTTP/3 on the relay's own TLS, without a certificate.
	clientTLS := fx.serverTLS.Clone()
	clientTLS.NextProtos = []string{http3.NextProtoH3}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qc, err := quic.DialAddr(ctx, "127.0.0.1:"+fx.port, clientTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer qc.CloseWithError(0, "")
	for i, value := range values {
		stream, err := qc.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var fields bytes.Buffer
		qpackEncoder := qpack.NewEncoder(&fields)
		for _, field := range []qpack.HeaderField{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: fx.tcp},
			{Name: "authorization", Value: value}} {
			qpackEncoder.WriteField(field)
		}
		frame := quicvarint.Append(quicvarint.Append(nil, 1), uint64(fields.Len())) // HEADERS
		stream.Write(append(frame, fields.Bytes()...))
		stream.SetReadDeadline(time.Now().Add(3 * time.Second))
		answer, err := io.ReadAll(stream)
		if answered := err == nil && len(answer) > 0; answered != (i == 0) {
			t.Fatalf("HTTP/3 %q: answer %q, %v", value, answer, err)
		}
	}
	seen.Range(func(key, _ any) bool {
		if _, device, _ := strings.Cut(key.(string), "|"); device != "" {
			t.Errorf("policy service got a device without a certificate: %q", key)
		}
		return true
	})
}

// Revocation on an open flow, at the production intervals (recheck 5 s, policy
// cache 1 s): a client's shared credential and one device, each ends within the
// bound (plus the policy call).
func TestRevocationClosesOpenFlowsAtProductionIntervals(t *testing.T) {
	fx := newRelayFixture(t, func(s *relayServer) { s.recheck, s.policyTTL, s.policyGrace = 5*time.Second, time.Second, time.Minute })
	phone, phoneID := deviceIdentity(t, "phone")
	var revokedClient atomic.Bool
	var revokedDevices sync.Map
	fx.setPolicy(func(r *http.Request) (int, policy) {
		auth := r.Header.Get("Authorization")
		if auth == "Bearer alice:secret" && !revokedClient.Load() {
			return 200, policy{Client: "alice", CredentialID: "c-alice", URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
		}
		if id, ok := strings.CutPrefix(auth, "Bearer device:"); ok && r.Header.Get("X-Relay-Device") == phoneID {
			if _, gone := revokedDevices.Load(id); !gone {
				return 200, policy{Client: "bob", CredentialID: "device:" + id, URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
			}
		}
		return 403, policy{}
	})
	const bound = 5*time.Second + time.Second + 1500*time.Millisecond
	for _, c := range []struct {
		name, path, token string
		udp               bool
		cert              *tls.Certificate
		revoke            func()
	}{
		{"client/h3", "h3", "Bearer alice:secret", false, nil, func() { revokedClient.Store(true) }},
		{"device/h2", "h2", "Bearer device:d1", false, &phone, func() { revokedDevices.Store("d1", true) }},
		{"device/h3-udp", "h3", "Bearer device:d2", true, &phone, func() { revokedDevices.Store("d2", true) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			target := fx.tcp
			if c.udp {
				target = fx.udp
			}
			flow := fx.connect(c.path, target, c.udp, c.token, c.cert)
			defer flow.close()
			if flow.status != 200 || flow.echo([]byte("before"), 2*time.Second) != nil {
				t.Fatalf("status %d", flow.status)
			}
			revoked := time.Now()
			c.revoke()
			if !flow.endsWithin(bound) {
				t.Fatalf("flow still open %v after revocation", bound)
			}
			t.Logf("closed %v after revocation", time.Since(revoked).Round(100*time.Millisecond))
		})
	}
}

// What each role may reach, TCP and UDP: full access gets the internet and the
// LAN, guests the internet only; nobody gets loopback, link-local or broadcast;
// the podkop FakeIP range (198.18.0.0/15) takes TCP from both and refuses UDP.
func TestDestinationsPerRole(t *testing.T) {
	ip := localIP(t)
	full := policy{CIDRs: []string{"0.0.0.0/0", "::/0"}}
	guest := policy{Guest: true, CIDRs: []string{"0.0.0.0/0"}, BlockedCIDRs: []string{"203.0.113.0/24"}}
	for _, c := range []struct {
		addr        string
		full, guest bool
	}{
		{"8.8.8.8", true, true}, {"198.18.0.5", true, true}, {"198.19.255.1", true, true},
		{"10.1.2.3", true, false}, {"172.16.0.1", true, false}, {"192.168.1.1", true, false},
		{"100.64.0.1", true, false}, {"203.0.113.9", true, false}, {ip, true, false},
		{"2001:4860:4860::8888", true, false}, {"fd00::1", true, false}, {"::ffff:192.168.1.1", true, false},
		{"127.0.0.1", false, false}, {"169.254.169.254", false, false}, {"255.255.255.255", false, false},
		{"224.0.0.251", false, false}, {"0.0.0.0", false, false}, {"fe80::1", false, false},
	} {
		addr := netip.MustParseAddr(c.addr)
		if full.allows(addr) != c.full || guest.allows(addr) != c.guest {
			t.Errorf("%s: full %v guest %v, want %v %v", c.addr, full.allows(addr), guest.allows(addr), c.full, c.guest)
		}
	}
	// IPv6 without an IPv6 policy (a guest) is "no route", whatever the address;
	// an IPv4 destination a guest may not reach, in any spelling, is "denied".
	for _, c := range []struct {
		p      policy
		target string
		want   error
	}{
		{guest, "[2001:4860:4860::8888]:443", errNoIPv6}, {guest, "[fd00::1]:443", errNoIPv6}, {guest, "[::1]:443", errNoIPv6},
		{guest, "192.168.1.1:443", errDestinationDenied}, {guest, "[::ffff:192.168.1.1]:443", errDestinationDenied},
		{full, "[::1]:443", errDestinationDenied}, {full, "[fe80::1]:443", errDestinationDenied},
	} {
		if _, err := resolveAll(context.Background(), c.target, c.p); !errors.Is(err, c.want) {
			t.Errorf("%s (guest %v): %v, want %v", c.target, c.p.Guest, err, c.want)
		}
	}
	// Through the relay, on each transport: the LAN echo servers (the host's own
	// network) for both roles, UDP to the FakeIP range, and IPv6 for policies
	// that carry none.
	fx := newRelayFixture(t, func(s *relayServer) { s.udpRefused = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")} })
	fx.setPolicy(func(r *http.Request) (int, policy) {
		name, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		return 200, policy{Client: name, URL: fx.origin, Guest: name == "guest:secret", CIDRs: []string{"0.0.0.0/0"}}
	})
	for _, path := range []string{"gateway", "h2", "h3"} {
		for _, role := range []string{"full", "guest"} {
			for _, c := range []struct {
				target string
				udp    bool
				full   int
				guest  int
			}{
				{fx.tcp, false, 200, 403}, {fx.udp, true, 200, 403},
				{"198.18.0.1:53", true, 502, 502}, {"192.168.255.1:53", true, 502, 403},
				{"[2001:db8::1]:443", false, 502, 502}, {"[2001:db8::1]:443", true, 502, 502}, {"[fd00::1]:443", false, 502, 502},
			} {
				want := c.full
				if role == "guest" {
					want = c.guest
				}
				if want == 502 && c.target == "192.168.255.1:53" {
					continue // a full client's UDP socket to an unknown LAN host opens; nothing to assert
				}
				t.Run(fmt.Sprintf("%s/%s/%s/udp=%v", path, role, c.target, c.udp), func(t *testing.T) {
					flow := fx.connect(path, c.target, c.udp, "Bearer "+role+":secret", nil)
					defer flow.close()
					if flow.status != want {
						t.Fatalf("status %d, want %d", flow.status, want)
					}
					if want == 200 && flow.echo([]byte(role), 2*time.Second) != nil {
						t.Fatal("no echo")
					}
				})
			}
		}
	}
	for _, e := range readActivity(t, fx.s.activity, "/status").Events {
		if e.Status == 502 && e.Reason != "udp_unavailable" && e.Reason != "ipv6_unavailable" || e.Status == 403 && e.Reason != "destination_denied" {
			t.Errorf("event %+v", e)
		}
	}
}

// serverIdentity is a certificate for 127.0.0.1 and a client config that trusts it.
func serverIdentity(t *testing.T) (tls.Certificate, *tls.Config) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "relay"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, &tls.Config{RootCAs: pool}
}

// A renewed certificate leaves open flows alone and is served to new
// connections; a restart (SIGTERM) ends open flows within Docker's stop
// deadline (HTTP/2 after GOAWAY), and the restarted relay takes new ones.
func TestCertificateReloadAndRestartWithOpenFlows(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.allow(false, "alice")
	open := func() map[string]*tunnel {
		flows := map[string]*tunnel{}
		for _, path := range []string{"gateway", "h2", "h3"} {
			for _, udp := range []bool{false, true} {
				target := fx.tcp
				if udp {
					target = fx.udp
				}
				flow := fx.connect(path, target, udp, "Bearer alice:secret", nil)
				t.Cleanup(flow.close)
				if flow.status != 200 || flow.echo([]byte("open"), 2*time.Second) != nil {
					t.Fatalf("%s udp=%v: status %d", path, udp, flow.status)
				}
				flows[fmt.Sprintf("%s/udp=%v", path, udp)] = flow
			}
		}
		return flows
	}
	flows := open()
	renewed, trustRenewed := serverIdentity(t)
	writeCertificate(t, fx.certDir, renewed)
	later := time.Now().Add(time.Minute)
	os.Chtimes(fx.files.key, later, later)
	fx.files.mu.Lock()
	fx.files.checked = time.Time{} // the relay looks again within 30 s
	fx.files.mu.Unlock()
	fx.serverTLS = trustRenewed
	for name, flow := range flows {
		if err := flow.echo([]byte("after-renewal"), 2*time.Second); err != nil {
			t.Fatalf("%s: renewal broke an open flow: %v", name, err)
		}
	}
	// New connections (HTTP/2 and HTTP/3) verify against the renewed certificate only.
	open()
	before := lastEventID(t, fx.s.activity)
	started := time.Now()
	fx.shutdown()
	if took := time.Since(started); took > 4*time.Second {
		t.Fatalf("shutdown took %v with open flows", took)
	}
	for name, flow := range flows {
		if !flow.endsWithin(2 * time.Second) {
			t.Fatalf("%s survived the relay's shutdown", name)
		}
	}
	for _, e := range readActivity(t, fx.s.activity, "/status").Events {
		if e.ID <= before && e.Kind == "closed" && e.Reason != "connection_closed" {
			t.Errorf("flow ended by shutdown logged as %s", e.Reason)
		}
		if e.Kind == "failed" {
			t.Errorf("failure during restart: %+v", e)
		}
	}
	fx.start()
	open()
}
