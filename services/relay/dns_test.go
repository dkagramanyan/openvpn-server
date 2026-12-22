package main

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

// stubTruncates: the stub's UDP answers come truncated.
var stubTruncates atomic.Bool

// stubResolver answers every A query with 198.18.0.9 (a FakeIP, as the LAN
// router does), over UDP and TCP on one loopback port.
func stubResolver(t *testing.T) netip.AddrPort {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	var address netip.AddrPort
	for range 20 { // one port number for both; the TCP one may be taken
		var err error
		if udp, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		address = netip.MustParseAddrPort(udp.LocalAddr().String())
		if tcp, err = net.Listen("tcp", address.String()); err == nil {
			break
		}
		udp.Close()
	}
	if tcp == nil {
		t.Fatal("no port free for both UDP and TCP")
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	go func() {
		b := make([]byte, 65536)
		for {
			n, peer, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			answer := fakeAnswer(b[:n])
			if stubTruncates.Load() && len(answer) > 2 {
				answer[2] |= 0x02 // TC: ask again over TCP
			}
			udp.WriteTo(answer, peer)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var size [2]byte
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					query := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, query); err != nil {
						return
					}
					answer := fakeAnswer(query)
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
				}
			}()
		}
	}()
	return address
}

func fakeAnswer(query []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	header.Response = true
	builder := dnsmessage.NewBuilder(nil, header)
	builder.StartQuestions()
	builder.Question(question)
	builder.StartAnswers()
	builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 5}, dnsmessage.AResource{A: [4]byte{198, 18, 0, 9}})
	answer, _ := builder.Finish()
	return answer
}

func dnsQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	builder.StartQuestions()
	builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// fakeAddress is the A record of an answer to the query with this ID.
func fakeAddress(answer []byte, id uint16) string {
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil || header.ID != id || !header.Response {
		return ""
	}
	parser.SkipAllQuestions()
	resource, err := parser.Answer()
	if err != nil {
		return ""
	}
	if a, ok := resource.Body.(*dnsmessage.AResource); ok {
		return netip.AddrFrom4(a.A).String()
	}
	return ""
}

// DNS on port 53, at any address, by any role and over every transport, is
// answered by this host's resolver; the flow outlives policy rechecks.
func TestDNSGoesToHostResolver(t *testing.T) {
	server := dnsServer
	t.Cleanup(func() { dnsServer = server }) // after the relay below has stopped
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	fullPolicy := *fx.policy.Load()
	fx.allow(true, "guest")
	guestPolicy := *fx.policy.Load()
	fx.setPolicy(func(r *http.Request) (int, policy) {
		if status, p := fullPolicy(r); status == 200 {
			return status, p
		}
		return guestPolicy(r)
	})
	id, last := uint16(0), uint64(0)
	for _, path := range []string{"h2", "h3"} {
		for _, role := range []string{"full", "guest"} {
			for _, target := range []string{"8.8.8.8:53", "[2001:4860:4860::8888]:53", "dns.google:53"} {
				for _, udp := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/%s/%s/udp=%v", path, role, target, udp), func(t *testing.T) {
						started := time.Now()
						flow := fx.connect(path, target, udp, "Bearer "+role+":secret", nil)
						defer flow.close()
						if flow.status != 200 {
							t.Fatalf("status %d", flow.status)
						}
						// Twice, the second time after several policy rechecks.
						for range 2 {
							id++
							query := dnsQuery(t, id, "i.instagram.com.")
							if !udp {
								query = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
							}
							if err := flow.send(query); err != nil {
								t.Fatal(err)
							}
							b := make([]byte, 4096)
							n, err := flow.readWithin(b, 2*time.Second)
							if err != nil {
								t.Fatal(err)
							}
							answer := b[:n]
							if !udp {
								answer = answer[2:]
							}
							if got := fakeAddress(answer, id); got != "198.18.0.9" {
								t.Fatalf("answer %q", got)
							}
							time.Sleep(150 * time.Millisecond)
						}
						flow.close()
						e := fx.finished(func(e flowEvent) bool {
							return e.Kind == "closed" && e.ID > last && e.Time >= started.Unix() && e.Target == target
						})
						last = e.ID
						if e.UpstreamError != "dns=local" || e.Address != resolver.String() || e.Reason != "connection_closed" {
							t.Fatalf("event %+v", e)
						}
					})
				}
			}
		}
	}
}

func TestHostResolverFromResolvConf(t *testing.T) {
	defer func(path string) { resolvConf = path }(resolvConf)
	resolvConf = filepath.Join(t.TempDir(), "resolv.conf")
	for content, want := range map[string]string{
		"# systemd-resolved\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n": "127.0.0.53:53",
		"nameserver bad\nnameserver fd00::53\nnameserver 192.168.1.1\n":                 "[fd00::53]:53",
		"search home\n": "127.0.0.1:53",
	} {
		os.WriteFile(resolvConf, []byte(content), 0o644)
		if got := dnsServer().String(); got != want {
			t.Errorf("%q: %s, want %s", content, got, want)
		}
	}
}

// A TCP flow to the resolver that carries nothing is closed after dnsIdle.
func TestIdleDNSOverTCPCloses(t *testing.T) {
	savedServer, savedIdle := dnsServer, dnsIdle
	t.Cleanup(func() { dnsServer, dnsIdle = savedServer, savedIdle }) // after the relay below has stopped
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	dnsIdle = 200 * time.Millisecond
	fx := newRelayFixture(t, nil)
	fx.allow(false, "full")
	for _, path := range []string{"h2", "h3"} {
		flow := fx.connect(path, "8.8.8.8:53", false, "Bearer full:secret", nil)
		if flow.status != 200 || !flow.endsWithin(time.Second) {
			t.Fatalf("%s: status %d, or the idle flow stays open", path, flow.status)
		}
		flow.close()
	}
}

// doh asks the relay's DNS over HTTPS endpoint over "h2" or "h3".
func (fx *relayFixture) doh(path, method, credential string, query []byte, cert *tls.Certificate) (int, []byte) {
	t := fx.t
	t.Helper()
	clientTLS := fx.serverTLS.Clone()
	if cert != nil {
		clientTLS.Certificates = []tls.Certificate{*cert}
	}
	address := fx.origin + "/dns-query/" + url.QueryEscape(credential) // as the profile has it: ":" is %3A
	var rt http.RoundTripper
	switch path {
	case "h3":
		clientTLS.NextProtos = []string{http3.NextProtoH3}
		tr := &http3.Transport{TLSClientConfig: clientTLS}
		defer tr.Close()
		rt = tr
	default:
		clientTLS.NextProtos = []string{"h2"}
		tr := &http2.Transport{TLSClientConfig: clientTLS}
		defer tr.CloseIdleConnections()
		rt = tr
	}
	var req *http.Request
	if method == http.MethodGet {
		req, _ = http.NewRequest(method, address+"?dns="+base64.RawURLEncoding.EncodeToString(query), nil)
	} else {
		req, _ = http.NewRequest(method, address, bytes.NewReader(query))
		req.Header.Set("Content-Type", "application/dns-message")
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == 200 && resp.Header.Get("Content-Type") != "application/dns-message" {
		t.Fatalf("content type %q", resp.Header.Get("Content-Type"))
	}
	return resp.StatusCode, body
}

// The phone's DNS over HTTPS: the relay's own credential in the path, this
// host's resolver's answers, no flow in the activity log and no secret in the log.
func TestDNSOverHTTPS(t *testing.T) {
	server := dnsServer
	t.Cleanup(func() { dnsServer = server }) // after the relay below has stopped
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	var logs syncBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	fx := newRelayFixture(t, func(s *relayServer) { s.activity.debug.Store(true) })
	fx.allow(false, "full")
	id := uint16(0)
	for _, path := range []string{"h2", "h3"} {
		for _, method := range []string{"POST", "GET"} {
			id++
			status, answer := fx.doh(path, method, "full:secret", dnsQuery(t, id, "i.instagram.com."), nil)
			if status != 200 || fakeAddress(answer, id) != "198.18.0.9" {
				t.Fatalf("%s %s: status %d, answer %x", path, method, status, answer)
			}
		}
		if status, _ := fx.doh(path, "POST", "full:other", dnsQuery(t, 1, "i.instagram.com."), nil); status != 403 {
			t.Fatalf("%s: a wrong credential gets %d", path, status)
		}
		for _, method := range []string{"POST", "GET"} {
			if status, _ := fx.doh(path, method, "full:secret", []byte("not DNS"), nil); status != 400 {
				t.Fatalf("%s %s: a malformed message gets %d", path, method, status)
			}
		}
	}
	if status, _ := fx.doh("h2", "POST", "full:secret", make([]byte, 65536), nil); status != 413 {
		t.Fatalf("a message over 65535 bytes gets %d", status)
	}
	if status, _ := fx.doh("h2", "PUT", "full:secret", dnsQuery(t, 1, "i.instagram.com."), nil); status != 405 {
		t.Fatalf("PUT gets %d", status)
	}
	// A truncated UDP answer: the whole one comes over TCP.
	stubTruncates.Store(true)
	status, answer := fx.doh("h2", "POST", "full:secret", dnsQuery(t, 99, "i.instagram.com."), nil)
	stubTruncates.Store(false)
	if status != 200 || fakeAddress(answer, 99) != "198.18.0.9" || answer[2]&0x02 != 0 {
		t.Fatalf("truncated: status %d, answer %x", status, answer)
	}
	// No resolver: 502.
	dnsServer = func() netip.AddrPort { return netip.MustParseAddrPort("127.0.0.1:1") }
	dohTimeout = 200 * time.Millisecond
	t.Cleanup(func() { dohTimeout = 3 * time.Second })
	if status, _ := fx.doh("h2", "POST", "full:secret", dnsQuery(t, 1, "i.instagram.com."), nil); status != 502 {
		t.Fatalf("no resolver: status %d", status)
	}
	counts := fx.s.metrics.snapshot()
	if counts["doh_queries_total"] != uint64(5) || counts["doh_denied_total"] != uint64(2) || counts["doh_failures_total"] != uint64(7) {
		t.Fatalf("metrics %v", counts)
	}
	if events := readActivity(t, fx.s.activity, "/status").Events; len(events) != 0 {
		t.Fatalf("DNS queries are in the activity log: %+v", events)
	}
	out := logs.String()
	// Refusals too, with debug on: a wrong credential, a broken message, no resolver.
	for _, refused := range []string{`relay doh refused status=403 reason="Relay access denied"`, `relay doh refused status=400 reason="Invalid DNS message"`,
		`relay doh refused status=502 reason="DNS unavailable"`} {
		if !strings.Contains(out, refused) {
			t.Fatalf("no %q in the log:\n%s", refused, out)
		}
	}
	if !strings.Contains(out, `relay doh client=full name="i.instagram.com." type=TypeA rcode=0`) || strings.Contains(out, "secret") {
		t.Fatalf("log:\n%s", out)
	}
}

// A device-bound credential in the path needs its certificate, as in a CONNECT.
func TestDNSOverHTTPSDeviceBound(t *testing.T) {
	server := dnsServer
	t.Cleanup(func() { dnsServer = server }) // after the relay below has stopped
	resolver := stubResolver(t)
	dnsServer = func() netip.AddrPort { return resolver }
	fx := newRelayFixture(t, nil)
	cert, fingerprint := deviceIdentity(t, "phone")
	other, _ := deviceIdentity(t, "other")
	fx.setPolicy(func(r *http.Request) (int, policy) {
		if r.Header.Get("Authorization") == "Bearer device:abcdefgh12" && r.Header.Get("X-Relay-Device") == fingerprint {
			return 200, policy{Client: "alice", CredentialID: "device:abcdefgh12", URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
		}
		return 403, policy{}
	})
	query := dnsQuery(t, 7, "i.instagram.com.")
	for _, path := range []string{"h2", "h3"} {
		if status, answer := fx.doh(path, "POST", "device:abcdefgh12", query, &cert); status != 200 || fakeAddress(answer, 7) != "198.18.0.9" {
			t.Fatalf("%s with the certificate: status %d", path, status)
		}
		if status, _ := fx.doh(path, "POST", "device:abcdefgh12", query, nil); status != 403 {
			t.Fatalf("%s without a certificate: status %d", path, status)
		}
		if status, _ := fx.doh(path, "POST", "device:abcdefgh12", query, &other); status != 403 {
			t.Fatalf("%s with another certificate: status %d", path, status)
		}
		// The fingerprint is public (the certificate travels in clear on TLS 1.2): a
		// NUL in the path must not let it pass for the certificate's own.
		if status, _ := fx.doh(path, "POST", "device:abcdefgh12\x00"+fingerprint, query, nil); status != 403 {
			t.Fatalf("%s with the fingerprint after a NUL in the path: status %d", path, status)
		}
	}
}
