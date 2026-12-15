package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS as over OpenVPN. A phone on the VPN asks the DNS server it was given (or
// any other: the LAN router answers port 53 itself), and gets the router's
// answers, FakeIP for every name the router proxies, so its apps' connections
// follow the router's rules for those names. An app that asks a public server
// through the relay (Instagram: 8.8.8.8, 2001:4860:4860::8888) would get real
// addresses instead. So a flow to port 53 at any address, UDP or TCP, goes to
// the first of OpenVPN's DNS servers that has not failed lately (policy.dnsAt),
// or this host's resolver without one; the client's messages and the answers pass unchanged.
// Guests get DNS too, as on the VPN. It is still a flow like any other: the
// client's own limits, UDP's idle timeout and datagram size limit; a TCP one
// is closed after dnsIdle without a byte either way.
var resolvConf = "/etc/resolv.conf"

var dnsIdle = udpIdle

// closeIdle closes a TCP DNS flow once no byte has passed for dnsIdle.
func closeIdle(ctx context.Context, flow *flowLog, conn net.Conn) {
	if flow == nil {
		return
	}
	idle := dnsIdle
	go func() {
		for last := int64(-1); ; {
			select {
			case <-ctx.Done():
				return
			case <-time.After(idle):
			}
			passed := flow.up.Load() + flow.down.Load()
			if passed == last {
				flow.end("relay", "idle")
				conn.Close()
				return
			}
			last = passed
		}
	}()
}

// dnsServer is this host's resolver as Go's resolver finds it: the first
// nameserver in resolv.conf, 127.0.0.1 without one. In production that is
// systemd's stub (127.0.0.53, network_mode: host), which asks the LAN router.
var dnsServer = func() netip.AddrPort {
	data, _ := os.ReadFile(resolvConf)
	for _, line := range strings.Split(string(data), "\n") {
		if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "nameserver" {
			if addr, err := netip.ParseAddr(fields[1]); err == nil {
				return netip.AddrPortFrom(addr.Unmap(), 53)
			}
		}
	}
	return netip.MustParseAddrPort("127.0.0.1:53")
}

func dnsTarget(target string) bool {
	_, port, err := net.SplitHostPort(target)
	return err == nil && port == "53"
}

type dnsFlowKey struct{}

// dnsFlow: the flow goes to this host's resolver, which no policy lists; the
// policy is checked for the client only.
func dnsFlow(ctx context.Context) bool {
	local, _ := ctx.Value(dnsFlowKey{}).(bool)
	return local
}

// DNS over HTTPS (RFC 8484) for the phone's own lookups. On mobile data a phone
// resolves a name with the carrier's DNS before it relays the connection, and a
// carrier that refuses a name stops that connection before the relay sees it.
// A profile with DNS settings (the Relay page's phone DNS switch) asks here
// instead and gets the answers of OpenVPN's DNS servers (dnsCache.exchange), as over
// OpenVPN. The credential is the last part of the path, what follows "Bearer "
// in a CONNECT, and is checked the same way, the device's certificate
// included. The path is never logged.
const dohPath = "/dns-query/"

var dohTimeout = 3 * time.Second

func (s *relayServer) serveDNS(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	fail := func(status int, counter, message string) {
		s.metrics.observe(counter, time.Time{})
		if s.activity != nil && s.activity.debug.Load() {
			log.Printf("relay doh refused status=%d reason=%q remote=%s", status, message, r.RemoteAddr)
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, message, status)
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		fail(405, "doh_failures", "GET or POST required")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		w.Header().Set("Retry-After", "1")
		fail(503, "doh_failures", "Relay busy")
		return
	}
	// r.URL.Path is unescaped already. A NUL (%00) would split the credential
	// from the device fingerprint the way withDevice joins them: refused.
	credential := strings.TrimPrefix(r.URL.Path, dohPath)
	var p policy
	err := errAccessDenied
	if !strings.ContainsRune(credential, 0) {
		p, err = s.authorize(r.Context(), withDevice("Bearer "+credential, requestDevice(r)))
	}
	if errors.Is(err, errAccessDenied) {
		fail(403, "doh_denied", "Relay access denied")
		return
	} else if err != nil {
		w.Header().Set("Retry-After", "1")
		fail(503, "doh_failures", "Relay authorization temporarily unavailable")
		return
	}
	var query []byte
	if r.Method == http.MethodPost {
		query, err = io.ReadAll(io.LimitReader(r.Body, 65536))
	} else {
		query, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	}
	var parser dnsmessage.Parser
	var question dnsmessage.Question
	if err == nil && len(query) > 65535 {
		fail(413, "doh_failures", "DNS message too large")
		return
	}
	if err == nil {
		if _, err = parser.Start(query); err == nil {
			question, err = parser.Question()
		}
	}
	if err != nil {
		fail(400, "doh_failures", "Invalid DNS message")
		return
	}
	answer, err := lookup.exchange(query, p.upstreams())
	if err != nil {
		fail(502, "doh_failures", "DNS unavailable")
		return
	}
	s.metrics.observe("doh_queries", started)
	if s.activity != nil && s.activity.debug.Load() {
		log.Printf("relay doh client=%s name=%s type=%s rcode=%d ms=%d", p.Client, question.Name.String(), question.Type.String(), answer[3]&0x0f, time.Since(started).Milliseconds())
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(answer)
}

// dnsExchange sends one message to the DNS server over UDP, and again over TCP
// when the answer came truncated.
func dnsExchange(query []byte, at netip.AddrPort) ([]byte, error) {
	server := at.String()
	conn, err := net.DialTimeout("udp", server, dohTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(dohTimeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	answer := make([]byte, 65535)
	n, err := conn.Read(answer)
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, errDNSFailed
	}
	if answer[2]&0x02 == 0 {
		return answer[:n], nil
	}
	tcp, err := net.DialTimeout("tcp", server, dohTimeout)
	if err != nil {
		return nil, err
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(dohTimeout))
	if _, err := tcp.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(tcp, answer[:2]); err != nil {
		return nil, err
	}
	n = int(binary.BigEndian.Uint16(answer))
	if n < 12 {
		return nil, errDNSFailed
	}
	_, err = io.ReadFull(tcp, answer[:n])
	return answer[:n], err
}
