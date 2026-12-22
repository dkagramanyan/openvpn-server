package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"math/rand/v2"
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
// A profile with DNS settings (the Relay page's phone DNS switch, 2.13.6 to 5.8.1;
// later profiles use synthetic addresses, sni.go) asks here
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
	// A query counts as one of the client's flows while it lasts, and its body
	// must arrive in time: one client must not take every slot.
	identity := p.Client
	if identity == "" {
		identity = credential
	}
	release, ok := s.quota.acquire(identity)
	if !ok {
		w.Header().Set("Retry-After", "1")
		fail(503, "doh_failures", "Client relay capacity reached")
		return
	}
	defer release()
	var query []byte
	if r.Method == http.MethodPost {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(dohTimeout))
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
		log.Printf("relay doh client=%s name=%q type=%s rcode=%d ms=%d", p.Client, question.Name.String(), question.Type.String(), answer[3]&0x0f, time.Since(started).Milliseconds())
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(answer)
}

// A query without an answer is sent again after dnsRetry: one lost packet must
// not fail the lookup.
const dnsRetry = time.Second

// dnsExchange sends one message to the DNS server over UDP, and again over TCP
// when the answer came truncated.
func dnsExchange(query []byte, at netip.AddrPort, timeout time.Duration) ([]byte, error) {
	server, deadline := at.String(), time.Now().Add(timeout)
	conn, err := net.DialTimeout("udp", server, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	answer := make([]byte, 65535)
	n := 0
	for sent := false; !sent || time.Now().Before(deadline); sent = true {
		if _, err = conn.Write(query); err != nil {
			return nil, err
		}
		again := time.Now().Add(dnsRetry)
		if again.After(deadline) {
			again = deadline
		}
		conn.SetReadDeadline(again)
		n, err = conn.Read(answer)
		for err == nil && n >= 12 && !bytes.Equal(answer[:2], query[:2]) { // not the answer to this query
			n, err = conn.Read(answer)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, errDNSFailed
	}
	if answer[2]&0x02 != 0 {
		// Without DNS over TCP on the server, the truncated answer is what there is.
		if whole, err := dnsOverTCP(query, server, deadline); err == nil {
			return whole, nil
		}
	}
	return answer[:n], nil
}

func dnsOverTCP(query []byte, server string, deadline time.Time) ([]byte, error) {
	conn, err := (&net.Dialer{Deadline: deadline}).Dial("tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return nil, err
	}
	length := make([]byte, 2)
	if _, err := io.ReadFull(conn, length); err != nil {
		return nil, err
	}
	answer := make([]byte, binary.BigEndian.Uint16(length))
	if len(answer) < 12 {
		return nil, errDNSFailed
	}
	_, err = io.ReadFull(conn, answer)
	return answer, err
}

// dnsIPv6Wait: how long a known IPv4 address waits for the IPv6 answer. Some
// DNS servers and filters never answer AAAA.
const dnsIPv6Wait = 300 * time.Millisecond

// lookupHost asks one DNS server for a name's addresses, IPv4 first, with the
// same messages as the phone's DNS over HTTPS. Go's resolver would read this
// host's /etc/hosts first and try its search domains, so a phone's DNS and
// the relay could disagree about a name.
func lookupHost(ctx context.Context, server netip.AddrPort, host string) ([]netip.Addr, error) {
	timeout := dohTimeout
	if deadline, ok := ctx.Deadline(); ok {
		timeout = time.Until(deadline)
	}
	type result struct {
		addrs   []netip.Addr
		missing bool // no such name, of any type
		err     error
	}
	ask := func(kind dnsmessage.Type) chan result {
		done := make(chan result, 1)
		go func() {
			addrs, missing, err := lookupType(server, host, kind, timeout)
			done <- result{addrs, missing, err}
		}()
		return done
	}
	four, six := ask(dnsmessage.TypeA), ask(dnsmessage.TypeAAAA)
	v4 := <-four
	notFound := &net.DNSError{Err: "no such host", Name: host, Server: server.String(), IsNotFound: true}
	if v4.missing {
		return nil, notFound
	}
	var late <-chan time.Time
	if len(v4.addrs) > 0 {
		late = time.After(dnsIPv6Wait)
	}
	var v6 result
	select {
	case v6 = <-six:
	case <-late:
	}
	if v4.err != nil && noAnswer(v4.err) {
		return nil, v4.err // IPv6 addresses alone would hide the IPv4 ones: the next server is asked
	}
	if addrs := append(v4.addrs, v6.addrs...); len(addrs) > 0 {
		return addrs, nil
	}
	if v4.err != nil {
		return nil, v4.err
	}
	if v6.err != nil {
		return nil, v6.err
	}
	return nil, notFound
}

// lookupType is one question of lookupHost.
func lookupType(server netip.AddrPort, host string, kind dnsmessage.Type, timeout time.Duration) (addrs []netip.Addr, missing bool, err error) {
	name, err := dnsmessage.NewName(normalHost(host) + ".")
	if err != nil {
		return nil, true, nil
	}
	question := dnsmessage.Question{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	var edns dnsmessage.ResourceHeader // answers up to 1232 bytes over UDP, as Go's resolver asks for
	_ = edns.SetEDNS0(1232, dnsmessage.RCodeSuccess, false)
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true},
		Questions:   []dnsmessage.Question{question},
		Additionals: []dnsmessage.Resource{{Header: edns, Body: &dnsmessage.OPTResource{}}}}).Pack()
	if err != nil {
		return nil, true, nil // not a name DNS can carry
	}
	answer, err := dnsExchange(query, server, timeout)
	if err != nil {
		return nil, false, err
	}
	// An answer, but not a usable one: the next server is asked, and this one is not silent.
	misbehaving := &net.DNSError{Err: "server misbehaving", Name: host, Server: server.String(), IsTemporary: true}
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil || !header.Response {
		return nil, false, misbehaving
	}
	asked, err := parser.Question()
	if err != nil || asked.Type != kind || !strings.EqualFold(asked.Name.String(), name.String()) || parser.SkipAllQuestions() != nil {
		return nil, false, misbehaving
	}
	if header.RCode == dnsmessage.RCodeNameError {
		return nil, true, nil
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return nil, false, misbehaving
	}
	if _, err := parser.AnswerHeader(); err != nil && !header.Authoritative && !header.RecursionAvailable {
		return nil, false, misbehaving // an empty answer from a server that does not look names up
	}
	for {
		record, err := parser.AnswerHeader()
		if err != nil { // the end, or where a truncated answer stops
			return addrs, false, nil
		}
		if record.Type != kind { // an alias on the way to the address
			if parser.SkipAnswer() != nil {
				return addrs, false, nil
			}
			continue
		}
		body, err := parser.UnknownResource()
		if err != nil {
			return addrs, false, nil
		}
		if addr, ok := netip.AddrFromSlice(body.Data); ok {
			addrs = append(addrs, addr)
		}
	}
}
