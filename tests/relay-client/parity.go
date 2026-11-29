// The two halves of tests/parity: "target" is what the clients try to reach,
// "probe" runs one list of cases over one access path (direct = the sockets of
// an OpenVPN client, h2 / h3 = the relay) and prints one JSON line per case.
// The same code measures every path, so outcomes and times compare.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

// ---- target ------------------------------------------------------------------

// target serves, on every port of the lists: TCP "echo\n" (bytes back until the
// client's end of stream) and "xfer UP DOWN\n" (reads UP bytes, then sends DOWN),
// or a TLS handshake when the client starts one; TLS handshakes (a throwaway
// certificate) - after a handshake the server sends the address it was reached
// at, so a client knows which route it took; TCP where the server speaks first
// ("220 ADDRESS\r\n", then an echo); QUIC handshakes (the server sends its
// address on a stream); a UDP echo; UDP ports that never answer (silent, like
// a proxy that takes TCP only); and a DNS server for records "name=address,..."
// over UDP and TCP. UDP sockets are bound per local address, so an answer
// leaves from the address that was asked.
// clientInitialPacket is the size of the client's own first QUIC packets: 0 is
// quic-go's 1280, which carries a 1200-byte UDP payload at once (the probe
// cases); visits use 1200, QUIC's minimum, so that what fails on a small path
// is the relay's side.
var clientInitialPacket uint16

func target(tcpPorts, tlsPorts, udpPorts, silentPorts, quicPorts, bannerPorts, records string) {
	for _, port := range strings.Fields(strings.ReplaceAll(tlsPorts, ",", " ")) {
		listener, err := tls.Listen("tcp", ":"+port, &tls.Config{Certificates: []tls.Certificate{selfSigned()}})
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				c, err := listener.Accept()
				if err != nil {
					log.Fatal(err)
				}
				go func() { identify(c.(*tls.Conn)); c.Close() }()
			}
		}()
	}
	listen := func(ports string, serve func(net.Conn)) {
		for _, port := range strings.Fields(strings.ReplaceAll(ports, ",", " ")) {
			listener, err := net.Listen("tcp", ":"+port)
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				for {
					c, err := listener.Accept()
					if err != nil {
						log.Fatal(err)
					}
					go serve(c)
				}
			}()
		}
	}
	listen(tcpPorts, serveTarget)
	listen(bannerPorts, func(c net.Conn) {
		defer c.Close()
		fmt.Fprintf(c, "220 %s\r\n", localHost(c.LocalAddr()))
		io.Copy(c, c)
	})
	var locals []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
			locals = append(locals, n.IP.String())
		}
	}
	each := func(ports string, answer func(request []byte) []byte) {
		for _, port := range strings.Fields(strings.ReplaceAll(ports, ",", " ")) {
			for _, local := range locals {
				socket, err := net.ListenPacket("udp", net.JoinHostPort(local, port))
				if err != nil {
					log.Fatal(err)
				}
				go func() {
					b := make([]byte, 65536)
					for {
						n, peer, err := socket.ReadFrom(b)
						if err != nil {
							log.Fatal(err)
						}
						if reply := answer(b[:n]); reply != nil {
							socket.WriteTo(reply, peer)
						}
					}
				}()
			}
		}
	}
	each(udpPorts, func(b []byte) []byte { return b })
	each(silentPorts, func([]byte) []byte { return nil })
	for _, port := range strings.Fields(strings.ReplaceAll(quicPorts, ",", " ")) {
		for _, local := range locals {
			listener, err := quic.ListenAddr(net.JoinHostPort(local, port), &tls.Config{Certificates: []tls.Certificate{selfSigned()}, NextProtos: []string{"h3"}},
				&quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
			if err != nil {
				log.Fatal(err)
			}
			go func() {
				for {
					c, err := listener.Accept(context.Background())
					if err != nil {
						log.Fatal(err)
					}
					go func() {
						if s, err := c.OpenUniStream(); err == nil {
							io.WriteString(s, localHost(c.LocalAddr())+"\n")
							s.Close()
						}
						time.Sleep(5 * time.Second)
						c.CloseWithError(0, "")
					}()
				}
			}()
		}
	}
	if records != "" {
		zone := map[string][]net.IP{}
		for _, record := range strings.Split(records, ",") {
			name, address, _ := strings.Cut(record, "=")
			zone[name+"."] = append(zone[name+"."], net.ParseIP(address))
		}
		each("53", func(b []byte) []byte { return answerDNS(zone, b) })
		listen("53", func(c net.Conn) { // DNS over TCP: messages with a 2-byte length
			defer c.Close()
			for {
				var size [2]byte
				if _, err := io.ReadFull(c, size[:]); err != nil {
					return
				}
				query := make([]byte, int(size[0])<<8|int(size[1]))
				if _, err := io.ReadFull(c, query); err != nil {
					return
				}
				answer := answerDNS(zone, query)
				c.Write(append([]byte{byte(len(answer) >> 8), byte(len(answer))}, answer...))
			}
		})
	}
	select {}
}

func localHost(a net.Addr) string {
	host, _, _ := net.SplitHostPort(a.String())
	return host
}

// identify completes a TLS handshake and sends the address the client reached.
func identify(c *tls.Conn) {
	if c.Handshake() == nil {
		io.WriteString(c, localHost(c.LocalAddr())+"\n")
	}
}

// peekedConn reads through the buffer that looked at the first byte.
type peekedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c peekedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

func selfSigned() tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serveTarget(c net.Conn) {
	defer c.Close()
	reader := bufio.NewReader(c)
	if first, err := reader.Peek(1); err == nil && first[0] == 22 { // a TLS handshake record
		identify(tls.Server(peekedConn{c, reader}, &tls.Config{Certificates: []tls.Certificate{selfSigned()}}))
		return
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	var up, down int64
	if line == "echo\n" {
		io.Copy(c, reader)
	} else if n, _ := fmt.Sscanf(line, "xfer %d %d\n", &up, &down); n == 2 {
		if _, err := io.CopyN(io.Discard, reader, up); err == nil {
			io.CopyN(c, zeroes{}, down)
		}
	}
}

type zeroes struct{}

func (zeroes) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// answerDNS: A and AAAA from the zone; a name outside it does not exist.
func answerDNS(zone map[string][]net.IP, request []byte) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(request)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(question.Name.String())
	header.Response, header.Authoritative, header.RecursionAvailable = true, true, true
	ips, known := zone[name]
	if !known {
		header.RCode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, header)
	builder.StartQuestions()
	builder.Question(question)
	builder.StartAnswers()
	resource := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 5}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil && question.Type == dnsmessage.TypeA {
			builder.AResource(resource, dnsmessage.AResource{A: [4]byte(v4)})
		} else if v4 == nil && question.Type == dnsmessage.TypeAAAA {
			builder.AAAAResource(resource, dnsmessage.AAAAResource{AAAA: [16]byte(ip.To16())})
		}
	}
	reply, err := builder.Finish()
	if err != nil {
		return nil
	}
	return reply
}

// ---- probe -------------------------------------------------------------------

type probeCase struct {
	Name    string  `json:"name"`
	Kind    string  `json:"kind"`    // connect, tcp, tls, banner, app, dns, halfclose, udp, idle, bulk, many
	Target  string  `json:"target"`  // host:port
	SNI     string  `json:"sni"`     // tls: the server name
	Direct  string  `json:"direct"`  // what an app dials on a device without IPv6 (the OpenVPN path), if not the target
	Size    int     `json:"size"`    // udp: payload bytes; bulk: bytes each way
	Seconds float64 `json:"seconds"` // idle: the pause
	Count   int     `json:"count"`   // many: parallel flows
	Via     string  `json:"via"`     // tls, app: the address the server must report (the route taken)
	Query   string  `json:"query"`   // dns: the name asked
	Want    string  `json:"want"`    // dns: the answer expected
	TCP     bool    `json:"tcp"`     // dns: over TCP
}

type probeResult struct {
	Case    string `json:"case"`
	Outcome string `json:"outcome"` // ok, denied, refused, unreachable, dns, timeout, error
	MS      int64  `json:"ms"`
	Detail  string `json:"detail,omitempty"`
}

// refusal is the relay's answer to a CONNECT it did not carry out.
type refusal struct {
	status int
	proxy  string // Proxy-Status error token
}

func (r *refusal) Error() string { return fmt.Sprintf("%d %s", r.status, r.proxy) }

func refused(response *http.Response) error {
	_, token, _ := strings.Cut(response.Header.Get("Proxy-Status"), "error=")
	return &refusal{response.StatusCode, token}
}

var errTimeout = errors.New("no answer in time")

func classify(err error) (string, string) {
	if err == nil {
		return "ok", ""
	}
	var r *refusal
	var dns *net.DNSError
	var ne net.Error
	switch {
	case errors.As(err, &r):
		outcome := "error"
		switch {
		case r.status == 403:
			outcome = "denied"
		case r.proxy == "destination_ip_unroutable":
			outcome = "unreachable"
		case r.proxy == "dns_error":
			outcome = "dns"
		case r.proxy == "connection_refused":
			outcome = "refused"
		case r.proxy == "connection_timeout":
			outcome = "timeout"
		}
		return outcome, r.Error()
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused", ""
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EACCES):
		return "unreachable", ""
	case errors.As(err, &dns) && dns.IsNotFound:
		return "dns", ""
	case errors.Is(err, errTimeout), errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout", ""
	}
	return "error", err.Error()
}

type stream interface {
	io.ReadWriteCloser
	CloseWrite() error
}

// session is one access path. A relay session keeps one connection for all of
// its flows, as a phone does.
type session interface {
	tcp(target string, timeout time.Duration) (stream, error)
	udp(target string, timeout time.Duration) (flow, error)
}

// within runs a blocking step and gives up (through stop) after the timeout.
func within(timeout time.Duration, stop func(), step func() error) error {
	timer := time.AfterFunc(timeout, stop)
	err := step()
	if !timer.Stop() {
		return errTimeout
	}
	return err
}

type directSession struct{ resolver *net.Resolver }

func (d directSession) dial(network, target string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return (&net.Dialer{Resolver: d.resolver}).DialContext(ctx, network, target)
}

func (d directSession) tcp(target string, timeout time.Duration) (stream, error) {
	c, err := d.dial("tcp", target, timeout)
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

func (d directSession) udp(target string, timeout time.Duration) (flow, error) {
	return d.dial("udp", target, timeout)
}

type h2Session struct {
	o  options
	tr *http2.Transport
}

type h2Flow struct {
	body   io.ReadCloser
	upload *io.PipeWriter
	cancel context.CancelFunc
}

func (s *h2Flow) Read(b []byte) (int, error)  { return s.body.Read(b) }
func (s *h2Flow) Write(b []byte) (int, error) { return s.upload.Write(b) }
func (s *h2Flow) CloseWrite() error           { return s.upload.Close() }
func (s *h2Flow) Close() error {
	s.upload.Close()
	s.cancel()
	return s.body.Close()
}

func (s *h2Session) connect(target string, udp bool, timeout time.Duration) (*h2Flow, error) {
	address := s.o.proxy
	if udp {
		host, port, _ := net.SplitHostPort(target)
		address += "/.well-known/masque/udp/" + strings.ReplaceAll(host, ":", "%3A") + "/" + port + "/"
	}
	ctx, cancel := context.WithCancel(context.Background())
	input, output := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, address, input)
	req.Header.Set("Authorization", s.o.token)
	if udp {
		req.Header.Set(":protocol", "connect-udp")
		req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	} else {
		req.Host = target
	}
	var resp *http.Response
	err := within(timeout, cancel, func() (err error) { resp, err = s.tr.RoundTrip(req); return })
	if err == nil && resp.StatusCode != 200 {
		resp.Body.Close()
		err = refused(resp)
	}
	if err != nil {
		output.Close()
		cancel()
		return nil, err
	}
	return &h2Flow{resp.Body, output, cancel}, nil
}

func (s *h2Session) tcp(target string, timeout time.Duration) (stream, error) {
	f, err := s.connect(target, false, timeout)
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (s *h2Session) udp(target string, timeout time.Duration) (flow, error) {
	f, err := s.connect(target, true, timeout)
	if err != nil {
		return nil, err
	}
	return &h2Datagrams{h2Stream: &h2Stream{body: f, upload: f.upload, tr: &http2.Transport{}},
		writer: quicvarint.NewWriter(f.upload), parser: http3.NewCapsuleParser(f.body)}, nil
}

// h3Session: one QUIC connection for the TCP flows and one for the UDP flows
// (masque-go wants a connection of its own).
type h3Session struct {
	o      options
	mu     sync.Mutex
	tcpQC  *quic.Conn
	tcpCC  *http3.ClientConn
	udpQC  *quic.Conn
	masque *masque.ClientConn
}

func (s *h3Session) dial(timeout time.Duration) (*quic.Conn, error) {
	config, err := s.o.tlsConfig(http3.NextProtoH3)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return quic.DialAddr(ctx, s.o.address(), config, &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second, InitialPacketSize: clientInitialPacket,
		InitialStreamReceiveWindow: 1 << 20, MaxStreamReceiveWindow: 8 << 20, InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 32 << 20})
}

type h3Flow struct{ *http3.RequestStream }

func (s h3Flow) CloseWrite() error { return s.RequestStream.Close() }
func (s h3Flow) Close() error {
	s.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	return s.RequestStream.Close()
}

func (s *h3Session) tcp(target string, timeout time.Duration) (stream, error) {
	s.mu.Lock()
	if s.tcpQC == nil {
		qc, err := s.dial(timeout)
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		s.tcpQC, s.tcpCC = qc, (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
	}
	cc := s.tcpCC
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	rs, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequest(http.MethodConnect, s.o.proxy, nil)
	req.Host = target
	req.Header.Set("Authorization", s.o.token)
	var resp *http.Response
	stop := func() {
		rs.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		rs.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}
	err = within(timeout, stop, func() (err error) {
		if err = rs.SendRequestHeader(req); err == nil {
			resp, err = rs.ReadResponse()
		}
		return
	})
	if err == nil && resp.StatusCode != 200 {
		err = refused(resp)
	}
	if err != nil {
		stop()
		return nil, err
	}
	return h3Flow{rs}, nil
}

type masqueFlow struct{ *masque.Conn }

func (d masqueFlow) Read(b []byte) (int, error)  { n, _, err := d.ReadFrom(b); return n, err }
func (d masqueFlow) Write(b []byte) (int, error) { return d.WriteTo(b, d.RemoteAddr()) }

func (s *h3Session) udp(target string, timeout time.Duration) (flow, error) {
	s.mu.Lock()
	if s.udpQC == nil {
		qc, err := s.dial(timeout)
		if err == nil {
			s.masque, err = (&masque.Transport{}).NewClientConn(qc)
		}
		if err != nil {
			s.mu.Unlock()
			return nil, err
		}
		s.udpQC = qc
	}
	mc := s.masque
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	request, err := masque.NewRequest(ctx, uritemplate.MustNew(s.o.proxy+udpPath), target)
	if err != nil {
		cancel()
		return nil, err
	}
	request.Header().Set("Authorization", s.o.token)
	conn, response, err := mc.Dial(request)
	cancel() // the flow outlives the request's context
	if response != nil && response.StatusCode != 200 {
		return nil, refused(response)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, errTimeout
		}
		return nil, err
	}
	return masqueFlow{conn}, nil
}

// echo sends one message on an open "echo" flow and waits for it to come back.
func echo(f io.ReadWriter, size int) error {
	message := make([]byte, size)
	rand.Read(message)
	if _, err := f.Write(message); err != nil {
		return err
	}
	answer := make([]byte, size)
	if _, err := io.ReadFull(f, answer); err != nil {
		return err
	}
	if !bytes.Equal(message, answer) {
		return errors.New("the echo differs")
	}
	return nil
}

func openEcho(s session, target string, timeout time.Duration) (stream, error) {
	f, err := s.tcp(target, timeout)
	if err != nil {
		return nil, err
	}
	err = within(timeout, func() { f.Close() }, func() error {
		if _, err := io.WriteString(f, "echo\n"); err != nil {
			return err
		}
		return echo(f, 64)
	})
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// streamConn lets crypto/tls run over a flow.
type streamConn struct {
	net.Conn
	stream
}

func (c streamConn) Read(b []byte) (int, error)       { return c.stream.Read(b) }
func (c streamConn) Write(b []byte) (int, error)      { return c.stream.Write(b) }
func (c streamConn) Close() error                     { return c.stream.Close() }
func (c streamConn) SetDeadline(time.Time) error      { return nil }
func (c streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c streamConn) SetWriteDeadline(time.Time) error { return nil }

func runCase(s session, c probeCase, timeout time.Duration) (string, error) {
	if _, direct := s.(directSession); direct && c.Direct != "" {
		c.Target = c.Direct
	}
	switch c.Kind {
	case "connect":
		f, err := s.tcp(c.Target, timeout)
		if err == nil {
			f.Close()
		}
		return "", err
	case "tcp":
		f, err := openEcho(s, c.Target, timeout)
		if err == nil {
			f.Close()
		}
		return "", err
	case "tls": // a TLS handshake: the relay may have to find the destination in it
		if c.Via != "" {
			via, err := tlsVia(s, c, timeout)
			if err == nil && via != c.Via {
				err = fmt.Errorf("reached %s, not %s", via, c.Via)
			}
			return "reached " + via, err
		}
		f, err := s.tcp(c.Target, timeout)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return "", within(timeout, func() { f.Close() }, func() error {
			return tls.Client(streamConn{stream: f}, &tls.Config{ServerName: c.SNI, InsecureSkipVerify: true}).Handshake()
		})
	case "banner": // the server speaks first; the client sends nothing until then
		f, err := s.tcp(c.Target, timeout)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return "", within(timeout, func() { f.Close() }, func() error {
			line, err := bufio.NewReader(f).ReadString('\n')
			if err == nil && !strings.HasPrefix(line, "220 ") {
				err = fmt.Errorf("banner %q", line)
			}
			if err == nil {
				err = echo(f, 64)
			}
			return err
		})
	case "app": // as an app with its own QUIC stack: QUIC first, TLS over TCP when QUIC fails
		started := time.Now()
		via, err := quicVia(s, c, timeout)
		detail := fmt.Sprintf("QUIC %s in %d ms", map[bool]string{true: "ok", false: "failed"}[err == nil], time.Since(started).Milliseconds())
		if err != nil {
			via, err = tlsVia(s, c, timeout)
		}
		if err == nil && via != c.Via {
			err = fmt.Errorf("reached %s, not %s", via, c.Via)
		}
		return detail + ", reached " + via, err
	case "dns":
		return dnsAnswer(s, c, timeout)
	case "halfclose": // the answer still arrives after the client has finished sending
		f, err := openEcho(s, c.Target, timeout)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return "", within(timeout, func() { f.Close() }, func() error {
			if _, err := io.WriteString(f, "last words"); err != nil {
				return err
			}
			if err := f.CloseWrite(); err != nil {
				return err
			}
			rest, err := io.ReadAll(f)
			if err == nil && string(rest) != "last words" {
				err = fmt.Errorf("after the half-close %d bytes came back", len(rest))
			}
			return err
		})
	case "idle":
		f, err := openEcho(s, c.Target, timeout)
		if err != nil {
			return "", err
		}
		defer f.Close()
		time.Sleep(time.Duration(c.Seconds * float64(time.Second)))
		started := time.Now()
		err = within(timeout, func() { f.Close() }, func() error { return echo(f, 64) })
		return fmt.Sprintf("echo after %.0f s idle: %d ms", c.Seconds, time.Since(started).Milliseconds()), err
	case "bulk":
		f, err := s.tcp(c.Target, timeout)
		if err != nil {
			return "", err
		}
		defer f.Close()
		started := time.Now()
		err = within(2*time.Minute, func() { f.Close() }, func() error {
			if _, err := fmt.Fprintf(f, "xfer %d %d\n", c.Size, c.Size); err != nil {
				return err
			}
			if _, err := io.CopyN(f, zeroes{}, int64(c.Size)); err != nil {
				return fmt.Errorf("upload: %w", err)
			}
			if n, err := io.Copy(io.Discard, f); err != nil || n != int64(c.Size) {
				return fmt.Errorf("download: %d of %d bytes: %v", n, c.Size, err)
			}
			return nil
		})
		return fmt.Sprintf("%.0f Mbit/s", float64(2*c.Size)*8/time.Since(started).Seconds()/1e6), err
	case "many": // all flows open at the same time on the path's one connection
		flows := make([]stream, c.Count)
		errs := make([]error, c.Count)
		var wg sync.WaitGroup
		for i := range flows {
			wg.Add(1)
			go func() {
				defer wg.Done()
				flows[i], errs[i] = openEcho(s, c.Target, 2*timeout)
			}()
		}
		wg.Wait()
		good := 0
		var first error
		for i, f := range flows {
			if errs[i] == nil {
				if errs[i] = within(timeout, func() { f.Close() }, func() error { return echo(f, 64) }); errs[i] == nil {
					good++
				}
				f.Close()
			}
			if errs[i] != nil && first == nil {
				first = errs[i]
			}
		}
		return fmt.Sprintf("%d of %d flows", good, c.Count), first
	case "udp":
		f, err := s.udp(c.Target, timeout)
		if err != nil {
			return "", err
		}
		defer f.Close()
		message := make([]byte, max(c.Size, 16))
		rand.Read(message)
		answers := make(chan error, 1)
		go func() {
			b := make([]byte, 65536)
			for {
				n, err := f.Read(b)
				if err != nil || bytes.Equal(b[:n], message) {
					answers <- err
					return
				}
			}
		}()
		// A lost datagram is not a verdict: three sends within the wait.
		deadline := time.After(min(timeout, 3*time.Second))
		for _, pause := range []time.Duration{400 * time.Millisecond, 800 * time.Millisecond, time.Hour} {
			if _, err := f.Write(message); err != nil {
				return "", err
			}
			select {
			case err := <-answers:
				return "", err
			case <-deadline:
				return "", errTimeout
			case <-time.After(pause):
			}
		}
	}
	return "", fmt.Errorf("unknown kind %q", c.Kind)
}

// tlsVia makes a TLS connection to the case's target with its server name and
// returns the address the server says it was reached at.
func tlsVia(s session, c probeCase, timeout time.Duration) (string, error) {
	f, err := s.tcp(c.Target, timeout)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var line string
	err = within(timeout, func() { f.Close() }, func() error {
		conn := tls.Client(streamConn{stream: f}, &tls.Config{ServerName: c.SNI, InsecureSkipVerify: true})
		if err := conn.Handshake(); err != nil {
			return err
		}
		line, err = bufio.NewReader(conn).ReadString('\n')
		return err
	})
	return strings.TrimSpace(line), err
}

// flowPacketConn lets a QUIC client run over a UDP flow of any path.
type flowPacketConn struct{ flow }

func (c flowPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.Read(b)
	return n, c.LocalAddr(), err
}
func (c flowPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return c.Write(b) }
func (c flowPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 9}
}
func (c flowPacketConn) SetDeadline(time.Time) error      { return nil }
func (c flowPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c flowPacketConn) SetWriteDeadline(time.Time) error { return nil }

// quicVia makes a QUIC connection as an app would (it gives up after a second
// without an answer) and returns the address the server says it was reached at.
func quicVia(s session, c probeCase, timeout time.Duration) (string, error) {
	f, err := s.udp(c.Target, timeout)
	if err != nil {
		return "", err
	}
	tr := &quic.Transport{Conn: flowPacketConn{f}}
	// The flow first: the transport's Close waits for its read, which only the
	// flow's end returns (a UDP socket without a deadline would block forever).
	defer func() { f.Close(); tr.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := tr.Dial(ctx, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, &tls.Config{ServerName: c.SNI, NextProtos: []string{"h3"}, InsecureSkipVerify: true},
		&quic.Config{HandshakeIdleTimeout: time.Second, InitialPacketSize: 1200, DisablePathMTUDiscovery: true})
	if err != nil {
		return "", err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.AcceptUniStream(ctx)
	if err != nil {
		return "", err
	}
	line, err := bufio.NewReader(stream).ReadString('\n')
	return strings.TrimSpace(line), err
}

// dnsAnswer asks the case's server for the A record of its query.
func dnsAnswer(s session, c probeCase, timeout time.Duration) (string, error) {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x5151, RecursionDesired: true})
	builder.StartQuestions()
	builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(c.Query + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, _ := builder.Finish()
	var f io.ReadWriteCloser
	var err error
	if c.TCP {
		f, err = s.tcp(c.Target, timeout)
		query = append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
	} else {
		f, err = s.udp(c.Target, timeout)
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	answer := make([]byte, 4096)
	var n int
	err = within(min(timeout, 3*time.Second), func() { f.Close() }, func() (err error) {
		if _, err = f.Write(query); err == nil {
			n, err = f.Read(answer)
		}
		return
	})
	if err != nil {
		return "", err
	}
	if c.TCP && n >= 2 {
		answer = answer[2:n]
	} else {
		answer = answer[:n]
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil || header.ID != 0x5151 {
		return "", fmt.Errorf("not an answer to the query: %v", err)
	}
	parser.SkipAllQuestions()
	got := ""
	if resource, err := parser.Answer(); err == nil {
		if a, ok := resource.Body.(*dnsmessage.AResource); ok {
			got = net.IP(a.A[:]).String()
		}
	}
	if got != c.Want {
		return "answer " + got, fmt.Errorf("answer %q, want %q", got, c.Want)
	}
	return "answer " + got, nil
}

// newSession opens one access path: direct (the sockets of an OpenVPN client,
// names from the DNS server the VPN pushes) or the relay over h2 / h3.
func newSession(o options, dns string) session {
	var s session
	switch o.via {
	case "direct":
		resolver := net.DefaultResolver
		if dns != "" { // the DNS server the VPN pushes; the test's client does not install it
			resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, dns)
			}}
		}
		s = directSession{resolver}
	case "h2":
		config, err := o.tlsConfig("h2")
		if err != nil {
			log.Fatal(err)
		}
		s = &h2Session{o, &http2.Transport{TLSClientConfig: config, ReadIdleTimeout: 10 * time.Second,
			DialTLSContext: func(ctx context.Context, network, _ string, c *tls.Config) (net.Conn, error) {
				return (&tls.Dialer{Config: c}).DialContext(ctx, network, o.address())
			}}}
	case "h3":
		s = &h3Session{o: o}
	default:
		log.Fatalf("unknown path %q", o.via)
	}
	return s
}

// probe runs the cases of a JSON file: the quick ones one after another (so each
// time is its own), the long idle flows beside them, then the heavy ones.
func probe(o options, casesPath, dns string, timeout time.Duration) {
	data, err := os.ReadFile(casesPath)
	if err != nil {
		log.Fatal(err)
	}
	var cases []probeCase
	if err := json.Unmarshal(data, &cases); err != nil {
		log.Fatal(err)
	}
	s := newSession(o, dns)
	var output sync.Mutex
	run := func(c probeCase) {
		started := time.Now()
		// A hard deadline for every case: a step that blocks must not stop the run.
		limit := 4*timeout + time.Duration(c.Seconds*float64(time.Second))
		if c.Kind == "bulk" || c.Kind == "many" {
			limit += 2 * time.Minute
		}
		type result struct {
			detail string
			err    error
		}
		finished := make(chan result, 1)
		go func() { detail, err := runCase(s, c, timeout); finished <- result{detail, err} }()
		var detail string
		var err error
		select {
		case r := <-finished:
			detail, err = r.detail, r.err
		case <-time.After(limit):
			detail, err = fmt.Sprintf("the case hung for %s", limit), errTimeout
		}
		outcome, why := classify(err)
		if why != "" {
			detail = strings.TrimSpace(detail + " " + why)
		}
		output.Lock()
		defer output.Unlock()
		json.NewEncoder(os.Stdout).Encode(probeResult{c.Name, outcome, time.Since(started).Milliseconds(), detail})
	}
	var idle sync.WaitGroup
	for _, c := range cases {
		if c.Kind == "idle" {
			idle.Add(1)
			go func() { defer idle.Done(); run(c) }()
		}
	}
	for _, heavy := range []bool{false, true} {
		for _, c := range cases {
			if c.Kind != "idle" && (c.Kind == "bulk" || c.Kind == "many") == heavy {
				run(c)
			}
		}
	}
	idle.Wait()
}
