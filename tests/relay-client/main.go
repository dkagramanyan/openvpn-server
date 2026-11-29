// relay-client: a test client for the Apple relay (HTTP/2 and HTTP/3 CONNECT and
// CONNECT-UDP), with the servers its tests need. Used by tests/relay-stack.py
// (device certificates on each transport) and tests/relay-speed/run.sh.
//
//	relay-client connect -proxy URL -via h2|h3 -target host:port [-cert F -key F] [-get]
//	relay-client bench   -proxy URL -via h2|h3 -target host:port [-udp] [-seconds N]
//	relay-client serve   -tcp :9000 -udp :9001
//	relay-client policy  -listen 127.0.0.1:8447 -url https://relay:8443
//	relay-client target  -tcp-ports 443,80 -udp-ports 443 [-udp-silent 443] [-records name=ip,...]
//	relay-client probe   -via direct|h2|h3 -cases FILE [-proxy URL -dial ADDR] [-dns ADDR]
//
// connect prints the CONNECT status (and, with -get, the start of an HTTP/1.0
// answer through the tunnel); bench prints one JSON line per run. target and
// probe are tests/parity's (parity.go).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

const udpPath = "/.well-known/masque/udp/{target_host}/{target_port}/"

type options struct {
	proxy, via, dial, target, token, ca, cert, key, serverName string
	udp, get                                                   bool
	seconds                                                    float64
}

func seconds(s float64) time.Duration { return time.Duration(s * float64(time.Second)) }

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: relay-client connect|bench|serve|policy [flags]")
	}
	mode := os.Args[1]
	flags := flag.NewFlagSet(mode, flag.ExitOnError)
	var o options
	var tcpBind, udpBind, listen, origin string
	var timeout float64
	flags.StringVar(&o.proxy, "proxy", "", "relay origin, https://host:port")
	flags.StringVar(&o.via, "via", "h2", "h2 or h3 (probe: also direct)")
	flags.StringVar(&o.dial, "dial", "", "address to connect to instead of the origin's (a gateway)")
	flags.StringVar(&o.target, "target", "", "destination host:port")
	flags.StringVar(&o.token, "token", os.Getenv("RELAY_TOKEN"), "Authorization header value (or RELAY_TOKEN)")
	flags.StringVar(&o.ca, "ca", "", "PEM CA for the relay's certificate (default: no verification)")
	flags.StringVar(&o.serverName, "servername", "", "TLS server name (default: the origin's host)")
	flags.StringVar(&o.cert, "cert", "", "client certificate PEM")
	flags.StringVar(&o.key, "key", "", "client key PEM")
	flags.BoolVar(&o.udp, "udp", false, "CONNECT-UDP")
	flags.BoolVar(&o.get, "get", false, "connect: send GET / through the tunnel and print the answer's start")
	flags.Float64Var(&o.seconds, "seconds", 5, "bench: seconds of transfer")
	flags.StringVar(&tcpBind, "tcp", ":9000", "serve: TCP address")
	flags.StringVar(&udpBind, "udp-listen", ":9001", "serve: UDP address")
	flags.StringVar(&listen, "listen", "127.0.0.1:8447", "policy: address")
	flags.StringVar(&origin, "url", "", "policy: the relay origin in the policy")
	var tcpPorts, tlsPorts, udpPorts, silentPorts, quicPorts, bannerPorts, records, cases, dns string
	flags.StringVar(&tcpPorts, "tcp-ports", "", "target: TCP ports")
	flags.StringVar(&tlsPorts, "tls-ports", "", "target: TLS ports")
	flags.StringVar(&udpPorts, "udp-ports", "", "target: UDP echo ports")
	flags.StringVar(&silentPorts, "udp-silent", "", "target: UDP ports that never answer")
	flags.StringVar(&quicPorts, "quic-ports", "", "target: QUIC ports (the server tells its address)")
	flags.StringVar(&bannerPorts, "banner-ports", "", "target: TCP ports where the server speaks first, then echoes")
	flags.StringVar(&records, "records", "", "target: DNS records name=address,... (served on port 53)")
	flags.StringVar(&cases, "cases", "", "probe: JSON file of cases")
	flags.StringVar(&dns, "dns", "", "probe -via direct: DNS server address:port")
	flags.Float64Var(&timeout, "timeout", 6, "probe: seconds to wait for each step")
	var webPorts, site string
	var visitCount, pageBytes int
	var idle, limit float64
	flags.StringVar(&webPorts, "web-ports", "", "target: HTTPS ports of the web site (web.go)")
	flags.StringVar(&site, "site", "", "visit: the web site's host:port")
	flags.IntVar(&visitCount, "visits", 2, "visit: how many, on the same path")
	flags.IntVar(&pageBytes, "page", 2<<20, "visit: bytes of the page, and of the upload")
	flags.Float64Var(&idle, "idle", 0, "visit: seconds without traffic between the visits")
	flags.Float64Var(&limit, "limit", 40, "visit: seconds until a visit has failed")
	flags.Parse(os.Args[2:])
	switch mode {
	case "connect":
		flow, status, err := open(context.Background(), o)
		fmt.Println(status)
		if err != nil {
			log.Fatal(err)
		}
		defer flow.Close()
		if o.get && status == 200 {
			fmt.Fprintf(flow, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", o.target)
			answer, _ := io.ReadAll(io.LimitReader(flow, 65536))
			fmt.Println(string(answer))
		}
	case "bench":
		result, err := bench(o)
		if err != nil {
			log.Fatal(err)
		}
		json.NewEncoder(os.Stdout).Encode(result)
	case "serve":
		serve(tcpBind, udpBind)
	case "policy":
		stubPolicy(listen, origin)
	case "target":
		webTarget(webPorts)
		target(tcpPorts, tlsPorts, udpPorts, silentPorts, quicPorts, bannerPorts, records)
	case "visit":
		visits(o, dns, site, visitCount, pageBytes, seconds(idle), seconds(timeout), seconds(limit))
	case "probe":
		probe(o, cases, dns, time.Duration(timeout*float64(time.Second)))
	default:
		log.Fatalf("unknown mode %q", mode)
	}
}

func (o options) tlsConfig(protocol string) (*tls.Config, error) {
	u, err := url.Parse(o.proxy)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{NextProtos: []string{protocol}, ServerName: u.Hostname(), InsecureSkipVerify: o.ca == ""}
	if o.serverName != "" {
		config.ServerName = o.serverName
	}
	if o.ca != "" {
		pem, err := os.ReadFile(o.ca)
		if err != nil {
			return nil, err
		}
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AppendCertsFromPEM(pem)
	}
	if o.cert != "" {
		pair, err := tls.LoadX509KeyPair(o.cert, o.key)
		if err != nil {
			return nil, err
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return config, nil
}

func (o options) address() string {
	if o.dial != "" {
		return o.dial
	}
	u, _ := url.Parse(o.proxy)
	return u.Host
}

// flow is an open tunnel: a byte stream (TCP), or datagrams written and read
// one per call (UDP).
type flow interface {
	io.ReadWriteCloser
}

// open makes a new connection to the relay and one CONNECT (or CONNECT-UDP) on it.
func open(ctx context.Context, o options) (flow, int, error) {
	if o.via == "h3" {
		config, err := o.tlsConfig(http3.NextProtoH3)
		if err != nil {
			return nil, 0, err
		}
		qc, err := quic.DialAddr(ctx, o.address(), config, &quic.Config{EnableDatagrams: true, KeepAlivePeriod: 10 * time.Second,
			InitialStreamReceiveWindow: 1 << 20, MaxStreamReceiveWindow: 8 << 20, InitialConnectionReceiveWindow: 2 << 20, MaxConnectionReceiveWindow: 32 << 20})
		if err != nil {
			return nil, 0, err
		}
		if o.udp {
			mc, err := (&masque.Transport{}).NewClientConn(qc)
			if err != nil {
				qc.CloseWithError(0, "")
				return nil, 0, err
			}
			request, err := masque.NewRequest(ctx, uritemplate.MustNew(o.proxy+udpPath), o.target)
			if err != nil {
				qc.CloseWithError(0, "")
				return nil, 0, err
			}
			request.Header().Set("Authorization", o.token)
			conn, response, err := mc.Dial(request)
			status := 0
			if response != nil {
				status = response.StatusCode
			}
			if err != nil {
				qc.CloseWithError(0, "")
				return nil, status, err
			}
			return &h3Datagrams{conn: conn, qc: qc}, status, nil
		}
		cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(qc)
		stream, err := cc.OpenRequestStream(ctx)
		if err != nil {
			qc.CloseWithError(0, "")
			return nil, 0, err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, o.proxy, nil)
		req.Host = o.target
		req.Header.Set("Authorization", o.token)
		if err := stream.SendRequestHeader(req); err != nil {
			qc.CloseWithError(0, "")
			return nil, 0, err
		}
		resp, err := stream.ReadResponse()
		if err != nil || resp.StatusCode != 200 {
			qc.CloseWithError(0, "")
			if err == nil {
				return nil, resp.StatusCode, fmt.Errorf("CONNECT: %s", resp.Status)
			}
			return nil, 0, err
		}
		return &h3Stream{stream: stream, qc: qc}, 200, nil
	}
	config, err := o.tlsConfig("h2")
	if err != nil {
		return nil, 0, err
	}
	tr := &http2.Transport{TLSClientConfig: config, DialTLSContext: func(ctx context.Context, network, _ string, c *tls.Config) (net.Conn, error) {
		return (&tls.Dialer{Config: c}).DialContext(ctx, network, o.address())
	}}
	target := o.proxy
	if o.udp {
		host, port, _ := net.SplitHostPort(o.target)
		target += "/.well-known/masque/udp/" + host + "/" + port + "/"
	}
	input, output := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, target, input)
	req.Header.Set("Authorization", o.token)
	if o.udp {
		req.Header.Set(":protocol", "connect-udp")
		req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	} else {
		req.Host = o.target
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		output.Close()
		return nil, 0, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		output.Close()
		tr.CloseIdleConnections()
		return nil, resp.StatusCode, fmt.Errorf("CONNECT: %s", resp.Status)
	}
	h2 := &h2Stream{body: resp.Body, upload: output, tr: tr}
	if o.udp {
		return &h2Datagrams{h2Stream: h2, writer: quicvarint.NewWriter(output), parser: http3.NewCapsuleParser(resp.Body)}, 200, nil
	}
	return h2, 200, nil
}

type h2Stream struct {
	body   io.ReadCloser
	upload *io.PipeWriter
	tr     *http2.Transport
}

func (s *h2Stream) Read(b []byte) (int, error)  { return s.body.Read(b) }
func (s *h2Stream) Write(b []byte) (int, error) { return s.upload.Write(b) }
func (s *h2Stream) Close() error {
	s.upload.Close()
	s.body.Close()
	s.tr.CloseIdleConnections()
	return nil
}

type h2Datagrams struct {
	*h2Stream
	writer quicvarint.Writer
	parser *http3.CapsuleParser
	mu     sync.Mutex
}

func (d *h2Datagrams) Write(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(b), http3.WriteCapsule(d.writer, 0, append([]byte{0}, b...))
}

func (d *h2Datagrams) Read(b []byte) (int, error) {
	for {
		kind, capsule, err := d.parser.Next()
		if err != nil {
			return 0, err
		}
		data, err := io.ReadAll(capsule)
		if err != nil {
			return 0, err
		}
		if kind == 0 && len(data) > 0 && data[0] == 0 {
			return copy(b, data[1:]), nil
		}
	}
}

type h3Stream struct {
	stream *http3.RequestStream
	qc     *quic.Conn
}

func (s *h3Stream) Read(b []byte) (int, error)  { return s.stream.Read(b) }
func (s *h3Stream) Write(b []byte) (int, error) { return s.stream.Write(b) }
func (s *h3Stream) Close() error {
	s.stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	s.stream.Close()
	return s.qc.CloseWithError(0, "")
}

type h3Datagrams struct {
	conn *masque.Conn
	qc   *quic.Conn
}

func (d *h3Datagrams) Read(b []byte) (int, error)  { n, _, err := d.conn.ReadFrom(b); return n, err }
func (d *h3Datagrams) Write(b []byte) (int, error) { return d.conn.WriteTo(b, d.conn.RemoteAddr()) }
func (d *h3Datagrams) Close() error {
	d.conn.Close()
	return d.qc.CloseWithError(0, "")
}

type result struct {
	Via        string  `json:"via"`
	Protocol   string  `json:"protocol"`
	FirstByte  float64 `json:"first_byte_ms"` // new connection, TLS, CONNECT, first byte from the destination
	Mbps       float64 `json:"mbps"`          // TCP: download; UDP: echoed payload
	Bytes      int64   `json:"bytes"`
	Datagrams  int64   `json:"datagrams,omitempty"`
	Lost       int64   `json:"lost,omitempty"`
	DurationMS float64 `json:"duration_ms"`
}

// bench: TCP downloads from serve's TCP port for -seconds; UDP keeps 256
// datagrams of 1200 bytes in flight to serve's echo port and counts the echoes.
func bench(o options) (result, error) {
	r := result{Via: o.via, Protocol: "tcp"}
	if o.udp {
		r.Protocol = "udp"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(o.seconds*float64(time.Second))+30*time.Second)
	defer cancel()
	started := time.Now()
	f, status, err := open(ctx, o)
	if err != nil {
		return r, fmt.Errorf("status %d: %w", status, err)
	}
	defer f.Close()
	window := time.Duration(o.seconds * float64(time.Second))
	if !o.udp {
		request := make([]byte, 8)
		binary.BigEndian.PutUint64(request, 1<<40)
		if _, err := f.Write(request); err != nil {
			return r, err
		}
		buffer := make([]byte, 256<<10)
		n, err := f.Read(buffer)
		if err != nil {
			return r, err
		}
		first := time.Now()
		r.FirstByte = float64(first.Sub(started).Microseconds()) / 1000
		total := int64(n)
		for time.Since(first) < window {
			n, err := f.Read(buffer)
			total += int64(n)
			if err != nil {
				break
			}
		}
		r.DurationMS = float64(time.Since(first).Microseconds()) / 1000
		r.Bytes, r.Mbps = total, float64(total)*8/time.Since(first).Seconds()/1e6
		return r, nil
	}
	const size, inFlight = 1200, 256
	var mu sync.Mutex
	sent := map[uint64]time.Time{}
	space := make(chan struct{}, inFlight)
	for range inFlight {
		space <- struct{}{}
	}
	var received, lost int64
	firstEcho := make(chan time.Time, 1)
	done := make(chan struct{})
	go func() { // echoes
		b := make([]byte, 2048)
		for {
			n, err := f.Read(b)
			if err != nil {
				return
			}
			if n < 8 {
				continue
			}
			seq := binary.BigEndian.Uint64(b)
			mu.Lock()
			_, ok := sent[seq]
			delete(sent, seq)
			if ok {
				received++
			}
			mu.Unlock()
			if ok {
				select {
				case firstEcho <- time.Now():
				default:
				}
				space <- struct{}{}
			}
		}
	}()
	go func() { // a datagram not echoed within half a second is lost: its place is reused
		ticker := time.NewTicker(50 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
			}
			mu.Lock()
			for seq, at := range sent {
				if time.Since(at) > 500*time.Millisecond {
					delete(sent, seq)
					lost++
					space <- struct{}{}
				}
			}
			mu.Unlock()
		}
	}()
	payload := make([]byte, size)
	var seq uint64
	var first time.Time
	deadline := time.After(window + 30*time.Second)
	echoed := firstEcho
	for first.IsZero() || time.Since(first) < window {
		select {
		case <-space:
		case at := <-echoed:
			first, echoed = at, nil
			r.FirstByte = float64(first.Sub(started).Microseconds()) / 1000
			continue
		case <-deadline:
			return r, errors.New("no echo")
		}
		seq++
		binary.BigEndian.PutUint64(payload, seq)
		mu.Lock()
		sent[seq] = time.Now()
		mu.Unlock()
		if _, err := f.Write(payload); err != nil {
			return r, err
		}
	}
	close(done)
	elapsed := time.Since(first)
	mu.Lock()
	r.Datagrams, r.Lost = received, lost
	mu.Unlock()
	r.DurationMS = float64(elapsed.Microseconds()) / 1000
	r.Bytes = r.Datagrams * size
	r.Mbps = float64(r.Bytes) * 8 / elapsed.Seconds() / 1e6
	return r, nil
}

// serve: TCP sends as many bytes as the first 8 (big-endian) ask for; UDP echoes.
func serve(tcpBind, udpBind string) {
	tcp, err := net.Listen("tcp", tcpBind)
	if err != nil {
		log.Fatal(err)
	}
	udp, err := net.ListenPacket("udp", udpBind)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		b := make([]byte, 65536)
		for {
			n, peer, err := udp.ReadFrom(b)
			if err != nil {
				log.Fatal(err)
			}
			udp.WriteTo(b[:n], peer)
		}
	}()
	chunk := make([]byte, 64<<10)
	for {
		c, err := tcp.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			request := make([]byte, 8)
			if _, err := io.ReadFull(c, request); err != nil {
				return
			}
			for left := binary.BigEndian.Uint64(request); left > 0; {
				n := min(left, uint64(len(chunk)))
				if _, err := c.Write(chunk[:n]); err != nil {
					return
				}
				left -= n
			}
		}()
	}
}

// stubPolicy allows every Bearer credential everywhere (speed tests only).
func stubPolicy(listen, origin string) {
	log.Fatal(http.ListenAndServe(listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.Write([]byte(`{"ok":true}`))
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(403)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"client": "bench", "credential_id": "bench", "url": origin,
			"allowed_cidrs": []string{"0.0.0.0/0", "::/0"}})
	})))
}
