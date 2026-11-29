// A web site and a browser-like visit to it, for the mobile-path comparison of
// tests/parity (PARITY_MOBILE=1): does a page with its objects load over the
// relay where it loads over OpenVPN, on a path like a phone's.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const webObjects, webConnections = 30, 6

func objectSize(n int) int { return 3000 + 2000*n } // 3 to 61 KB

// webTarget serves, over TLS 1.3 with session tickets, HTTP/2 and HTTP/1.1:
// /page?bytes=N, /o/N (webObjects of them) and POST /upload. Go's crypto/tls
// has no 0-RTT early data over TCP, neither as a server nor as a client, so a
// second visit resumes the session and sends no early data.
func webTarget(ports string) {
	mux := http.NewServeMux()
	send := func(w http.ResponseWriter, size int) {
		w.Header().Set("Content-Length", strconv.Itoa(size))
		io.CopyN(w, zeroes{}, int64(size))
	}
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
		send(w, size)
	})
	mux.HandleFunc("/o/", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/o/"))
		send(w, objectSize(n))
	})
	mux.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintln(w, n)
	})
	for _, port := range strings.Fields(strings.ReplaceAll(ports, ",", " ")) {
		listener, err := tls.Listen("tcp", ":"+port, &tls.Config{Certificates: []tls.Certificate{selfSigned()},
			MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}})
		if err != nil {
			log.Fatal(err)
		}
		go func() { log.Fatal((&http.Server{Handler: mux}).Serve(listener)) }()
	}
}

type visitResult struct {
	Visit   int    `json:"visit"`
	OK      bool   `json:"ok"`
	Start   int64  `json:"start"` // Unix seconds, to find the visit's flows in the relay's log
	End     int64  `json:"end"`
	Down    int64  `json:"bytes_down"`
	Up      int64  `json:"bytes_up"`
	TTFB    int64  `json:"ttfb_ms"`  // from the visit's start to the page's first byte
	Total   int64  `json:"total_ms"` // until the page, the upload and every object are done
	Conns   int64  `json:"connections"`
	Resumed int64  `json:"resumed"` // connections that resumed a TLS session
	Retries int64  `json:"retries"` // requests sent again, on a new connection
	Page    bool   `json:"page"`    // the page arrived
	Objects int64  `json:"objects"` // of 30
	Error   string `json:"error,omitempty"`
}

// siteConn is a flow as a net.Conn for crypto/tls and net/http.
type siteConn struct{ stream }

func (siteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (siteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (siteConn) SetDeadline(time.Time) error      { return nil }
func (siteConn) SetReadDeadline(time.Time) error  { return nil }
func (siteConn) SetWriteDeadline(time.Time) error { return nil }

// visits loads the site count times over one access path, as a browser would:
// the page (and an upload of its size) on an HTTP/2 connection and the
// objects on five HTTP/1.1 connections beside it, every connection with its
// own TLS handshake through the path; a later visit resumes the TLS sessions
// on new connections, over the same relay connection (or tunnel). A request
// that fails is sent once more on a new connection.
func visits(o options, dns, site string, count, pageBytes int, idle, timeout, limit time.Duration) {
	clientInitialPacket = 1200
	s := newSession(o, dns)
	defer func() { // a phone that is done closes its connection to the relay
		if relay, ok := s.(interface{ close() }); ok {
			relay.close()
		}
	}()
	host, _, _ := net.SplitHostPort(site)
	sessions := tls.NewLRUClientSessionCache(64)
	for visit := 1; visit <= count; visit++ {
		if visit > 1 {
			time.Sleep(idle)
		}
		r := visitResult{Visit: visit, Start: time.Now().Unix()}
		started := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		var mu sync.Mutex
		var open []io.Closer
		var failure error
		fail := func(err error) {
			mu.Lock()
			if failure == nil {
				failure = err
			}
			mu.Unlock()
		}
		connection := func(protocols ...string) *http.Client {
			return &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: protocols[0] == "h2", MaxConnsPerHost: 1, DisableCompression: true,
				DialTLSContext: func(ctx context.Context, _, address string) (net.Conn, error) {
					flow, err := s.tcp(address, timeout)
					if err != nil {
						return nil, err
					}
					mu.Lock()
					open = append(open, flow)
					mu.Unlock()
					conn := tls.Client(siteConn{flow}, &tls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: protocols, ClientSessionCache: sessions})
					if err := conn.HandshakeContext(ctx); err != nil {
						flow.Close()
						return nil, fmt.Errorf("TLS handshake: %w", err)
					}
					atomic.AddInt64(&r.Conns, 1)
					if conn.ConnectionState().DidResume {
						atomic.AddInt64(&r.Resumed, 1)
					}
					return conn, nil
				}}}
		}
		// request sends one request and reads its answer; a failure is retried once.
		request := func(client *http.Client, method, path string, upload int64, first *int64) {
			for attempt := 0; ; attempt++ {
				var body io.Reader
				if upload > 0 {
					body = io.LimitReader(zeroes{}, upload)
				}
				req, _ := http.NewRequestWithContext(ctx, method, "https://"+site+path, body)
				req.ContentLength = upload
				if first != nil {
					req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: func() {
						atomic.CompareAndSwapInt64(first, 0, time.Since(started).Milliseconds())
					}}))
				}
				resp, err := client.Do(req)
				if err == nil {
					var n int64
					n, err = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					atomic.AddInt64(&r.Down, n)
					if err == nil && resp.StatusCode != 200 {
						err = fmt.Errorf("%s: %s", path, resp.Status)
					}
				}
				if err == nil {
					atomic.AddInt64(&r.Up, upload)
					if strings.HasPrefix(path, "/o/") {
						atomic.AddInt64(&r.Objects, 1)
					} else if method == "GET" {
						r.Page = true
					}
					return
				}
				if attempt == 1 || ctx.Err() != nil {
					fail(fmt.Errorf("%s: %w", path, err))
					return
				}
				atomic.AddInt64(&r.Retries, 1)
				client.CloseIdleConnections()
				if again, ok := s.(interface{ reconnect() }); ok {
					again.reconnect()
				}
			}
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			page := connection("h2", "http/1.1")
			request(page, "GET", "/page?bytes="+strconv.Itoa(pageBytes), 0, &r.TTFB)
			request(page, "POST", "/upload", int64(pageBytes), nil)
		})
		for c := range webConnections - 1 {
			wg.Go(func() {
				objects := connection("http/1.1")
				for n := c; n < webObjects; n += webConnections - 1 {
					request(objects, "GET", "/o/"+strconv.Itoa(n), 0, nil)
				}
			})
		}
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done(): // flows have no deadlines: closing them ends what is stuck
			fail(errors.New("the visit did not finish in " + limit.String()))
			mu.Lock()
			for _, flow := range open {
				flow.Close()
			}
			mu.Unlock()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		}
		cancel()
		mu.Lock()
		for _, flow := range open {
			flow.Close()
		}
		if failure != nil {
			r.Error = failure.Error()
		}
		mu.Unlock()
		r.OK, r.End, r.Total = failure == nil, time.Now().Unix(), time.Since(started).Milliseconds()
		json.NewEncoder(os.Stdout).Encode(r)
		if failure != nil { // a second visit would only wait as long again
			return
		}
	}
}

func (s *h2Session) close() { s.tr.CloseIdleConnections(); time.Sleep(100 * time.Millisecond) }

func (s *h3Session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcpQC != nil {
		s.tcpQC.CloseWithError(0, "")
		time.Sleep(100 * time.Millisecond) // the close leaves with the next packet
	}
}

// reconnect drops a relay connection that no longer works, as a phone does
// after its requests on it have failed.
func (s *h2Session) reconnect() { s.tr.CloseIdleConnections() }

func (s *h3Session) reconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcpQC != nil && s.tcpQC.Context().Err() != nil {
		s.tcpQC, s.tcpCC = nil, nil
	}
}
