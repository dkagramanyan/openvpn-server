package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// What a flow's log line says beyond its byte counts, so that a capture can
// answer: who ended the flow, did the destination's bytes leave towards the
// client, when did the last byte pass, what TLS did the client offer. On the
// data path this costs two clock readings and a few atomic operations per
// write; the ClientHello is copied from the first writes as they pass and
// never delays them.
type flowDiagnostics struct {
	conn    *connLog
	sides   [2]flowSide     // 0: the client's bytes, 1: the destination's
	first   atomic.Int64    // ns from the start to the destination's first byte; 0: none
	steps   [3]atomic.Int64 // ns: stepDNS, stepConnect, stepHello
	drops   atomic.Int64
	hello   []byte // the client's first bytes while they may be a ClientHello (the upload's goroutine)
	need    int    // bytes before the next attempt to read them
	sniffed bool   // nothing more to read from the client's bytes
	server  string // the destination's first bytes (under mu)
}

type flowSide struct {
	sent      atomic.Int64 // download: written to the client's stream
	last      atomic.Int64 // ns from the start to the last byte written
	wait      atomic.Int64 // ns spent in writes
	writing   atomic.Int64 // ns from the start to the write under way; 0: none
	datagrams atomic.Int64
	largest   atomic.Int64
}

const stepDNS, stepConnect, stepHello = 0, 1, 2

type tlsHello struct {
	SNI       string   `json:"sni,omitempty"`
	ALPN      []string `json:"alpn,omitempty"`
	EarlyData bool     `json:"early_data,omitempty"` // 0-RTT data follows the hello
	PSK       bool     `json:"psk,omitempty"`        // a session is resumed
	ECH       bool     `json:"ech,omitempty"`
	Length    int      `json:"len"` // of the ClientHello message
}

func (f *flowLog) took(step int, since time.Time) {
	if f != nil {
		f.steps[step].Add(int64(time.Since(since)))
	}
}

func side(download bool) int {
	if download {
		return 1
	}
	return 0
}

// began: p arrived for one direction and its write starts now.
func (f *flowLog) began(download bool, p []byte) int64 {
	now := max(int64(time.Since(f.start)), 1)
	if download {
		f.down.Add(int64(len(p)))
		if len(p) > 0 && f.first.CompareAndSwap(0, now) {
			f.serverFirst(p)
		}
	} else if !f.sniffed {
		f.sniff(p)
	}
	f.sides[side(download)].writing.Store(now)
	return now
}

// wrote: the write that began took n bytes.
func (f *flowLog) wrote(download bool, n int, began int64) {
	s := &f.sides[side(download)]
	now := max(int64(time.Since(f.start)), 1)
	s.writing.Store(0)
	s.wait.Add(now - began)
	if n <= 0 {
		return
	}
	s.last.Store(now)
	if download {
		s.sent.Add(int64(n))
	} else {
		f.up.Add(int64(n))
	}
}

// datagram counts one UDP payload that was passed on.
func (f *flowLog) datagram(download bool, n int) {
	s := &f.sides[side(download)]
	s.datagrams.Add(1)
	if int64(n) > s.largest.Load() {
		s.largest.Store(int64(n))
	}
}

// sniff keeps the client's first bytes until they hold a whole ClientHello
// (or cannot); p goes on to the destination meanwhile.
func (f *flowLog) sniff(p []byte) {
	if len(f.hello) == 0 && (len(p) == 0 || p[0] != 22) {
		f.sniffed = len(p) > 0
		return
	}
	f.hello = append(f.hello, p[:min(len(p), helloLimit-len(f.hello))]...)
	if len(f.hello) < 9 {
		return
	}
	if f.need == 0 {
		f.need = 5 + (int(f.hello[3])<<8 | int(f.hello[4])) // the first record
	}
	if f.hello[1] != 3 || f.hello[5] != 1 {
		f.sniffed, f.hello = true, nil
		return
	}
	if len(f.hello) < f.need && len(f.hello) < helloLimit {
		return
	}
	info, _ := helloInfo(bytes.NewReader(f.hello))
	if info == nil && len(f.hello) < helloLimit {
		f.need = len(f.hello) + 1 // a hello in several records
		return
	}
	if info != nil {
		hello := &tlsHello{SNI: info.ServerName, ALPN: info.SupportedProtos,
			EarlyData: slices.Contains(info.Extensions, 42), PSK: slices.Contains(info.Extensions, 41),
			ECH: slices.Contains(info.Extensions, 0xfe0d), Length: 4 + (int(f.hello[6])<<16 | int(f.hello[7])<<8 | int(f.hello[8]))}
		f.mu.Lock()
		f.event.TLS = hello
		f.mu.Unlock()
	}
	f.sniffed, f.hello = true, nil
}

// serverFirst names the destination's first bytes: a TLS handshake record, a
// plaintext alert with its description, or something else.
func (f *flowLog) serverFirst(p []byte) {
	kind := "other"
	if len(p) >= 5 && p[1] == 3 && p[0] == 22 {
		kind = "handshake"
	} else if len(p) >= 5 && p[1] == 3 && p[0] == 21 {
		kind = "alert"
		if len(p) >= 7 && p[3] == 0 && p[4] == 2 {
			kind = "alert:" + strings.ReplaceAll(strings.TrimPrefix(tls.AlertError(p[6]).Error(), "tls: "), " ", "_")
		}
	}
	f.mu.Lock()
	f.server = kind
	f.mu.Unlock()
}

// diagnose fills a snapshot's diagnostic fields; f.mu is held.
func (f *flowLog) diagnose(e *flowEvent) {
	ms := func(ns int64) int64 { return ns / int64(time.Millisecond) }
	at := func(ns int64) *int64 {
		if ns == 0 {
			return nil
		}
		v := ms(ns)
		return &v
	}
	now := int64(time.Since(f.start))
	wait := func(s *flowSide) int64 {
		total := s.wait.Load()
		if began := s.writing.Load(); began != 0 && now > began {
			total += now - began // a write that has not returned: the stall is visible while it lasts
		}
		return ms(total)
	}
	up, down := &f.sides[0], &f.sides[1]
	e.DNS, e.Connect, e.Hello = ms(f.steps[stepDNS].Load()), ms(f.steps[stepConnect].Load()), ms(f.steps[stepHello].Load())
	e.FirstByte, e.UpLast, e.DownLast = at(f.first.Load()), at(up.last.Load()), at(down.last.Load())
	e.DownSent, e.DownWait, e.UpWait = down.sent.Load(), wait(down), wait(up)
	e.DgramsUp, e.DgramsDown = up.datagrams.Load(), down.datagrams.Load()
	e.DgramMaxUp, e.DgramMaxDn, e.DgramDrops = up.largest.Load(), down.largest.Load(), f.drops.Load()
	if e.TLS != nil {
		if e.TLSServer = f.server; e.TLSServer == "" {
			e.TLSServer = "none"
		}
	}
}

// end records who ended the flow and how; the first call decides. The relay's
// own endings call it before they close anything: what they close reports
// errors on the other sides.
func (f *flowLog) end(by, how string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.event.ClosedBy == "" {
		f.event.ClosedBy, f.event.Close = by, how
	}
	f.mu.Unlock()
}

// note is shown and saved with an open flow (upstream_error). The status page
// may be reading the event already.
func (f *flowLog) note(text string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.event.UpstreamError = text
	f.mu.Unlock()
}

// endErr: reading from a side ("client" or "target"), or writing to it,
// ended with err; nil is its end of data.
func (f *flowLog) endErr(from string, err error) {
	if f == nil {
		return
	}
	by, how := ending(from, err, f.conn)
	if by != "" {
		f.end(by, how)
	}
}

// ending maps an error to fixed words; "" when the error only says that this
// process closed the socket.
func ending(from string, err error, c *connLog) (by, how string) {
	var application *quic.ApplicationError
	var idle *quic.IdleTimeoutError
	var forgotten *quic.StatelessResetError
	var stream *quic.StreamError
	var h2 http2.StreamError
	var timeout net.Error
	switch {
	case err == nil || errors.Is(err, io.EOF):
		return from, "eof"
	case errors.Is(err, errQUICRefused):
		return "relay", "policy"
	case c.stopping():
		return "relay", "shutdown"
	case errors.As(err, &application) && !application.Remote:
		return "relay", "shutdown" // this server closed the client's connection
	case errors.As(err, &application):
		return from, "reset" // the client closed its connection: see its "relay conn" line
	case errors.As(err, &idle):
		return from, "timeout" // nothing came from the client for the idle time
	case errors.As(err, &forgotten):
		return from, "reset" // the client no longer knows the connection
	case errors.As(err, &stream) && stream.Remote:
		if stream.ErrorCode == quic.StreamErrorCode(http3.ErrCodeRequestCanceled) {
			return from, "cancel"
		}
		return from, "reset"
	case errors.As(err, &h2):
		if h2.Code == http2.ErrCodeCancel {
			return from, "cancel"
		}
		return from, "reset"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNREFUSED):
		return from, "reset"
	case err.Error() == "client disconnected" || err.Error() == "http2: stream closed": // x/net/http2, unexported
		return from, "reset"
	case errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout():
		return from, "timeout"
	case from == "client" && (errors.As(err, &stream) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) ||
		err.Error() == "body closed by handler"):
		// The request's context ended and its stream was released here: every
		// ending of the relay's own has been recorded before.
		return from, "cancel"
	case errors.Is(err, net.ErrClosed):
		return "", ""
	}
	return from, "error"
}

// refusedBy: a flow that never opened.
func refusedBy(e flowEvent) (by, how string) {
	switch {
	case e.Reason == "client_cancelled":
		return "client", "cancel"
	case e.UpstreamError == "connection_refused":
		return "target", "reset"
	case e.UpstreamError == "connection_timeout":
		return "target", "timeout"
	case e.Status >= 500:
		return "relay", "error"
	}
	return "relay", "policy"
}

// sendUp passes one of the client's datagrams to the destination (through the
// gate that may hold the first ones, quic.go). An error ends the flow: the
// gate's refusal is the relay's, anything else the destination's.
func (f *flowLog) sendUp(gate *quicGate, conn *net.UDPConn, payload []byte) (int, error) {
	if f == nil {
		n, err := gate.write(conn, payload)
		if errors.Is(err, syscall.EMSGSIZE) {
			return 0, nil
		}
		return n, err
	}
	began := f.began(false, payload)
	n, err := gate.write(conn, payload)
	f.wrote(false, n, began)
	if errors.Is(err, syscall.EMSGSIZE) {
		// Larger than the path takes: lost, as on any UDP path. The flow goes on.
		f.drops.Add(1)
		return 0, nil
	}
	if err != nil {
		f.endErr("target", err)
	} else {
		f.datagram(false, n)
	}
	return n, err
}

// readUDP is conn.Read without the error that an earlier datagram was too large
// for the path (a router's ICMP "fragmentation needed"): the socket still works.
func readUDP(conn *net.UDPConn, b []byte) (int, error) {
	for {
		n, err := conn.Read(b)
		if !errors.Is(err, syscall.EMSGSIZE) {
			return n, err
		}
	}
}

// sendDown passes one of the destination's datagrams to the client with send.
func (f *flowLog) sendDown(payload []byte, send func() error) error {
	if f == nil {
		return send()
	}
	began := f.began(true, payload)
	err := send()
	var tooLarge *quic.DatagramTooLargeError
	switch {
	case err == nil:
		f.wrote(true, len(payload), began)
		f.datagram(true, len(payload))
	case errors.As(err, &tooLarge):
		f.wrote(true, 0, began)
		f.drops.Add(1)
	default:
		f.wrote(true, 0, began)
		f.endErr("client", err)
	}
	return err
}

// endIdle: reading the destination's UDP socket ended. Its deadline is the
// relay's idle timeout for the flow.
func (f *flowLog) endIdle(err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		f.end("relay", "idle")
	} else {
		f.endErr("target", err)
	}
}
