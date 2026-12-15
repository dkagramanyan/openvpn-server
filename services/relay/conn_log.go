package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// One "relay conn {...}" line when a client's connection opens (HTTP/3: a
// QUIC connection, once its handshake is complete; HTTP/2: a TCP connection,
// after TLS on the relay's own listener) and one when it closes, with what
// the transport knows about the path to the client. A flow's line names its
// connection ("conn"). An attempt that fails its handshake gets one line,
// event "failed". Lines per second are capped like the flows' are.
type connEvent struct {
	Event     string  `json:"event"` // open, close, failed, path, stalled, progress
	Conn      string  `json:"conn"`
	Time      int64   `json:"ts"`
	Transport string  `json:"transport"`
	Remote    string  `json:"remote"`
	Was       string  `json:"was,omitempty"` // path: the address before
	Client    string  `json:"client,omitempty"`
	ALPN      string  `json:"alpn,omitempty"`
	Resumed   *bool   `json:"resumed,omitempty"` // TLS session resumption
	ZeroRTT   bool    `json:"zero_rtt,omitempty"`
	Handshake *int64  `json:"handshake_ms,omitempty"`
	Duration  *int64  `json:"duration_ms,omitempty"`
	Close     string  `json:"close,omitempty"` // peer_closed, peer_error, peer_reset, idle_timeout, ping_timeout, handshake_timeout, stateless_reset, shutdown, relay_closed, error
	Code      *uint64 `json:"code,omitempty"`  // the error code of a peer_closed, peer_error or relay_closed QUIC connection
	Error     string  `json:"error,omitempty"` // failed HTTP/2: why the TLS handshake did not complete
	Flows     int64   `json:"flows,omitempty"` // finished on this connection
	Open      int64   `json:"open,omitempty"`  // still open (at a close: cut off by it)
	BytesUp   int64   `json:"bytes_up,omitempty"`
	BytesDown int64   `json:"bytes_down,omitempty"`
	Paths     int     `json:"paths,omitempty"` // changes of the client's address
	// The path to the client: QUIC's own counters, or the kernel's for TCP.
	RTT        float64 `json:"rtt_ms,omitempty"` // smoothed
	MinRTT     float64 `json:"min_rtt_ms,omitempty"`
	Sent       uint64  `json:"sent,omitempty"` // packets (TCP: segments)
	Lost       uint64  `json:"lost,omitempty"` // packets declared lost (TCP: retransmitted segments)
	LostPct    float64 `json:"lost_pct,omitempty"`
	Received   uint64  `json:"received,omitempty"`
	Window     uint64  `json:"cwnd,omitempty"`        // congestion window, bytes
	MTU        int64   `json:"mtu,omitempty"`         // QUIC: the packet size path MTU discovery reached; TCP: the path MTU
	MTUChanges int64   `json:"mtu_changes,omitempty"` // QUIC: discovery results
	MSS        uint32  `json:"mss,omitempty"`
	Congestion int64   `json:"congestion,omitempty"` // QUIC: times the sender entered loss recovery
	PTO        int64   `json:"pto,omitempty"`        // QUIC: probe timeouts (nothing acknowledged in time)
	SentLarge  int64   `json:"sent_large,omitempty"` // QUIC: of sent, packets above 1252 bytes
	LostLarge  int64   `json:"lost_large,omitempty"` // QUIC: of lost; all of the large ones and none of the rest: the path drops by size
	Stalled    bool    `json:"stalled,omitempty"`    // QUIC: sent data has gone unacknowledged for over 3 s, now
	Stall      int64   `json:"stall_ms,omitempty"`   // QUIC: the longest run of probe timeouts without an acknowledgement
	Dropped    int64   `json:"dropped,omitempty"`    // QUIC: packets received and not processed
}

const connLogLines = 20 // per second, as failureLogLines

type connLog struct {
	log       *activityLog
	id        string
	transport string
	start     time.Time
	server    context.Context // done: this relay is stopping
	mu        sync.Mutex
	remote    string
	client    string
	opened    bool
	closed    bool
	paths     int
	flows     atomic.Int64
	active    atomic.Int64
	bytesUp   atomic.Int64
	bytesDown atomic.Int64
	quic      atomic.Pointer[quic.Conn]
	// From quic-go's event trace (quicTrace).
	mtu, mtuChanges, congestion, pto, dropped atomic.Int64
	sentLarge, lostLarge                      atomic.Int64
	sizes                                     *[4096]atomic.Uint32 // of the last packets sent: packet number's high bits, size
	stallStart, stallLongest                  atomic.Int64         // ns from the start; a run of probe timeouts
	stallLogged                               atomic.Bool
}

const largePacket = 1252 // above it a packet needs a path of more than 1280 bytes (IPv4)

// stall: how long sent data has gone without an acknowledgement, now and at most.
func (c *connLog) stall() (now, longest time.Duration) {
	longest = time.Duration(c.stallLongest.Load())
	if began := c.stallStart.Load(); began != 0 {
		now = time.Since(c.start) - time.Duration(began)
	}
	return now, max(now, longest)
}

type connKey struct{}

func connFrom(ctx context.Context) *connLog {
	c, _ := ctx.Value(connKey{}).(*connLog)
	return c
}

func (a *activityLog) newConn(server context.Context, transport, remote string) *connLog {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	a.connSequence++
	id := fmt.Sprintf("t%d", a.connSequence)
	if transport == "http3" {
		id = fmt.Sprintf("q%d", a.connSequence)
	}
	a.mu.Unlock()
	return &connLog{log: a, id: id, transport: transport, start: time.Now(), server: server, remote: remote}
}

func (c *connLog) stopping() bool { return c != nil && c.server.Err() != nil }

// write logs one line within the cap; c.mu is held (the lines of one
// connection keep their order).
func (c *connLog) write(e connEvent) {
	a := c.log
	e.Conn, e.Transport, e.Time = c.id, c.transport, time.Now().Unix()
	if e.Remote == "" {
		e.Remote = c.remote
	}
	e.Client, e.Paths = c.client, c.paths
	a.mu.Lock()
	if second := e.Time; a.logSecond != second {
		a.logSecond, a.logCount, a.closedLogCount, a.connLogCount = second, 0, 0, 0
	}
	emit := a.debug.Load() || a.connLogCount < connLogLines
	if emit {
		a.connLogCount++
	} else {
		a.logsSuppressed++
	}
	a.mu.Unlock()
	if emit {
		data, _ := json.Marshal(e)
		log.Printf("relay conn %s", data)
	}
}

// flow attaches a new flow to its connection; the client's current address.
func (c *connLog) flow(f *flowLog, remote string) {
	if f == nil {
		return
	}
	f.event.Remote = remote
	if c == nil {
		return
	}
	f.conn, f.event.Conn = c, c.id
	c.active.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	if remote != c.remote && remote != "" && !c.closed {
		// NAT rebinding or a move to another network: QUIC carries on.
		was := c.remote
		c.remote = remote
		c.paths++
		c.write(connEvent{Event: "path", Was: was})
	}
}

func (c *connLog) setClient(name string) {
	if c == nil || name == "" {
		return
	}
	c.mu.Lock()
	c.client = name
	c.mu.Unlock()
}

func (c *connLog) flowEnded(f *flowLog) {
	if c == nil {
		return
	}
	c.active.Add(-1)
	c.flows.Add(1)
	c.bytesUp.Add(f.up.Load())
	c.bytesDown.Add(f.down.Load())
}

// totals fills the counters every later line of a connection carries.
func (c *connLog) totals(e *connEvent) {
	duration := time.Since(c.start).Milliseconds()
	e.Duration = &duration
	e.Flows, e.Open, e.BytesUp, e.BytesDown = c.flows.Load(), c.active.Load(), c.bytesUp.Load(), c.bytesDown.Load()
	if qc := c.quic.Load(); qc != nil {
		stats := qc.ConnectionStats()
		e.RTT, e.MinRTT = milliseconds(stats.SmoothedRTT), milliseconds(stats.MinRTT)
		e.Sent, e.Lost, e.Received, e.Window = stats.PacketsSent, stats.PacketsLost, stats.PacketsReceived, stats.CongestionWindow
		e.LostPct = percent(e.Lost, e.Sent)
		e.MTU, e.MTUChanges = c.mtu.Load(), c.mtuChanges.Load()
		e.Congestion, e.PTO, e.Dropped = c.congestion.Load(), c.pto.Load(), c.dropped.Load()
		e.SentLarge, e.LostLarge = c.sentLarge.Load(), c.lostLarge.Load()
		now, longest := c.stall()
		e.Stalled, e.Stall = now > c.log.stalledAfter && e.Event != "close", longest.Milliseconds()
	}
}

func milliseconds(d time.Duration) float64 { return math.Round(float64(d)/1e4) / 100 }

func percent(part, whole uint64) float64 {
	if whole == 0 {
		return 0
	}
	return math.Round(float64(part)/float64(whole)*1e4) / 100
}

// HTTP/3. quic-go makes the connection's context from quicConn's, so the
// log entry reaches the event trace, the HTTP/3 server and every request.
func (a *activityLog) quicConn(server, ctx context.Context, remote string, packet int) context.Context {
	c := a.newConn(server, "http3", remote)
	if c == nil {
		return ctx
	}
	c.mtu.Store(int64(cmp.Or(packet, 1280))) // the starting size, until discovery reports another
	ctx = context.WithValue(ctx, connKey{}, c)
	// Done when the connection closes or its handshake fails, with the reason.
	context.AfterFunc(ctx, func() { c.quicClosed(context.Cause(ctx)) })
	return ctx
}

// accepted: the HTTP/3 server took the connection (its handshake may still run).
func (c *connLog) accepted(qc *quic.Conn) {
	if c == nil {
		return
	}
	c.quic.Store(qc)
	go func() {
		select {
		case <-qc.HandshakeComplete():
		case <-qc.Context().Done():
			return
		}
		state := qc.ConnectionState()
		c.opening(&state.TLS, state.Used0RTT)
		// Once a second: a line when the connection has stalled, and with
		// with debug on a progress line every progressEvery.
		ticker := time.NewTicker(c.log.stallCheck)
		defer ticker.Stop()
		for last := time.Now(); ; {
			select {
			case <-qc.Context().Done():
				return
			case <-ticker.C:
			}
			event := ""
			if now, _ := c.stall(); now > c.log.stalledAfter && c.stallLogged.CompareAndSwap(false, true) {
				event = "stalled"
			} else if c.log.debug.Load() && time.Since(last) >= c.log.progressEvery {
				event, last = "progress", time.Now()
			}
			if event == "" {
				continue
			}
			c.mu.Lock()
			if !c.closed {
				e := connEvent{Event: event}
				c.totals(&e)
				c.write(e)
			}
			c.mu.Unlock()
		}
	}()
}

func (c *connLog) opening(state *tls.ConnectionState, zeroRTT bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.opened = true
	e := connEvent{Event: "open", ZeroRTT: zeroRTT}
	if state != nil {
		handshake := time.Since(c.start).Milliseconds()
		e.ALPN, e.Resumed, e.Handshake = state.NegotiatedProtocol, &state.DidResume, &handshake
	}
	c.write(e)
}

func (c *connLog) closing(reason string, code *uint64, info func(*connEvent)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	e := connEvent{Event: "close", Close: reason, Code: code}
	if !c.opened {
		e.Event = "failed" // the handshake did not complete
	}
	c.totals(&e)
	if info != nil {
		info(&e)
	}
	c.write(e)
}

func (c *connLog) quicClosed(cause error) {
	var application *quic.ApplicationError
	var transport *quic.TransportError
	var idle *quic.IdleTimeoutError
	var handshake *quic.HandshakeTimeoutError
	var reset *quic.StatelessResetError
	reason, code := "error", (*uint64)(nil)
	switch {
	case errors.As(cause, &application):
		reason, code = "relay_closed", (*uint64)(&application.ErrorCode)
		if application.Remote {
			reason = "peer_closed"
		} else if c.stopping() {
			reason = "shutdown"
		}
	case errors.As(cause, &transport):
		// Codes 0x100-0x1ff are a TLS alert plus 0x100.
		reason, code = "error", (*uint64)(&transport.ErrorCode)
		if transport.Remote {
			reason = "peer_error"
		}
	case errors.As(cause, &idle):
		reason = "idle_timeout"
	case errors.As(cause, &handshake):
		reason = "handshake_timeout"
	case errors.As(cause, &reset):
		reason = "stateless_reset"
	case c.stopping():
		reason = "shutdown"
	}
	c.settle()
	c.closing(reason, code, nil)
}

// quicTrace takes the few numbers quic-go reports only as trace events. It
// runs on the connection's own goroutine: counters, nothing else.
type quicTrace struct{ c *connLog }

func quicTracer(ctx context.Context, _ bool, _ quic.ConnectionID) qlogwriter.Trace {
	if c := connFrom(ctx); c != nil {
		c.sizes = new([4096]atomic.Uint32)
		return quicTrace{c}
	}
	return nil
}

func (t quicTrace) AddProducer() qlogwriter.Recorder { return t }
func (quicTrace) SupportsSchemas(schema string) bool { return schema == qlog.EventSchema }
func (quicTrace) Close() error                       { return nil }

func (t quicTrace) RecordEvent(event qlogwriter.Event) {
	switch e := event.(type) {
	case qlog.MTUUpdated:
		t.c.mtu.Store(int64(e.Value))
		t.c.mtuChanges.Add(1)
	case qlog.CongestionStateUpdated:
		if e.State == qlog.CongestionStateRecovery {
			t.c.congestion.Add(1)
		}
	case qlog.PacketSent:
		if e.Header.PacketType == qlog.PacketType1RTT {
			pn := uint64(e.Header.PacketNumber)
			t.c.sizes[pn&4095].Store(uint32(pn>>12)<<16 | uint32(e.Raw.Length)&0xffff)
			if e.Raw.Length > largePacket {
				t.c.sentLarge.Add(1)
			}
		}
	case qlog.PacketLost:
		if e.Header.PacketType == qlog.PacketType1RTT {
			pn := uint64(e.Header.PacketNumber)
			if v := t.c.sizes[pn&4095].Load(); v>>16 == uint32(pn>>12)&0xffff && v&0xffff > largePacket {
				t.c.lostLarge.Add(1)
			}
		}
	case qlog.PTOCountUpdated:
		now := int64(time.Since(t.c.start))
		if e.PTOCount > 0 {
			t.c.pto.Add(1)
			t.c.stallStart.CompareAndSwap(0, now)
		} else if began := t.c.stallStart.Swap(0); began != 0 {
			if now-began > t.c.stallLongest.Load() {
				t.c.stallLongest.Store(now - began)
			}
			t.c.stallLogged.Store(false)
		}
	case qlog.PacketDropped:
		t.c.dropped.Add(1)
	}
}

// beforeClose is conn for the HTTP/2 server, which closes it itself: what
// the kernel knows about the connection is read first.
func (c *connLog) beforeClose(conn net.Conn) net.Conn {
	if c == nil {
		return conn
	}
	logged := &loggedConn{Conn: conn, c: c}
	if tc, ok := conn.(*tls.Conn); ok {
		return tlsLoggedConn{logged, tc}
	}
	return logged
}

type loggedConn struct {
	net.Conn
	c       *connLog
	failure atomic.Pointer[error] // the first failed read
}

func (l *loggedConn) Read(b []byte) (int, error) {
	n, err := l.Conn.Read(b)
	if err != nil {
		l.failure.CompareAndSwap(nil, &err)
	}
	return n, err
}

func (l *loggedConn) Close() error {
	var failure error
	if p := l.failure.Load(); p != nil {
		failure = *p
	}
	l.c.tcpClosed(l.Conn, failure)
	return l.Conn.Close()
}

// The HTTP/2 server asks a TLS connection for its state.
type tlsLoggedConn struct {
	*loggedConn
	tls *tls.Conn
}

func (l tlsLoggedConn) ConnectionState() tls.ConnectionState { return l.tls.ConnectionState() }

// settle gives the connection's flows a moment to end, so that the last line
// counts them and follows theirs.
func (c *connLog) settle() {
	for range 100 {
		if c.active.Load() <= 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// tcpClosed: an HTTP/2 connection is about to be closed here; failure is what
// reading from the client last said.
func (c *connLog) tcpClosed(conn net.Conn, failure error) {
	if tc, ok := conn.(*tls.Conn); ok {
		conn = tc.NetConn()
	}
	state, info := tcpInfo(conn)
	reason := "relay_closed"
	switch {
	case c.stopping():
		reason = "shutdown"
	case errors.Is(failure, io.EOF) || errors.Is(failure, io.ErrUnexpectedEOF) || state == tcpCloseWait:
		reason = "peer_closed"
	case errors.Is(failure, syscall.ECONNRESET) || state == tcpClosed:
		reason = "peer_reset" // or the kernel gave up retransmitting
	case errors.Is(failure, syscall.ETIMEDOUT):
		reason = "timeout"
	case c.active.Load() > 0:
		reason = "ping_timeout" // no answer to HTTP/2 pings or no progress writing: the path is dead
	case state == tcpEstablished:
		reason = "idle_timeout"
	}
	go func() {
		c.settle()
		c.closing(reason, nil, info)
	}()
}

// handshakeFailed: TLS on the relay's own HTTP/2 listener did not complete.
func (c *connLog) handshakeFailed(err error) {
	if c == nil {
		return
	}
	var timeout net.Error
	reason := "error"
	switch {
	case c.stopping():
		reason = "shutdown"
	case errors.Is(err, io.EOF):
		reason = "peer_closed"
	case errors.As(err, &timeout) && timeout.Timeout():
		reason = "handshake_timeout"
	}
	detail := ""
	if err != nil {
		// TLS errors name the alert or the fault, never bytes of the connection.
		detail = strings.ToValidUTF8(err.Error(), "?")
		if len(detail) > 160 {
			detail = strings.ToValidUTF8(detail[:160], "") + "…"
		}
	}
	c.closing(reason, nil, func(e *connEvent) { e.Error = detail })
}
