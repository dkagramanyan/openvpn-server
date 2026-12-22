package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

type activityLog struct {
	mu              sync.Mutex
	started         int64
	instance        string
	sessionSequence uint64
	sessions        map[string]*relaySession
	currentSessions map[string]string
	transport       string
	reasons         map[string]uint64
	bytesUp         int64
	bytesDown       int64
	tcpUp           int64
	tcpDown         int64
	runtime         *relayMetrics
	limits          map[string]int
	readiness       func(context.Context) error
	listening       func() map[string]bool // which client listeners are open
	addresses       map[string]string      // the address each client listener binds (http3, http2)
	certificate     func() map[string]any  // the TLS certificate in use, or nil
	clients         map[string]*clientActivity
	sequence        uint64
	recorded        uint64
	events          []flowEvent
	next            int
	active          map[uint64]*flowLog
	total           uint64
	denied          uint64
	failed          uint64
	logSecond       int64
	logCount        int
	closedLogCount  int
	connLogCount    int
	logsSuppressed  uint64
	debug           atomic.Bool // set from the UI (POST /debug): no cap on log lines, progress lines (diagnostics.go)
	connSequence    uint64
	// A stalled QUIC connection is looked for every stallCheck and is one after
	// stalledAfter; with debug on, a progress line per connection every progressEvery.
	stallCheck, stalledAfter, progressEvery time.Duration
}

type flowEvent struct {
	SessionID     string `json:"session_id,omitempty"`
	ID            uint64 `json:"id"`
	Seq           uint64 `json:"seq"` // position in the event log; ?since= continues after it
	Method        string `json:"method"`
	Status        int    `json:"status"`
	UpstreamError string `json:"upstream_error,omitempty"`
	Time          int64  `json:"ts"`
	Kind          string `json:"kind"`
	Client        string `json:"client"`
	Guest         bool   `json:"guest"`
	Protocol      string `json:"protocol"`
	Transport     string `json:"transport,omitempty"` // http2 or http3
	Target        string `json:"target"`
	Path          string `json:"path,omitempty"`    // not a CONNECT: the start of the path (a path may carry a credential)
	Address       string `json:"address,omitempty"` // the numeric destination dialled (ip:port)
	Reason        string `json:"reason"`
	DenyReason    string `json:"deny_reason,omitempty"` // authorization_denied: why the policy refused the credential
	DenyClient    string `json:"deny_client,omitempty"` // ... and whose it was, when known (never sets Client)
	Duration      int64  `json:"duration_ms"`
	BytesUp       int64  `json:"bytes_up"`
	BytesDown     int64  `json:"bytes_down"`
	Counted       bool   `json:"bytes_counted"`
	// Diagnostics (diagnostics.go); absent when there is nothing to say.
	Conn       string    `json:"conn,omitempty"`   // the client's connection: see the "relay conn" lines
	Remote     string    `json:"remote,omitempty"` // the client's address as the relay sees it
	DNS        int64     `json:"dns_ms,omitempty"`
	Connect    int64     `json:"connect_ms,omitempty"`
	Hello      int64     `json:"hello_ms,omitempty"`      // waited for the client's first bytes before connecting (sni.go)
	FirstByte  *int64    `json:"first_byte_ms,omitempty"` // from the flow's start to the destination's first byte
	UpLast     *int64    `json:"up_last_ms,omitempty"`    // ... to the last byte passed on, each way
	DownLast   *int64    `json:"down_last_ms,omitempty"`
	DownSent   int64     `json:"down_sent,omitempty"`    // of bytes_down, taken by the client's stream
	DownWait   int64     `json:"down_wait_ms,omitempty"` // time spent in writes towards the client
	UpWait     int64     `json:"up_wait_ms,omitempty"`   // ... towards the destination
	ClosedBy   string    `json:"closed_by,omitempty"`    // client, target or relay: who ended the flow first
	Close      string    `json:"close,omitempty"`        // eof, reset, cancel, timeout, idle, policy, shutdown, error
	TLS        *tlsHello `json:"tls,omitempty"`          // the client's ClientHello
	TLSServer  string    `json:"tls_server,omitempty"`   // the destination's first bytes after one
	DgramsUp   int64     `json:"dgrams_up,omitempty"`
	DgramsDown int64     `json:"dgrams_down,omitempty"`
	DgramMaxUp int64     `json:"dgram_max_up,omitempty"`
	DgramMaxDn int64     `json:"dgram_max_down,omitempty"`
	DgramDrops int64     `json:"dgram_drops,omitempty"` // larger than the path takes, either way
}

type flowLog struct {
	identity string
	log      *activityLog
	mu       sync.Mutex
	event    flowEvent
	start    time.Time
	opened   bool
	ended    bool
	up       atomic.Int64 // written to the destination
	down     atomic.Int64 // read from the destination
	flowDiagnostics
}

// The UI saves finished flows from this ring every few seconds (?since=<id>);
// the page itself shows the latest statusEvents.
const eventRing, statusEvents = 4096, 500

// Log lines per second: failures and denials, and, on their own budget, closed flows.
const failureLogLines, closedLogLines = 20, 50

type flowKey struct{}

func flowFrom(ctx context.Context) *flowLog {
	f, _ := ctx.Value(flowKey{}).(*flowLog)
	return f
}

func (f *flowLog) reason(reason string) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.ended {
		f.event.Reason = reason
	}
}

func (f *flowLog) add(up, down int64) {
	if f == nil {
		return
	}
	f.up.Add(up)
	f.down.Add(down)
}

func newActivity(mode string) *activityLog {
	return &activityLog{started: time.Now().Unix(), instance: sessionInstance(), transport: mode, active: make(map[uint64]*flowLog), reasons: make(map[string]uint64),
		stallCheck: time.Second, stalledAfter: 3 * time.Second, progressEvery: 10 * time.Second}
}

func (a *activityLog) begin() *flowLog {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sequence++
	return &flowLog{log: a, start: time.Now(), event: flowEvent{ID: a.sequence, Reason: "request_rejected"}}
}

// dialled records the numeric destination: the UI classifies traffic by it
// (podkop's FakeIP range and address set).
func (f *flowLog) dialled(addr netip.AddrPort) {
	if f == nil || !addr.IsValid() {
		return
	}
	f.mu.Lock()
	f.event.Address = addr.String()
	f.mu.Unlock()
}

func (f *flowLog) connected() {
	if f == nil {
		return
	}
	f.opened = true
	f.event.Reason = "connection_closed"
	f.event.Status = 200
	f.log.mu.Lock()
	if session := f.log.sessionLocked(f, f.start.Unix()); session != nil {
		session.Active++
		session.Accepted++
	}
	f.log.active[f.event.ID] = f
	f.log.total++
	client := f.log.clientLocked(f.event)
	client.Accepted++
	client.open++
	client.Guest = f.event.Guest
	f.log.mu.Unlock()
	f.log.record(f.snapshot("connected"))
}

func (f *flowLog) snapshot(kind string) flowEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	e := f.event
	e.Kind, e.Time, e.Duration = kind, time.Now().Unix(), time.Since(f.start).Milliseconds()
	if kind == "connected" {
		e.Reason, e.Time = "connection_opened", f.start.Unix()
	}
	e.BytesUp, e.BytesDown = f.up.Load(), f.down.Load()
	f.diagnose(&e)
	return e
}

func (a *activityLog) record(e flowEvent) {
	a.mu.Lock()
	a.recorded++
	e.Seq = a.recorded
	if len(a.events) < eventRing {
		a.events = append(a.events, e)
	} else {
		a.events[a.next] = e
		a.next = (a.next + 1) % eventRing
	}
	// Keep every event in the bounded UI ring, but cap the log lines: a burst
	// of closed flows must not stall the relay on its log, nor crowd out failures.
	second := time.Now().Unix()
	if a.logSecond != second {
		a.logSecond, a.logCount, a.closedLogCount, a.connLogCount = second, 0, 0, 0
	}
	emit := e.Kind != "connected"
	count, limit := &a.logCount, failureLogLines
	if e.Kind == "closed" {
		count, limit = &a.closedLogCount, closedLogLines
	}
	if emit && !a.debug.Load() && *count >= limit {
		a.logsSuppressed++
		emit = false
	}
	if emit {
		*count++
	}
	a.mu.Unlock()
	if !emit {
		return
	}
	data, _ := json.Marshal(e)
	log.Printf("relay %s", data)
}

func (f *flowLog) finish() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if f.ended {
		f.mu.Unlock()
		return
	}
	f.ended = true
	if f.event.ClosedBy == "" && !f.opened {
		f.event.ClosedBy, f.event.Close = refusedBy(f.event)
	}
	f.mu.Unlock()
	f.conn.flowEnded(f)
	kind := "closed"
	f.log.mu.Lock()
	delete(f.log.active, f.event.ID)
	if !f.opened && f.event.Reason != "client_cancelled" {
		if f.event.Status >= 500 {
			kind = "failed"
			f.log.failed++
		} else {
			kind = "denied"
			f.log.denied++
		}
	}
	f.log.reasons[f.snapshot(kind).Reason]++
	f.log.bytesUp += f.up.Load()
	f.log.bytesDown += f.down.Load()
	if f.event.Protocol == "TCP" {
		f.log.tcpUp += f.up.Load()
		f.log.tcpDown += f.down.Load()
	}
	client := f.log.clientLocked(f.event)
	if kind != "closed" {
		client.Guest = f.event.Guest
	}
	if kind == "denied" {
		client.Denied++
	} else if kind == "failed" {
		client.Failed++
	}
	if f.event.Counted {
		client.BytesUp += f.up.Load()
		client.BytesDown += f.down.Load()
	} else if f.opened {
		client.Uncounted++
	}
	if kind != "closed" || (f.event.Reason != "connection_closed" && f.event.Reason != "client_cancelled") {
		client.LastError, client.LastErrorAt = f.event.Reason, time.Now().Unix()
	}
	if f.opened {
		client.open--
	}
	if session := f.log.sessionLocked(f, time.Now().Unix()); session != nil {
		session.LastSeen = time.Now().Unix()
		if f.opened {
			session.Active--
		}
		if kind == "denied" {
			session.Denied++
		}
		if kind == "failed" {
			session.Failed++
		}
		if f.event.Counted {
			session.BytesUp += f.up.Load()
			session.BytesDown += f.down.Load()
		} else if f.opened {
			session.Uncounted++
		}
	}
	if len(f.log.clients) > maxClientHistory && client.open == 0 {
		delete(f.log.clients, f.event.Client)
	}
	f.log.mu.Unlock()
	f.log.record(f.snapshot(kind))
}

func (a *activityLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/debug" {
		a.serveDebug(w, r)
		return
	}
	if r.Method != http.MethodGet || (r.URL.Path != "/status" && r.URL.Path != "/healthz" && r.URL.Path != "/readyz" && r.URL.Path != "/metrics" && r.URL.Path != "/log") {
		http.Error(w, "Not found", 404)
		return
	}
	if r.URL.Path == "/log" {
		// The lines numbered above "after"; "instance" changes when the relay restarts
		// and numbering starts again.
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		lines, next := relayLog.after(after)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"instance": a.instance, "next": next, "lines": lines})
		return
	}
	if r.URL.Path == "/metrics" {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		a.metrics(w)
		return
	}
	policyReady := true
	if a.readiness != nil && r.URL.Path != "/healthz" {
		policyReady = a.readiness(r.Context()) == nil
	}
	if r.URL.Path == "/readyz" {
		if !policyReady {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(map[string]bool{"ok": policyReady})
		return
	}
	if r.URL.Path == "/healthz" {
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
		return
	}
	selected := r.URL.Query().Get("client")
	a.mu.Lock()
	events := append([]flowEvent{}, a.events[a.next:]...)
	events = append(events, a.events[:a.next]...)
	if value := r.URL.Query().Get("since"); value != "" {
		since, _ := strconv.ParseUint(value, 10, 64)
		first := sort.Search(len(events), func(i int) bool { return events[i].Seq > since })
		events = events[first:]
	} else if len(events) > statusEvents {
		events = events[len(events)-statusEvents:]
	}
	if selected != "" {
		filtered := make([]flowEvent, 0)
		for _, e := range events {
			if e.Client == selected {
				filtered = append(filtered, e)
			}
		}
		events = filtered
	}
	active := make([]flowEvent, 0, len(a.active))
	for _, f := range a.active {
		if selected == "" || f.event.Client == selected {
			active = append(active, f.snapshot("connected"))
		}
	}
	total, denied, failed, suppressed := a.total, a.denied, a.failed, a.logsSuppressed
	history := make([]clientActivity, 0, len(a.clients))
	for _, c := range a.clients {
		if selected == "" || c.Client == selected {
			history = append(history, *c)
		}
	}
	sessions := make([]relaySession, 0, len(a.sessions))
	for _, row := range a.sessions {
		if selected == "" || row.Client == selected {
			sessions = append(sessions, *row)
		}
	}
	a.mu.Unlock()
	clients := summarizeClients(history, active)
	transports := map[string]bool{}
	if a.listening != nil {
		transports = a.listening()
	}
	var certificate map[string]any
	if a.certificate != nil {
		certificate = a.certificate()
	}
	json.NewEncoder(w).Encode(map[string]any{"ready": true, "transport": a.transport, "transports": transports, "addresses": a.addresses, "tls": certificate, "started_at": a.started,
		"total": total, "denied": denied, "failed": failed, "logs_suppressed": suppressed, "clients": clients, "active": active, "events": events, "sessions": sessionSnapshot(sessions, active, time.Now().Unix()), "session_idle_seconds": relaySessionIdleSeconds, "instance": a.instance, "policy_ready": policyReady, "limits": a.limits, "metrics": a.runtime.snapshot(), "debug": a.debug.Load()})
}

// serveDebug: POST {"debug": true|false} turns the complete log on or off while the relay
// runs (the web UI's switch). JSON only: a form a web page could post here is refused.
func (a *activityLog) serveDebug(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Debug *bool `json:"debug"`
	}
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
		http.Error(w, "POST application/json required", 405)
		return
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256)).Decode(&body); err != nil || body.Debug == nil {
		http.Error(w, `{"debug": true|false} required`, 400)
		return
	}
	if a.debug.Swap(*body.Debug) != *body.Debug {
		if *body.Debug {
			log.Print("relay debug on: log lines are not capped")
		} else {
			log.Print("relay debug off")
		}
	}
	json.NewEncoder(w).Encode(map[string]bool{"debug": *body.Debug})
}

func (a *activityLog) listen(address string) (*http.Server, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() {
		return nil, fmt.Errorf("relay diagnostics must bind a loopback IP")
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: a, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 4096}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Printf("relay diagnostics: %v", err)
		}
	}()
	return server, nil
}
