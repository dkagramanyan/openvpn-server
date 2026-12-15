package main

import (
	"encoding/json"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestActivityTracksConnectionsWithoutCredentials(t *testing.T) {
	a := newActivity("http2")
	f := a.begin()
	f.event.Client, f.event.Target, f.event.Protocol, f.event.Counted = "alice", "nas.home.arpa:443", "TCP", true
	f.connected()
	f.add(10, 20)
	read := func() map[string]any {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest("GET", "/status", nil))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(w.Body.String(), "Bearer") {
			t.Fatal("credential in activity")
		}
		return body
	}
	if len(read()["active"].([]any)) != 1 {
		t.Fatal("connection not active")
	}
	f.reason("access_revoked_or_unavailable")
	f.finish()
	denied := a.begin()
	denied.reason("authorization_denied")
	denied.finish()
	body := read()
	if len(body["active"].([]any)) != 0 || body["total"].(float64) != 1 || body["denied"].(float64) != 1 {
		t.Fatal("incorrect counters")
	}
	closed := body["events"].([]any)[1].(map[string]any)
	if closed["bytes_up"].(float64) != 10 || closed["bytes_down"].(float64) != 20 {
		t.Fatal("incorrect traffic")
	}
	if _, err := a.listen("0.0.0.0:0"); err == nil {
		t.Fatal("diagnostics exposed outside loopback")
	}
}

func TestActivityRetentionIsBounded(t *testing.T) {
	a := newActivity("http2")
	for range eventRing + 50 {
		a.record(flowEvent{Kind: "test"})
	}
	a.record(flowEvent{Kind: "test"})
	if len(a.events) != eventRing {
		t.Fatal("unbounded activity retention")
	}
	// The page gets the latest events; the UI's saver continues after a position.
	if state := readActivity(t, a, "/status"); len(state.Events) != statusEvents || state.Events[statusEvents-1].Seq != eventRing+51 {
		t.Fatalf("status events: %d, last %d", len(state.Events), state.Events[len(state.Events)-1].Seq)
	}
	state := readActivity(t, a, "/status?since=4000")
	if len(state.Events) != eventRing+51-4000 || state.Events[0].Seq != 4001 {
		t.Fatalf("since: %d events from %d", len(state.Events), state.Events[0].Seq)
	}
	if state := readActivity(t, a, "/status?since=99999"); len(state.Events) != 0 {
		t.Fatal("events after the end of the log")
	}
}

// A burst of finished flows writes a bounded number of log lines; the rest is
// counted, every event stays in the ring the UI reads, and failures keep their
// own lines.
func TestClosedFlowLogLinesAreCapped(t *testing.T) {
	var logs syncBuffer
	previous := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(previous)
	a := newActivity("http2")
	for range 400 {
		a.record(flowEvent{Kind: "closed", Reason: "connection_closed"})
	}
	for range failureLogLines {
		a.record(flowEvent{Kind: "failed", Reason: "dns_failed"})
	}
	out := logs.String()
	closed, failed := strings.Count(out, `"kind":"closed"`), strings.Count(out, `"kind":"failed"`)
	// The burst may straddle one second boundary.
	if closed < closedLogLines || closed > 2*closedLogLines || failed != failureLogLines {
		t.Fatalf("log lines: %d closed, %d failed", closed, failed)
	}
	if a.logsSuppressed != uint64(400-closed) {
		t.Fatalf("suppressed %d, want %d", a.logsSuppressed, 400-closed)
	}
	if state := readActivity(t, a, "/status?since=0"); len(state.Events) != 400+failureLogLines {
		t.Fatalf("the UI ring lost events: %d", len(state.Events))
	}
}

// The web UI turns the complete log on and off while the relay runs; /status says which.
func TestDebugIsSwitchedWithoutARestart(t *testing.T) {
	a := newActivity("http2")
	post := func(contentType, body string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/debug", strings.NewReader(body))
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		a.ServeHTTP(w, r)
		return w.Code
	}
	status := func() any {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest("GET", "/status", nil))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body["debug"]
	}
	if status() != false {
		t.Fatal("debug is on at start")
	}
	if code := post("application/json", `{"debug": true}`); code != 200 || !a.debug.Load() || status() != true {
		t.Fatalf("debug not on: %d", code)
	}
	// A form (what any web page can post to loopback), a GET or a body without the field change nothing.
	for _, refused := range []struct{ contentType, body string }{
		{"application/x-www-form-urlencoded", "debug=false"}, {"text/plain", `{"debug": false}`}, {"application/json", `{}`}, {"application/json", `nonsense`},
	} {
		if code := post(refused.contentType, refused.body); code < 400 || !a.debug.Load() {
			t.Fatalf("%q %q: %d, debug %v", refused.contentType, refused.body, code, a.debug.Load())
		}
	}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest("GET", "/debug", nil))
	if w.Code < 400 || !a.debug.Load() {
		t.Fatal("GET changed debug")
	}
	if post("application/json", `{"debug": false}`) != 200 || a.debug.Load() {
		t.Fatal("debug not off")
	}
}
