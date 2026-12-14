package main

import (
	"fmt"
	"log"
	"net/http/httptest"
	"strings"
	"testing"
)

// The ring keeps the last lines in order, and /log serves the asked number of them.
func TestRelayLogKeepsTheLastLines(t *testing.T) {
	ring := &logRing{}
	if got := ring.tail(10); len(got) != 0 {
		t.Fatalf("empty ring: %q", got)
	}
	logger := log.New(ring, "", 0)
	for i := range logLines + 5 {
		logger.Printf("line %d", i)
	}
	got := ring.tail(3)
	if strings.Join(got, ",") != fmt.Sprintf("line %d,line %d,line %d", logLines+2, logLines+3, logLines+4) {
		t.Fatalf("tail: %q", got)
	}
	if all := ring.tail(logLines * 2); len(all) != logLines || all[0] != "line 5" {
		t.Fatalf("whole ring: %d lines from %q", len(all), all[0])
	}

	previous := relayLog
	relayLog = ring
	defer func() { relayLog = previous }()
	w := httptest.NewRecorder()
	newActivity("http2").ServeHTTP(w, httptest.NewRequest("GET", "/log?lines=2", nil))
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("status %d, type %q", w.Code, w.Header().Get("Content-Type"))
	}
	if body := w.Body.String(); body != fmt.Sprintf("line %d\nline %d\n", logLines+3, logLines+4) {
		t.Fatalf("body %q", body)
	}
}
