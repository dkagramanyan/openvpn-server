package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http/httptest"
	"testing"
)

// The ring keeps the last lines, numbered from 1; /log serves those above a
// number, with the relay's instance, so a reader takes each line once.
func TestRelayLogServesTheLinesAfterANumber(t *testing.T) {
	ring := &logRing{}
	if got, next := ring.after(0); len(got) != 0 || next != 0 {
		t.Fatalf("empty ring: %v %d", got, next)
	}
	logger := log.New(ring, "", 0)
	logger.Printf("one\ntwo") // one write, two lines
	if got, next := ring.after(0); len(got) != 2 || got[1].Line != "two" || got[1].Seq != 2 || got[0].TS == 0 || next != 2 {
		t.Fatalf("after 0: %+v %d", got, next)
	}
	if got, next := ring.after(2); len(got) != 0 || next != 2 {
		t.Fatalf("nothing new: %+v %d", got, next)
	}
	for i := range logLines + 5 {
		logger.Printf("line %d", i)
	}
	// 2 + 1005 lines written: the ring holds the last 1000 (8 to 1007).
	got, next := ring.after(0)
	if next != logLines+7 || len(got) != logLines || got[0].Seq != 8 || got[len(got)-1].Line != fmt.Sprintf("line %d", logLines+4) {
		t.Fatalf("whole ring: %d lines from %d, next %d", len(got), got[0].Seq, next)
	}
	if got, _ := ring.after(next - 2); len(got) != 2 || got[0].Seq != next-1 {
		t.Fatalf("after next-2: %+v", got)
	}
	if got, _ := ring.after(next + 5); len(got) != 0 {
		t.Fatalf("a number from before a restart: %+v", got)
	}

	previous := relayLog
	relayLog = ring
	defer func() { relayLog = previous }()
	w := httptest.NewRecorder()
	activity := newActivity("http2")
	activity.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/log?after=%d", next-1), nil))
	var body struct {
		Instance string     `json:"instance"`
		Next     uint64     `json:"next"`
		Lines    []logEntry `json:"lines"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 {
		t.Fatalf("status %d: %v %q", w.Code, err, w.Body.String())
	}
	if body.Instance == "" || body.Instance != activity.instance || body.Next != next || len(body.Lines) != 1 || body.Lines[0].Seq != next {
		t.Fatalf("body %+v", body)
	}
}
