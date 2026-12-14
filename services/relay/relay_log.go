package main

import (
	"strings"
	"sync"
	"time"
)

// The relay's own log lines are also kept in memory, numbered: the web service
// reads the new ones (GET /log?after=N on the loopback diagnostics listener)
// and stores them. Only Docker reads stderr.
const logLines = 1000

type logEntry struct {
	Seq  uint64 `json:"seq"`
	TS   int64  `json:"ts"`
	Line string `json:"line"`
}

type logRing struct {
	mu    sync.Mutex
	lines [logLines]logEntry
	last  uint64 // the number of the newest line; the first is 1
}

var relayLog = &logRing{}

// Write takes what the log package writes: one or more whole lines.
func (r *logRing) Write(p []byte) (int, error) {
	text := strings.TrimRight(string(p), "\n")
	now := time.Now().Unix()
	r.mu.Lock()
	for _, line := range strings.Split(text, "\n") {
		r.last++
		r.lines[r.last%logLines] = logEntry{Seq: r.last, TS: now, Line: line}
	}
	r.mu.Unlock()
	return len(p), nil
}

// after is the lines numbered above n that the ring still holds, oldest first,
// and the number of the newest line.
func (r *logRing) after(n uint64) ([]logEntry, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := max(n+1, r.last-min(r.last, logLines-1))
	if r.last == 0 || first > r.last {
		return []logEntry{}, r.last
	}
	out := make([]logEntry, 0, r.last-first+1)
	for seq := first; seq <= r.last; seq++ {
		out = append(out, r.lines[seq%logLines])
	}
	return out, r.last
}
