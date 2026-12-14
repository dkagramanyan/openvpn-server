package main

import (
	"strings"
	"sync"
)

// The relay's own log lines are also kept in memory: the admin UI shows the last
// ones (GET /log on the loopback diagnostics listener). Only Docker reads stderr.
const logLines = 1000

type logRing struct {
	mu    sync.Mutex
	lines [logLines]string
	next  int
	count int
}

var relayLog = &logRing{}

// Write takes what the log package writes: one or more whole lines.
func (r *logRing) Write(p []byte) (int, error) {
	text := strings.TrimRight(string(p), "\n")
	r.mu.Lock()
	for _, line := range strings.Split(text, "\n") {
		r.lines[r.next] = line
		r.next = (r.next + 1) % logLines
		r.count = min(r.count+1, logLines)
	}
	r.mu.Unlock()
	return len(p), nil
}

// tail is the last n lines, oldest first.
func (r *logRing) tail(n int) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	n = max(0, min(n, r.count))
	out := make([]string, 0, n)
	for i := r.next - n; i < r.next; i++ {
		out = append(out, r.lines[(i+logLines)%logLines])
	}
	return out
}
