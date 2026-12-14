package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The policy service's reason and client reach the denied event and its log line; they do not
// make the flow the client's (no session, no client row), and junk in the answer is dropped.
func TestDenialCarriesThePolicyReason(t *testing.T) {
	answer := `{"detail":"Relay access denied","reason":"suspended","client":"alice"}`
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(answer))
	}))
	defer api.Close()
	a := newActivity("http2")
	s := &relayServer{api: api.URL, client: api.Client(), slots: make(chan struct{}, 4), activity: a}

	_, err := s.authorize(t.Context(), "Bearer alice:secret")
	var denied accessDenied
	if !errors.Is(err, errAccessDenied) || !errors.As(err, &denied) || denied != (accessDenied{"suspended", "alice"}) {
		t.Fatalf("authorize: %v %+v", err, denied)
	}

	request := httptest.NewRequest(http.MethodConnect, "https://relay.example.test:8443", nil)
	request.Host = "example.com:443"
	request.Header.Set("Authorization", "Bearer alice:secret")
	response := httptest.NewRecorder()
	s.ServeHTTP(response, request)
	if response.Code != 403 {
		t.Fatalf("status %d", response.Code)
	}
	state := readActivity(t, a, "/status?since=0")
	if len(state.Events) != 1 {
		t.Fatalf("events: %+v", state.Events)
	}
	e := state.Events[0]
	if e.Kind != "denied" || e.Reason != "authorization_denied" || e.DenyReason != "suspended" || e.DenyClient != "alice" || e.Client != "" {
		t.Fatalf("event: %+v", e)
	}
	if rows := readSessions(t, a); len(rows) != 0 {
		t.Fatalf("a refused credential opened a session: %+v", rows)
	}

	answer = `{"reason":"Suspended; rm -rf","client":"../etc"}`
	_, err = s.authorize(t.Context(), "Bearer alice:secret")
	if !errors.As(err, &denied) || denied != (accessDenied{}) {
		t.Fatalf("junk kept: %+v", denied)
	}
	answer = `not json`
	if _, err = s.authorize(t.Context(), "Bearer alice:secret"); !errors.Is(err, errAccessDenied) {
		t.Fatalf("a 403 without a reason: %v", err)
	}
}
