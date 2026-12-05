package main

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

func lastEventID(t *testing.T, a *activityLog) uint64 {
	var id uint64
	for _, e := range readActivity(t, a, "/status").Events {
		id = max(id, e.ID)
	}
	return id
}

// A phone that gives up on a request (resets its stream, closes the connection)
// while the relay is still checking its credential is not an authorization
// outage: the saved production log had 144 such 503s, all 0-36 ms, none from a
// policy service that answers 503 (that takes >= 550 ms of retries).
func TestCancelledRequestIsNotAnAuthorizationOutage(t *testing.T) {
	fx := newRelayFixture(t, nil)
	fx.setPolicy(func(r *http.Request) (int, policy) {
		time.Sleep(300 * time.Millisecond)
		return 200, policy{Client: "alice", URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
	})
	for _, path := range []string{"h2", "h3"} {
		t.Run(path, func(t *testing.T) {
			before := lastEventID(t, fx.s.activity)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if path == "h3" {
				clientTLS := fx.serverTLS.Clone()
				clientTLS.NextProtos = []string{http3.NextProtoH3}
				qc, err := quic.DialAddr(ctx, "127.0.0.1:"+fx.port, clientTLS, &quic.Config{})
				if err != nil {
					t.Fatal(err)
				}
				defer qc.CloseWithError(0, "")
				stream, err := (&http3.Transport{}).NewClientConn(qc).OpenRequestStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				req, _ := http.NewRequestWithContext(ctx, http.MethodConnect, fx.origin, nil)
				req.Host = fx.tcp
				req.Header.Set("Authorization", "Bearer alice:secret")
				if err := stream.SendRequestHeader(req); err != nil {
					t.Fatal(err)
				}
				time.Sleep(30 * time.Millisecond)
				stream.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
				stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			} else {
				clientTLS := fx.serverTLS.Clone()
				clientTLS.NextProtos = []string{"h2"}
				tr := &http2.Transport{TLSClientConfig: clientTLS}
				defer tr.CloseIdleConnections()
				// Open the connection first (a request without a credential is refused
				// before the policy service), so that the deadline covers only the request.
				warm, _ := http.NewRequestWithContext(ctx, http.MethodConnect, fx.origin, nil)
				warm.Host = fx.tcp
				if resp, err := tr.RoundTrip(warm); err != nil || resp.StatusCode != 403 {
					t.Fatalf("warm-up: %v %v", resp, err)
				} else {
					resp.Body.Close()
				}
				before = lastEventID(t, fx.s.activity)
				requestCtx, abandon := context.WithTimeout(ctx, 30*time.Millisecond)
				defer abandon()
				req, _ := http.NewRequestWithContext(requestCtx, http.MethodConnect, fx.origin, nil)
				req.Host = fx.tcp
				req.Header.Set("Authorization", "Bearer alice:secret")
				if _, err := tr.RoundTrip(req); err == nil {
					t.Fatal("request answered before the client gave up")
				}
			}
			e := fx.finished(func(e flowEvent) bool { return e.ID > before })
			if e.Reason != "client_cancelled" || e.Kind != "closed" {
				t.Fatalf("a request the client cancelled was logged as %s %s (status %d)", e.Kind, e.Reason, e.Status)
			}
		})
	}
	if state := readActivity(t, fx.s.activity, "/status"); state.Failed != 0 {
		t.Fatalf("cancelled requests counted as relay failures: %d", state.Failed)
	}
}

// An open flow outlives a policy service that is briefly unavailable (or a
// relay short of check slots), but not a denial, and not an outage longer than
// the bound.
func TestOpenFlowSurvivesShortPolicyOutage(t *testing.T) {
	fx := newRelayFixture(t, func(s *relayServer) { s.policyGrace = 600 * time.Millisecond })
	var mu sync.Mutex
	answer := 200
	set := func(status int) { mu.Lock(); answer = status; mu.Unlock() }
	fx.setPolicy(func(r *http.Request) (int, policy) {
		mu.Lock()
		defer mu.Unlock()
		return answer, policy{Client: "alice", URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
	})
	for _, path := range []string{"gateway", "h2", "h3"} {
		for _, udp := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/udp=%v", path, udp), func(t *testing.T) {
				target := fx.tcp
				if udp {
					target = fx.udp
				}
				set(200)
				flow := fx.connect(path, target, udp, "Bearer alice:secret", nil)
				defer flow.close()
				if flow.status != 200 {
					t.Fatalf("status %d", flow.status)
				}
				set(500) // shorter than the bound: several rechecks fail at once (no retries for a 500)
				time.Sleep(300 * time.Millisecond)
				if err := flow.echo([]byte("during-outage"), 2*time.Second); err != nil {
					t.Fatalf("a short policy outage closed the open flow: %v", err)
				}
				set(200)
				time.Sleep(100 * time.Millisecond)
				set(500) // longer than the bound
				if !flow.endsWithin(3 * time.Second) {
					t.Fatal("a long policy outage left the flow open")
				}
				set(200)
				again := fx.connect(path, target, udp, "Bearer alice:secret", nil)
				defer again.close()
				if again.status != 200 || again.echo([]byte("x"), 2*time.Second) != nil {
					t.Fatalf("new flow after the outage: %d", again.status)
				}
				set(403)
				if !again.endsWithin(time.Second) {
					t.Fatal("a denial left the flow open")
				}
			})
		}
	}
}

// Distinct bogus credentials against a slow policy service fill the check slots;
// a real phone's request waits briefly for one instead of failing at once.
func TestAuthorizationWaitsBrieflyForACheckSlot(t *testing.T) {
	fx := newRelayFixture(t, func(s *relayServer) { s.authSlots = make(chan struct{}, 4) })
	fx.setPolicy(func(r *http.Request) (int, policy) {
		if r.Header.Get("Authorization") == "Bearer alice:secret" {
			return 200, policy{Client: "alice", URL: fx.origin, CIDRs: []string{"0.0.0.0/0"}}
		}
		time.Sleep(250 * time.Millisecond)
		return 403, policy{}
	})
	held := fx.connect("h3", fx.tcp, false, "Bearer alice:secret", nil)
	defer held.close()
	if held.status != 200 {
		t.Fatalf("status %d", held.status)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fx.s.authorize(context.Background(), fmt.Sprintf("Bearer bogus:%d", i))
		}()
	}
	time.Sleep(50 * time.Millisecond)
	flow := fx.connect("h2", fx.tcp, false, "Bearer alice:secret", nil)
	defer flow.close()
	if flow.status != 200 {
		t.Errorf("a burst of bogus credentials refused a real one: %d", flow.status)
	}
	wg.Wait()
	if err := held.echo([]byte("after-burst"), 2*time.Second); err != nil {
		t.Fatalf("a burst of bogus credentials closed an open flow: %v", err)
	}
}
