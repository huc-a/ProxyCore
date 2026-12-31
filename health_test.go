package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestProbeThroughSSH(t *testing.T) {
	n, auth := mockSSH(t)
	l, err := listen(t.Context(), 0, n, Node{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.stop()
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/invalid":
			fmt.Fprint(w, `{"ip":"127.0.0.1"}`)
		case "/redirect":
			http.Redirect(w, r, "/ok", 302)
		default:
			time.Sleep(12 * time.Millisecond)
			fmt.Fprint(w, `{"ip":"203.0.113.15","country":"us"}`)
		}
	}))
	defer target.Close()
	urls := []string{target.URL + "/invalid", target.URL + "/redirect", target.URL + "/ok"}
	test := func() {
		result := probeTargets(t.Context(), l.dial, urls)
		if result.IP != "203.0.113.15" || result.Millis < 10 || result.Country != "US" {
			t.Fatalf("invalid result %+v", result)
		}
	}
	test()
	if hits.Load() != 3 {
		t.Fatal("unexpected fallback or redirect")
	}
	// Drop the transport without stopping the listener.
	l.session.mu.Lock()
	old := l.session.client
	l.session.mu.Unlock()
	old.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, reconnects := l.session.state()
		if reconnects == 1 && status == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no SSH reconnect", status)
		}
		time.Sleep(15 * time.Millisecond)
	}
	test()
	if auth.Load() != 2 {
		t.Fatal("unexpected number of password submissions", auth.Load())
	}
	// A dead upstream must fail the probe, never fall back to a direct dial.
	dead := func(context.Context, string) (net.Conn, error) { return nil, errors.New("upstream closed") }
	if probeTargets(t.Context(), dead, urls).IP != "" || hits.Load() != 6 {
		t.Fatal("used direct fallback")
	}
}
func TestReconnectDisabled(t *testing.T) {
	n, auth := mockSSH(t)
	l, e := listenRoute(t.Context(), 0, n, Node{}, false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.stop()
	l.session.mu.Lock()
	c := l.session.client
	l.session.mu.Unlock()
	c.Close()
	select {
	case <-l.session.done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected supervisor to exit")
	}
	if status, _ := l.session.state(); status != "SSH 已断开" || auth.Load() != 1 {
		t.Fatal("reconnected when disabled")
	}
}
func TestReconnectStopsOnIdentityChange(t *testing.T) {
	n, auth := mockSSH(t)
	c, _, e := sshConnect(t.Context(), n, false)
	if e != nil {
		t.Fatal(e)
	}
	n.Fingerprint += "invalid"
	s := newSSHSession(t.Context(), n, c, true)
	defer s.close()
	c.Close()
	select {
	case <-s.done:
	case <-time.After(4 * time.Second):
		t.Fatal("still retrying changed host")
	}
	if status, _ := s.state(); status != errSSHIdentity.Error() || auth.Load() != 1 {
		t.Fatal("unexpected authentication after host key change")
	}
}
func TestCheckQueueCancellation(t *testing.T) {
	a := &App{ctx: t.Context(), lib: Library{Routes: []Route{{Port: 12801}, {Port: 12802}}}, checks: map[int]*checkJob{}, checkSlots: make(chan struct{})}
	defer a.shutdown()
	if count, err := a.Probe(0); count != 2 || err != nil {
		t.Fatal(count, err)
	}
	if _, err := a.Probe(12801); err == nil {
		t.Fatal("accepted duplicate")
	}
	prev := a.checks[12801]
	a.CancelChecks()
	a.workers.Wait()
	if a.publish(prev, CheckResult{IP: "stale"}) {
		t.Fatal("stale job committed")
	}
	v, _ := a.State()
	if v.Routes[0].Check.Busy || v.Routes[1].Check.Busy {
		t.Fatal("still busy")
	}
}
func TestRetryBeforeWrite(t *testing.T) {
	for _, test := range []struct {
		err  error
		want int
	}{
		{&net.OpError{Op: "dial", Err: errors.New("temporary")}, 2},
		{&net.OpError{Op: "socks connect", Err: errors.New("authentication failed")}, 1},
		{errSSHAuth, 1},
	} {
		calls := 0
		d := retryConnect(func(context.Context, string) (net.Conn, error) { calls++; return nil, test.err })
		d(t.Context(), "")
		if calls != test.want {
			t.Fatal("incorrect retries", calls)
		}
	}
}
