package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestPoolPrimaryBackupAndRecovery(t *testing.T) {
	var tried []string
	fails := map[string]bool{}
	makeCandidate := func(name string, backup bool, delay int64) candidate {
		return candidate{node: Node{Name: name}, backup: backup, delay: delay, checked: true, upstream: &upstream{dial: func(context.Context, string) (net.Conn, error) {
			tried = append(tried, name)
			if fails[name] {
				return nil, errors.New("offline")
			}
			a, b := net.Pipe()
			b.Close()
			return a, nil
		}}}
	}
	p := routePool{items: []candidate{makeCandidate("slow", false, 80), makeCandidate("backup", true, 1), makeCandidate("fast", false, 20)}}
	verify := func(want ...string) {
		t.Helper()
		tried = nil
		c, e := p.dial(t.Context(), "target")
		if e != nil {
			t.Fatal(e)
		}
		c.Close()
		if !slices.Equal(tried, want) || p.last != want[len(want)-1] {
			t.Fatalf("used %v, want %v", tried, want)
		}
	}
	verify("fast")
	fails["fast"] = true
	verify("fast", "slow")
	fails["slow"] = true
	verify("fast", "slow", "backup")
	delete(fails, "fast")
	verify("fast")
}

func TestStoppedPoolProbesReleaseSlot(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer proxy.Close()
	port := proxy.Listener.Addr().(*net.TCPAddr).Port
	primary := Node{Name: "primary", Kind: "http", Host: "127.0.0.1", Port: port}
	backup := primary
	backup.Name = "backup"
	ctx, cancel := context.WithCancel(t.Context())
	a := &App{ctx: ctx, checkSlots: make(chan struct{}, 1), lib: Library{
		Nodes:  []Node{primary, backup},
		Routes: []Route{{Port: 12801, Entry: primary.Name, Backups: backup.Name}, {Port: 12802, Entry: primary.Name, Backups: backup.Name}},
	}}
	defer func() { cancel(); a.workers.Wait() }()
	count, err := a.Probe(0)
	if err != nil || count != 2 {
		t.Fatalf("queued %d probes: %v", count, err)
	}
	done := make(chan struct{})
	go func() { a.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stopped pool probes did not finish with a shared slot")
	}
	for _, r := range a.lib.Routes {
		result := a.checks[r.Port].result
		if result.Busy || result.At == "" || result.Message == "" || result.IP != "" {
			t.Fatalf("port %d: unexpected result %+v", r.Port, result)
		}
	}
}
