package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProbeNodeWithoutRoute(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "test refusal", http.StatusBadGateway) }))
	defer proxy.Close()
	addr := proxy.Listener.Addr().(*net.TCPAddr)
	n := Node{Name: "test", Kind: "http", Host: addr.IP.String(), Port: addr.Port}
	a := &App{ctx: t.Context(), lib: Library{Nodes: []Node{n}}}
	if err := a.ProbeNode("missing"); err == nil {
		t.Fatal("missing node accepted")
	}
	if err := a.ProbeNode(n.Name); err != nil {
		t.Fatal(err)
	}
	a.workers.Wait()
	state, err := a.State()
	if err != nil {
		t.Fatal(err)
	}
	result := state.NodeChecks[n.Name]
	if result.Busy || result.At == "" || result.Message == "" || result.IP != "" || len(state.Routes) != 0 {
		t.Fatalf("unexpected probe result: %+v", result)
	}
}
