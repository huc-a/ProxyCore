package main

import (
	"context"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestRestoreHealthAndControlAPI(t *testing.T) {
	path := filepath.Join(t.TempDir(), "library.db")
	open := func() *App {
		a := &App{ctx: t.Context(), running: map[int]*listener{}, starting: map[int]bool{}}
		var err error
		a.lib, err = a.store.open(path)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := open()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if err = a.SaveNode(Node{Name: "local", Kind: "http", Host: "127.0.0.1", Port: 1}, false); err != nil {
		t.Fatal(err)
	}
	if err = a.SaveRoute(0, Route{Port: port, Entry: "local", NoReconnect: true}); err != nil {
		t.Fatal(err)
	}
	request := func(a *App, action, auth string) int {
		req := httptest.NewRequest("POST", "/v1/ports/"+strconv.Itoa(port)+"/"+action, nil)
		req.Header.Set("Authorization", auth)
		w := httptest.NewRecorder()
		a.apiHandler("test").ServeHTTP(w, req)
		return w.Code
	}
	if request(a, "start", "") != 401 || request(a, "start", "Bearer test") != 204 {
		t.Fatal("API start")
	}
	a.shutdown()
	a = open()
	a.restorePorts()
	a.workers.Wait()
	if a.running[port] == nil {
		t.Fatal("port not restored")
	}
	ctx, cancel := context.WithCancel(a.ctx)
	a.startHealthChecks(ctx, time.Millisecond*10)
	deadline := time.Now().Add(5 * time.Second)
	for {
		a.mu.Lock()
		checked := a.checks[port] != nil
		a.mu.Unlock()
		if checked {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("no scheduled check")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if request(a, "stop", "Bearer test") != 204 {
		t.Fatal("API stop")
	}
	a.shutdown()
	a = open()
	defer a.shutdown()
	a.restorePorts()
	a.workers.Wait()
	if a.running[port] != nil {
		t.Fatal("stopped port restored")
	}
}
