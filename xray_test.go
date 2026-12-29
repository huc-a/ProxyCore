package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	"golang.org/x/net/proxy"
)

// Exercise the actual embedded client against a loopback-only Xray peer.
func TestXrayWebSocketRoundTrip(t *testing.T) {
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "loopback-ok") }))
	defer dest.Close()
	for _, kind := range []string{"vless", "trojan"} {
		t.Run(kind, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := ln.Addr().(*net.TCPAddr).Port
			ln.Close()
			n := Node{Name: kind, Kind: kind, Host: "127.0.0.1", Port: port, Network: "ws", Path: "/test", Secret: "6965efda-5256-439f-a451-fad9291b7076"}
			type obj = map[string]any
			settings := obj{"clients": []obj{{"password": n.Secret}}}
			if kind == "vless" {
				settings = obj{"clients": []obj{{"id": n.Secret}}, "decryption": "none"}
			}
			config, _ := json.Marshal(obj{"log": obj{"loglevel": "none"}, "inbounds": []obj{{"protocol": kind, "listen": "127.0.0.1", "port": port, "settings": settings, "streamSettings": obj{"network": "ws", "wsSettings": obj{"path": n.Path}}}}, "outbounds": []obj{{"protocol": "freedom"}}})
			peer, err := core.StartInstance("json", config)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			l, err := listen(t.Context(), 0, n, Node{})
			if err != nil {
				t.Fatal(err)
			}
			defer l.stop()
			s, _ := proxy.SOCKS5("tcp", l.Addr().String(), nil, nil)
			cctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			conn, err := s.(proxy.ContextDialer).DialContext(cctx, "tcp", dest.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", dest.Listener.Addr())
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || string(b) != "loopback-ok" {
				t.Fatal("websocket payload mismatch", err)
			}
		})
	}
}
