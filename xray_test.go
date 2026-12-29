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

	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/proxy/freedom"
	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vmess/inbound"
	"golang.org/x/net/proxy"
)

// Exercise the actual embedded client against a loopback-only Xray peer.
func TestXrayRoundTrip(t *testing.T) {
	dest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "loopback-ok") }))
	defer dest.Close()
	for _, pair := range []struct{ kind, transport string }{{"vless", "ws"}, {"trojan", "ws"}, {"vmess", "tcp"}, {"vmess", "ws"}, {"shadowsocks", "tcp"}, {"vless", "grpc"}, {"trojan", "httpupgrade"}, {"vless", "vision"}} {
		kind, network := pair.kind, pair.transport
		t.Run(kind+"-"+network, func(t *testing.T) {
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
			n.Network = network
			stream := obj{"network": network}
			switch network {
			case "ws", "httpupgrade":
				stream[network+"Settings"] = obj{"path": n.Path}
			case "grpc":
				n.ServiceName = "Echo"
				stream["grpcSettings"] = obj{"serviceName": n.ServiceName}
			case "vision":
				target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
				target.EnableHTTP2 = true
				target.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
				target.StartTLS()
				defer target.Close()
				key, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				n.Network = "tcp"
				n.SNI = "example.org"
				n.ClientFP = "chrome"
				n.PublicKey = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
				n.ShortID = "abcd"
				n.Flow = "xtls-rprx-vision"
				stream = obj{"network": "tcp", "security": "reality", "realitySettings": obj{"target": target.Listener.Addr().String(), "serverNames": []string{n.SNI}, "privateKey": base64.RawURLEncoding.EncodeToString(key.Bytes()), "shortIds": []string{n.ShortID}}}
				settings = obj{"clients": []obj{{"id": n.Secret, "flow": n.Flow}}, "decryption": "none"}
			}
			switch kind {
			case "vmess":
				n.Cipher = "auto"
				settings = obj{"clients": []obj{{"id": n.Secret}}}
			case "shadowsocks":
				n.Cipher = "aes-256-gcm"
				settings = obj{"method": n.Cipher, "password": n.Secret, "network": "tcp"}
			}
			if e := n.validate(); e != nil {
				t.Fatal(e)
			}
			config, _ := json.Marshal(obj{"log": obj{"loglevel": "none"}, "inbounds": []obj{{"protocol": kind, "listen": "127.0.0.1", "port": port, "settings": settings, "streamSettings": stream}}, "outbounds": []obj{{"protocol": "freedom"}}})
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
			conn.SetDeadline(time.Now().Add(14 * time.Second))
			fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", dest.Listener.Addr())
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, err := io.ReadAll(resp.Body)
			if err != nil || string(b) != "loopback-ok" {
				t.Fatal("proxy payload mismatch", err)
			}
		})
	}
}
