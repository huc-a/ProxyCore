package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

func mockSSH(t *testing.T, keys ...ssh.PublicKey) (Node, *atomic.Int32) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	calls := new(atomic.Int32)
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		calls.Add(1)
		if m.User() == "tester" && string(p) == "local-test-only" {
			return nil, nil
		}
		return nil, errors.New("bad credentials")
	}}
	if len(keys) > 0 {
		cfg.PasswordCallback = nil
		cfg.PublicKeyCallback = func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if m.User() == "tester" && bytes.Equal(keys[0].Marshal(), k.Marshal()) {
				calls.Add(1)
				return nil, nil
			}
			return nil, errSSHAuth
		}
	}
	cfg.AddHostKey(signer)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			raw, e := ln.Accept()
			if e != nil {
				return
			}
			go func() {
				defer raw.Close()
				srv, chans, reqs, e := ssh.NewServerConn(raw, cfg)
				if e != nil {
					return
				}
				defer srv.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					var d struct {
						Host   string
						Port   uint32
						Source string
						Origin uint32
					}
					if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &d) != nil || d.Host != "127.0.0.1" {
						ch.Reject(ssh.Prohibited, "denied")
						continue
					}
					dst, e := net.Dial("tcp", net.JoinHostPort(d.Host, fmt.Sprint(d.Port)))
					if e != nil {
						ch.Reject(ssh.ConnectionFailed, "failed")
						continue
					}
					stream, requests, e := ch.Accept()
					if e != nil {
						dst.Close()
						continue
					}
					go ssh.DiscardRequests(requests)
					go func() { defer stream.Close(); defer dst.Close(); go io.Copy(dst, stream); io.Copy(stream, dst) }()
				}
			}()
		}
	}()
	return Node{Name: "SSH", Kind: "ssh", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, User: "tester", Secret: "local-test-only", Fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}, calls
}

func TestSSHTrust(t *testing.T) {
	n, count := mockSSH(t)
	_, fp, err := sshConnect(t.Context(), n, true)
	if err != nil || fp != n.Fingerprint || count.Load() != 0 {
		t.Fatal("probe must not authenticate", err)
	}
	wrong := n
	wrong.Fingerprint += "x"
	if _, _, err = sshConnect(t.Context(), wrong, false); err == nil || count.Load() != 0 {
		t.Fatal("password sent before pin check")
	}
	n.Secret = "wrong"
	if _, _, err = sshConnect(t.Context(), n, false); err == nil || count.Load() != 1 {
		t.Fatal("bad password accepted")
	}
}

func TestForward(t *testing.T) {
	n, _ := mockSSH(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "forward-ok") }))
	defer server.Close()
	addr := server.Listener.Addr().String()
	first, e := listen(t.Context(), 0, n, Node{})
	if e != nil {
		t.Fatal(e)
	}
	defer first.stop()
	if first.Addr().(*net.TCPAddr).IP.String() != "127.0.0.1" {
		t.Fatal("unsafe bind")
	}
	if _, err := listen(t.Context(), first.Addr().(*net.TCPAddr).Port, n, Node{}); err == nil {
		t.Fatal("collision")
	}
	for _, mode := range []string{"socks5", "http", "connect", "ssh+socks5", "ssh+http"} {
		t.Run(mode, func(t *testing.T) {
			l := first
			if strings.HasPrefix(mode, "ssh+") {
				exit := Node{Name: "res", Kind: strings.TrimPrefix(mode, "ssh+"), Host: "127.0.0.1", Port: first.Addr().(*net.TCPAddr).Port}
				var err error
				l, err = listen(t.Context(), 0, n, exit)
				if err != nil {
					t.Fatal(err)
				}
				defer l.stop()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			var c net.Conn
			var err error
			if mode == "http" || mode == "connect" {
				c, err = net.DialTimeout("tcp", l.Addr().String(), time.Second)
			} else {
				s, _ := proxy.SOCKS5("tcp", l.Addr().String(), nil, nil)
				c, err = s.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(4 * time.Second))
			r := bufio.NewReader(c)
			if mode == "connect" {
				fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
				line, _ := r.ReadString('\n')
				if !strings.Contains(line, "200") {
					t.Fatal(line)
				}
				r.ReadString('\n')
			}
			path := "/"
			if mode == "http" {
				path = server.URL + "/"
			}
			fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, addr)
			b, err := io.ReadAll(r)
			if err != nil || !bytes.Contains(b, []byte("forward-ok")) {
				t.Fatal(mode, err, string(b))
			}
		})
	}
}

func TestStore(t *testing.T) {
	n, _ := mockSSH(t)
	path := filepath.Join(t.TempDir(), "library.db")
	a := App{}
	if _, e := a.store.open(path); e != nil {
		t.Fatal(e)
	}
	if e := a.SaveNode(n, false); e != nil {
		t.Fatal(e)
	}
	if e := a.SaveRoute(0, Route{Port: 12801, Entry: n.Name}); e != nil {
		t.Fatal(e)
	}
	if e := a.SaveRoute(0, Route{Port: 12801, Entry: n.Name}); e == nil {
		t.Fatal("duplicate port")
	}
	if e := a.DeleteNode(n.Name); e == nil {
		t.Fatal("dangling route")
	}
	v, e := a.State()
	if e != nil || v.Nodes[0].Secret != "" {
		t.Fatal("credential exposed")
	}
	a.store.db.Close()
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(n.Secret)) {
		t.Fatal("plaintext")
	}
	var s store
	l, e := s.open(path)
	if e != nil || l.node(n.Name) != n || len(l.Routes) != 1 {
		t.Fatal("roundtrip", e)
	}
	s.db.Close()
}

func TestXray(t *testing.T) {
	for _, kind := range []string{"vless", "trojan"} {
		u, e := xrayOutbound(Node{Kind: kind, Secret: "e0855f31-6770-46ed-845d-2a38694932e7", Host: "127.0.0.1", Port: 443, Network: "ws", TLS: true, Path: "/"})
		if e != nil {
			t.Fatal(kind, e)
		}
		u.close()
	}
}

func TestLocalImport(t *testing.T) {
	path := os.Getenv("PROXYCORE_TEST_IMPORT")
	if path == "" {
		t.Skip("no local import fixture")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	l, v, e := migrate(b, 12801)
	if e != nil {
		t.Fatal(e)
	}
	t.Log(v.Nodes, v.Routes, v.Strict)
	for i, r := range l.Routes {
		if r.Port != 12801+i {
			t.Fatal("port mapping")
		}
		u, e := openUpstream(t.Context(), l.node(r.Entry), l.node(r.Exit))
		if e != nil {
			t.Fatal(i, e)
		}
		u.close()
	}
}
